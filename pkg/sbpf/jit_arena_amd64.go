//go:build linux && amd64 && !purego

package sbpf

import (
	"errors"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// jitSlabSize is the size of each dual-mapped W^X memfd code slab (4 MiB).
// Using refcounted dual-mapped memfd slabs (one RW view + one RX view of the
// same anonymous memfd) keeps strict W^X and avoids per-program mprotect TLB
// shootdowns while reclaiming both RW (on slab retirement) and RX (once all
// jitCode objects in a retired slab are garbage collected).
const (
	jitSlabSize         = 4 << 20
	jitMaxSlabs         = 128  // cap active arena virtual space at 512 MiB
	jitMaxFallbackMmaps = 1024 // cap per-program fallback mmaps to protect vm.max_map_count
)

var errJitMapLimit = errors.New("sbpf jit: fallback mmap limit reached")

const (
	sysMemfdCreate = 319 // linux/amd64 __NR_memfd_create
	mfdCloexec     = 0x0001
)

type jitSlab struct {
	rw      []byte
	rx      []byte
	off     int
	refs    atomic.Int64
	retired atomic.Bool
	unmapMu sync.Mutex
}

func (s *jitSlab) release() {
	if s.refs.Add(-1) == 0 && s.retired.Load() {
		s.unmapRX()
	}
}

func (s *jitSlab) unmapRX() {
	s.unmapMu.Lock()
	rx := s.rx
	s.rx = nil
	s.unmapMu.Unlock()
	if rx != nil {
		_ = syscall.Munmap(rx)
		globalJitArena.activeSlabs.Add(-1)
	}
}

type jitCodeArena struct {
	mu            sync.Mutex
	cur           *jitSlab
	activeSlabs   atomic.Int64
	fallbackMmaps atomic.Int64
}

var globalJitArena jitCodeArena

var memfdName = [16]byte{109, 105, 116, 104, 114, 105, 108, 45, 115, 98, 112, 102, 45, 106, 105, 0}

func newJitSlab() (*jitSlab, error) {
	fd, _, errno := syscall.Syscall(sysMemfdCreate, uintptr(unsafe.Pointer(&memfdName[0])), mfdCloexec, 0)
	if errno != 0 {
		return nil, errno
	}
	defer syscall.Close(int(fd))

	if err := syscall.Ftruncate(int(fd), jitSlabSize); err != nil {
		return nil, err
	}
	rw, err := syscall.Mmap(int(fd), 0, jitSlabSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	rx, err := syscall.Mmap(int(fd), 0, jitSlabSize, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_SHARED)
	if err != nil {
		_ = syscall.Munmap(rw)
		return nil, err
	}
	return &jitSlab{rw: rw, rx: rx}, nil
}

// allocJitCode places code into an executable RX mapping and returns:
//   - base: executable start address inside the RX view
//   - slab: non-nil when arena-backed (caller must register slab.release cleanup)
//   - ownedMem: non-nil only if allocated via fallback per-program mmap (caller
//     must register munmapJit cleanup).
func allocJitCode(code []byte) (base uintptr, slab *jitSlab, ownedMem []byte, err error) {
	codeLen := len(code)
	if codeLen == 0 {
		codeLen = 1
	}
	if codeLen <= jitSlabSize {
		globalJitArena.mu.Lock()
		var s *jitSlab
		if cand := globalJitArena.cur; cand != nil {
			aligned := (cand.off + 15) &^ 15
			if cand.rw != nil && aligned+codeLen <= len(cand.rw) {
				s = cand
				s.off = aligned
			} else {
				// Retire full slab: drop its writable alias immediately and
				// reclaim RX once all jitCode references drop to zero.
				if cand.rw != nil {
					_ = syscall.Munmap(cand.rw)
					cand.rw = nil
				}
				cand.retired.Store(true)
				globalJitArena.cur = nil
				if cand.refs.Load() == 0 {
					cand.unmapRX()
				}
			}
		}
		if s == nil && globalJitArena.activeSlabs.Load() < jitMaxSlabs {
			if ns, serr := newJitSlab(); serr == nil {
				globalJitArena.activeSlabs.Add(1)
				globalJitArena.cur = ns
				s = ns
			}
			// Transient newJitSlab failure falls through to capped fallback
			// without permanently disabling the arena.
		}
		if s != nil {
			off := s.off
			copy(s.rw[off:off+len(code)], code)
			s.off = off + codeLen
			s.refs.Add(1)
			base = uintptr(unsafe.Pointer(&s.rx[off]))
			globalJitArena.mu.Unlock()
			return base, s, nil, nil
		}
		globalJitArena.mu.Unlock()
	}

	// Fallback: bounded per-program W^X mmap (RW -> copy -> mprotect RX).
	if globalJitArena.fallbackMmaps.Add(1) > jitMaxFallbackMmaps {
		globalJitArena.fallbackMmaps.Add(-1)
		return 0, nil, nil, errJitMapLimit
	}
	pageSize := syscall.Getpagesize()
	allocLen := (codeLen + pageSize - 1) &^ (pageSize - 1)
	mem, err := syscall.Mmap(-1, 0, allocLen, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		globalJitArena.fallbackMmaps.Add(-1)
		return 0, nil, nil, err
	}
	copy(mem, code)
	if err := syscall.Mprotect(mem, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		_ = syscall.Munmap(mem)
		globalJitArena.fallbackMmaps.Add(-1)
		return 0, nil, nil, err
	}
	return uintptr(unsafe.Pointer(&mem[0])), nil, mem, nil
}
