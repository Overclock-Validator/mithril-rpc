//go:build linux && amd64 && !purego

package sbpf

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"unsafe"
)

// useJitLoop routes NoGap amd64 program execution through the pure-Go x86-64
// JIT compiler. Off by default; set MITHRIL_SBPF_JIT=1 to enable.
var useJitLoop = os.Getenv("MITHRIL_SBPF_JIT") == "1"

// jitThreshold controls how many invocations a Program serves via the asm
// interpreter before queueing async background JIT compilation. Defaults to 1
// (overridable via MITHRIL_SBPF_JIT_THRESHOLD).
var jitThreshold uint32 = func() uint32 {
	if s := os.Getenv("MITHRIL_SBPF_JIT_THRESHOLD"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 1 {
			return uint32(n)
		}
	}
	return 1
}()

// jitSyncCompile forces synchronous JIT compilation (used by unit tests or
// MITHRIL_SBPF_JIT_SYNC=1). By default compilation runs asynchronously in
// background workers so the critical path never stalls on compilation.
var jitSyncCompile = os.Getenv("MITHRIL_SBPF_JIT_SYNC") == "1"

// JitLoopEnabled reports whether the pure-Go amd64 SBF JIT is enabled.
func JitLoopEnabled() bool { return useJitLoop }

//go:noescape
func runJitLoop(entry uintptr, r *[16]uint64, regions *[numFastRegions]memRegion, stack *Stack, rem uint64, pcTable *uintptr) (newPC int64, newRem uint64)

// Compile-time layout assertions for offsets used by emitted x86-64 code.
const (
	jitOffRegBase      = int32(unsafe.Offsetof(memRegion{}.base))
	jitOffRegStart     = int32(unsafe.Offsetof(memRegion{}.start))
	jitOffRegRlen      = int32(unsafe.Offsetof(memRegion{}.rlen))
	jitOffRegWlen      = int32(unsafe.Offsetof(memRegion{}.wlen))
	jitOffRegDirty     = int32(unsafe.Offsetof(memRegion{}.dirty))
	jitOffRegFullStart = int32(unsafe.Offsetof(memRegion{}.fullStart))

	jitOffStackShadow   = int32(unsafe.Offsetof(Stack{}.shadow))
	jitOffStackMaxDepth = int32(unsafe.Offsetof(Stack{}.maxDepth))

	jitOffFrameNVRegs   = int32(unsafe.Offsetof(Frame{}.NVRegs))
	jitOffFrameFramePtr = int32(unsafe.Offsetof(Frame{}.FramePtr))
	jitOffFrameRetAddr  = int32(unsafe.Offsetof(Frame{}.RetAddr))

	// regions[2] (VaddrStack>>32 == 2) sits at byte offset 128 in regions.
	jitStackRegOff = int32(2 * 64)
	// regions[4] (VaddrInput>>32 == 4) sits at byte offset 256 in regions.
	jitInputRegOff = int32((VaddrInput >> 32) * 64)
	// inCache [numInputCache]memRegion immediately follows regions in Interpreter.
	jitInCacheOff      = int32(numFastRegions * 64)
	jitInCacheCountOff = int32((numFastRegions + numInputCache) * 64)
	jitFastMemOff      = jitInCacheCountOff + 8

	jitHashMemcpy uint32 = 0x717cc4a3 // SymbolHash("sol_memcpy_")
	jitHashMemcmp uint32 = 0x5fdcde31 // SymbolHash("sol_memcmp_")
	jitHashMemset uint32 = 0x3770fb22 // SymbolHash("sol_memset_")
)

const (
	_ = uint(jitOffRegBase - 0)
	_ = uint(jitOffRegStart - 8)
	_ = uint(jitOffRegRlen - 16)
	_ = uint(jitOffRegWlen - 24)
	_ = uint(jitOffRegDirty - 48)
	_ = uint(jitOffRegFullStart - 56)
	_ = uint(jitOffFrameNVRegs - 0)
	_ = uint(jitOffFrameFramePtr - 32)
	_ = uint(jitOffFrameRetAddr - 40)
	_ = uint(unsafe.Offsetof(Interpreter{}.inCache) - unsafe.Offsetof(Interpreter{}.regions) - uintptr(jitInCacheOff))
	_ = uint(uintptr(jitInCacheOff) - (unsafe.Offsetof(Interpreter{}.inCache) - unsafe.Offsetof(Interpreter{}.regions)))
	_ = uint(unsafe.Offsetof(Interpreter{}.inCacheCount) - unsafe.Offsetof(Interpreter{}.regions) - uintptr(jitInCacheCountOff))
	_ = uint(uintptr(jitInCacheCountOff) - (unsafe.Offsetof(Interpreter{}.inCacheCount) - unsafe.Offsetof(Interpreter{}.regions)))
	_ = uint(unsafe.Offsetof(Interpreter{}.enableFastMemSyscalls) - unsafe.Offsetof(Interpreter{}.regions) - uintptr(jitFastMemOff))
	_ = uint(uintptr(jitFastMemOff) - (unsafe.Offsetof(Interpreter{}.enableFastMemSyscalls) - unsafe.Offsetof(Interpreter{}.regions)))
)

const (
	jitNumHwRegs    = 6
	jitMaxSlots     = 262144   // cap single-program sBPF text at 256K slots (2 MiB)
	jitMaxCodeBytes = 16 << 20 // cap single-program native code at 16 MiB
	jitMaxInMisses  = 65536    // cap cold inMiss stubs per program
)

// SBPF r0..r5 map directly to hardware x86-64 registers.
// SBPF r6..r15 live in r[6..15] at [R15 + reg*8]; R11 holds hostR10.
// RBP is intentionally never used so Go/perf frame-pointer unwinding stays intact.
var jitRegMap = [jitNumHwRegs]uint8{xRBX, xRSI, xRDI, xR8, xR9, xR10}

func jitRegDisp(sbfReg uint8) int32 { return int32(sbfReg) * 8 }

type jitCode struct {
	mem       []byte    // non-nil only for fallback per-program mmap (arena-backed is nil)
	base      uintptr   // executable RX base address
	pcTable   []uintptr // len == len(text)+1; 0 means unmapped (fall back)
	codeLen   int       // emitted native code size in bytes
	textLen   int
	fastStack bool      // true when unchecked v0 r10 stack stores rely on frame-entry dirty marking
}

func (p *Program) jitMemoryBytes() uint64 {
	var total uint64
	for dyn := range p.jitCode {
		for hasFC := range p.jitCode[dyn] {
			if jc := p.jitCode[dyn][hasFC].Load(); jc != nil {
				total += uint64(len(jc.pcTable))*uint64(unsafe.Sizeof(uintptr(0))) + uint64(jc.codeLen)
			}
		}
	}
	if total == 0 && useJitLoop && len(p.Text) > 0 {
		// Account upfront for pcTable + estimated native code before first compile
		// so the program cache byte bound sees JIT memory.
		pcBytes := uint64(len(p.Text)+1) * uint64(unsafe.Sizeof(uintptr(0)))
		estCode := min(uint64(len(p.Text))*40, uint64(jitMaxCodeBytes))
		total = pcBytes + estCode
	}
	return total
}

func munmapJit(mem []byte) {
	if len(mem) != 0 {
		_ = syscall.Munmap(mem)
		globalJitArena.fallbackMmaps.Add(-1)
	}
}

type jitFixup struct {
	patchOff int
	targetPC int64
}

type jitBailStub struct {
	patchOff int
	pc       int64
	refund   int32
}

type jitReentryStub struct {
	pc       int
	bodyOff  int
	remCount int32
}

type jitInputMissStub struct {
	patchOff  int
	resumeOff int
	pc        int64
	refund    int32
	isStore   bool
	coalesced bool // when true, stub puts hostAddr in RDX and jumps to resumeOff
	span      uint32
	// Single op fast path (when !coalesced)
	isImm     bool
	regSbf    uint8
	size      uint8
	imm       int32
}

type jitCompiler struct {
	x                  x86Buf
	text               []Slot
	f                  fastFlags
	jmp32              bool
	fastCalls          []int32
	dynamicStackFrames bool
	writesR10          bool
	textLen            int

	// Reusable compilation scratch buffers (owned per background worker).
	isBlock     []bool
	blockOffs   []int // -1 if not a block header
	fixups      []jitFixup
	bails       []jitBailStub
	reentries   []jitReentryStub
	reentryOffs []int
	oobFixups   []jitFixup // OOB branch targets (refund=0, arbitrary int64 PC)
	callFixups   []int              // rel32 patches to sharedCallPush
	exitFixups   []int              // rel32 patches to sharedExit
	memcpyFixups []int              // rel32 patches to sharedMemcpy
	memsetFixups []int              // rel32 patches to sharedMemset
	memcmpFixups []int              // rel32 patches to sharedMemcmp
	inMisses     []jitInputMissStub // cold input-cache miss stubs
	oobRaxOff    int                // offset of shared 1-byte RET for Exit OOB
	disableLe    bool
}

func (c *jitCompiler) addBail(patchOff int, pc int64, refund int32) {
	c.bails = append(c.bails, jitBailStub{patchOff: patchOff, pc: pc, refund: refund})
}

func (c *jitCompiler) emitBailInline(pc int64, refund int32) {
	if refund > 0 {
		c.x.aluRI64(aluExtAdd, xR13, refund)
	}
	c.x.movRI64(xRAX, uint64(pc))
	c.x.ret()
}

// loadReg64 loads SBPF register sbfReg into scratch x86 register dst.
func (c *jitCompiler) loadReg64(dst, sbfReg uint8) {
	if sbfReg < jitNumHwRegs {
		c.x.movRR64(dst, jitRegMap[sbfReg])
	} else {
		c.x.movRM64(dst, xR15, jitRegDisp(sbfReg))
	}
}

// loadReg32 loads uint32(r[sbfReg]) zero-extended into scratch x86 register dst.
func (c *jitCompiler) loadReg32(dst, sbfReg uint8) {
	if sbfReg < jitNumHwRegs {
		c.x.movRR32(dst, jitRegMap[sbfReg])
	} else {
		c.x.movRM32(dst, xR15, jitRegDisp(sbfReg))
	}
}

// storeReg64 stores x86 register src into SBPF register sbfReg.
func (c *jitCompiler) storeReg64(sbfReg, src uint8) {
	if sbfReg < jitNumHwRegs {
		c.x.movRR64(jitRegMap[sbfReg], src)
	} else {
		c.x.movMR64(xR15, jitRegDisp(sbfReg), src)
	}
}

// emitAddr computes r[baseSbf] + int64(off) into xRAX.
func (c *jitCompiler) emitAddr(baseSbf uint8, off int16) {
	if baseSbf < jitNumHwRegs {
		hw := jitRegMap[baseSbf]
		if off == 0 {
			c.x.movRR64(xRAX, hw)
		} else {
			c.x.leaRM64(xRAX, hw, int32(off))
		}
	} else {
		c.x.movRM64(xRAX, xR15, jitRegDisp(baseSbf))
		if off != 0 {
			c.x.aluRI64(aluExtAdd, xRAX, int32(off))
		}
	}
}

// emitLoad emits a fast-path guest memory load of size (1,2,4,8) into dstSbf.
// Returns true (can bail unless unchecked v0 stack).
func (c *jitCompiler) emitLoad(pc int64, refund int32, dstSbf, srcSbf uint8, off int16, size int) bool {
	// Specialized r10 stack load (NoGap, StackMax == 64*4096).
	if srcSbf == 10 {
		if !c.dynamicStackFrames && !c.writesR10 && int64(off) >= -StackFrameSize && int64(off)+int64(size) <= 0 {
			// Guaranteed in-bounds in v0 fixed stack: single instruction via pinned hostR10 (R11)!
			c.emitRawLoad(dstSbf, xR11, int32(off), size)
			return false
		}
		c.x.movRM64(xRAX, xR15, jitRegDisp(10))
		if off != 0 {
			c.x.leaRM64(xRAX, xRAX, int32(off))
		}
		c.x.aluRM64(0x2B, xRAX, xR12, jitStackRegOff+jitOffRegFullStart)
		c.x.aluRI64(aluExtCmp, xRAX, int32(StackMax-size))
		c.addBail(c.x.jccRel32(jccA), pc, refund)
		c.x.aluRM64(0x03, xRAX, xR12, jitStackRegOff+jitOffRegBase)
		c.emitRawLoad(dstSbf, xRAX, 0, size)
		return true
	}

	// General NoGap load across regions[0..4].
	c.emitAddr(srcSbf, off)
	c.x.movRR64(xRCX, xRAX)
	c.x.shiftRI64(shExtShr, xRCX, 32)
	c.x.aluRI64(aluExtCmp, xRCX, int32(numFastRegions))
	c.addBail(c.x.jccRel32(jccAE), pc, refund)
	c.x.shiftRI64(shExtShl, xRCX, 6)
	c.x.aluRR64(0x01, xRCX, xR12)                               // ADDQ R12, RCX
	c.x.aluRM32(0x2B, xRAX, xRCX, jitOffRegStart)               // SUBL start(RCX), EAX (zero-extends to 64!)
	var missPatch int
	if size == 1 {
		c.x.aluRM64(0x3B, xRAX, xRCX, jitOffRegRlen) // CMPQ RAX, rlen(RCX)
		missPatch = c.x.jccRel32(jccAE)              // JAE inMissStub
	} else {
		c.x.leaRM64(xRDX, xRAX, int32(size))         // LEAQ size(RAX), RDX
		c.x.aluRM64(0x3B, xRDX, xRCX, jitOffRegRlen) // CMPQ RDX, rlen(RCX)
		missPatch = c.x.jccRel32(jccA)               // JA inMissStub
	}
	c.x.aluRM64(0x03, xRAX, xRCX, jitOffRegBase)                // ADDQ base(RCX), RAX
	c.emitRawLoad(dstSbf, xRAX, 0, size)
	c.inMisses = append(c.inMisses, jitInputMissStub{
		patchOff:  missPatch,
		resumeOff: c.x.pos(),
		pc:        pc,
		refund:    refund,
		isStore:   false,
		span:      uint32(size),
		regSbf:    dstSbf,
		size:      uint8(size),
	})
	return true
}

func (c *jitCompiler) emitRawLoad(dstSbf, addrReg uint8, disp int32, size int) {
	target := xRAX
	if dstSbf < jitNumHwRegs {
		target = jitRegMap[dstSbf]
	}
	switch size {
	case 1:
		c.x.movzxRM8(target, addrReg, disp)
	case 2:
		c.x.movzxRM16(target, addrReg, disp)
	case 4:
		c.x.movRM32(target, addrReg, disp)
	case 8:
		c.x.movRM64(target, addrReg, disp)
	}
	if dstSbf >= jitNumHwRegs {
		c.x.movMR64(xR15, jitRegDisp(dstSbf), target)
	}
}

// emitStore emits a fast-path guest memory store of size (1,2,4,8).
// If isImm is true, stores sign-extended imm32; else stores r[srcSbf].
func (c *jitCompiler) emitStore(pc int64, refund int32, dstSbf, srcSbf uint8, off int16, isImm bool, imm int32, size int) bool {
	// Specialized r10 stack store (NoGap, StackMax == 64*4096).
	if dstSbf == 10 {
		if !c.dynamicStackFrames && !c.writesR10 && int64(off) >= -StackFrameSize && int64(off)+int64(size) <= 0 {
			// Guaranteed in-bounds in v0 fixed stack and active frame page is already
			// marked dirty on entry/OpCall: single store instruction via pinned hostR10 (R11)!
			c.emitRawStore(xR11, int32(off), isImm, srcSbf, imm, size)
			return false
		}
		c.x.movRM64(xRAX, xR15, jitRegDisp(10))
		if off != 0 {
			c.x.leaRM64(xRAX, xRAX, int32(off))
		}
		c.x.aluRM64(0x2B, xRAX, xR12, jitStackRegOff+jitOffRegFullStart)
		c.x.aluRI64(aluExtCmp, xRAX, int32(StackMax-size))
		c.addBail(c.x.jccRel32(jccA), pc, refund)
		// Mark dirty page in regions[2].dirty (off>>12 is guaranteed in 0..63).
		c.x.movRR64(xRCX, xRAX)
		c.x.shiftRI64(shExtShr, xRCX, 12)
		c.x.movRI32(xRDX, 3)
		c.x.shiftRCL64(shExtShl, xRDX)
		c.x.aluMR64(0x09, xR12, jitStackRegOff+jitOffRegDirty, xRDX)
		c.x.aluRM64(0x03, xRAX, xR12, jitStackRegOff+jitOffRegBase)
		c.emitRawStore(xRAX, 0, isImm, srcSbf, imm, size)
		return true
	}

	// General NoGap store across regions[0..4].
	c.emitAddr(dstSbf, off)
	c.x.movRR64(xRCX, xRAX)
	c.x.shiftRI64(shExtShr, xRCX, 32)
	c.x.aluRI64(aluExtCmp, xRCX, int32(numFastRegions))
	c.addBail(c.x.jccRel32(jccAE), pc, refund)
	c.x.shiftRI64(shExtShl, xRCX, 6)
	c.x.aluRR64(0x01, xRCX, xR12)                 // RCX = &regions[win]
	c.x.aluRM32(0x2B, xRAX, xRCX, jitOffRegStart) // RAX = uint32(vma) - uint32(start)
	var missPatch int
	if size == 1 {
		c.x.aluRM64(0x3B, xRAX, xRCX, jitOffRegWlen) // CMPQ RAX, wlen(RCX)
		missPatch = c.x.jccRel32(jccAE)              // JAE inMissStub
	} else {
		c.x.leaRM64(xRDX, xRAX, int32(size))
		c.x.aluRM64(0x3B, xRDX, xRCX, jitOffRegWlen) // CMPQ RDX, wlen(RCX)
		missPatch = c.x.jccRel32(jccA)               // JA inMissStub
	}
	c.x.movRR64(xRDX, xRAX)
	c.x.aluRM64(0x03, xRDX, xRCX, jitOffRegBase)  // RDX = host addr
	// Update dirty bitmap only when page < fullStart(RCX) (stack=VaddrStack,
	// heap=64, input=0 -> 100% skipped on VaddrInput writes with zero extra ops!).
	c.x.shiftRI64(shExtShr, xRAX, 12)
	c.x.aluRM64(0x3B, xRAX, xRCX, jitOffRegFullStart)
	skipDirty := c.x.jccRel8(jccAE)
	c.x.movMR64(xRSP, 24, xRCX)                   // save &regions[win]
	c.x.movRR32(xRCX, xRAX)                       // CL = page
	c.x.movRI32(xRAX, 3)
	c.x.shiftRCL64(shExtShl, xRAX)
	c.x.movRM64(xRCX, xRSP, 24)                   // restore &regions[win]
	c.x.aluMR64(0x09, xRCX, jitOffRegDirty, xRAX) // ORQ RAX, dirty(RCX)
	c.x.patchRel8(skipDirty, c.x.pos())
	c.emitRawStore(xRDX, 0, isImm, srcSbf, imm, size)
	c.inMisses = append(c.inMisses, jitInputMissStub{
		patchOff:  missPatch,
		resumeOff: c.x.pos(),
		pc:        pc,
		refund:    refund,
		isStore:   true,
		span:      uint32(size),
		isImm:     isImm,
		regSbf:    srcSbf,
		size:      uint8(size),
		imm:       imm,
	})
	return true
}

func (c *jitCompiler) emitRawStore(addrReg uint8, disp int32, isImm bool, srcSbf uint8, imm int32, size int) {
	if isImm {
		switch size {
		case 1:
			c.x.movMI8(addrReg, disp, uint8(imm))
		case 2:
			c.x.movMI16(addrReg, disp, uint16(imm))
		case 4:
			c.x.movMI32(addrReg, disp, uint32(imm))
		case 8:
			c.x.movMI64S32(addrReg, disp, imm)
		}
		return
	}
	if addrReg == xRCX {
		panic("sbpf jit: emitRawStore addrReg clobbers xRCX")
	}
	valReg := xRCX
	if srcSbf < jitNumHwRegs {
		valReg = jitRegMap[srcSbf]
	} else {
		c.x.movRM64(xRCX, xR15, jitRegDisp(srcSbf))
	}
	switch size {
	case 1:
		c.x.movMR8(addrReg, disp, valReg)
	case 2:
		c.x.movMR16(addrReg, disp, valReg)
	case 4:
		c.x.movMR32(addrReg, disp, valReg)
	case 8:
		c.x.movMR64(addrReg, disp, valReg)
	}
}

// decodeMemSlot classifies a non-r10 load or store slot under f.
// Returns (isLoad, isStore, baseSbf, valSbf, isImm, size).
func decodeMemSlot(s Slot, f fastFlags) (isLoad, isStore bool, baseSbf, valSbf uint8, isImm bool, size int) {
	op := s.Op()
	switch op {
	case OpLdxb:
		if !f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 1
		}
	case OpLdxh:
		if !f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 2
		}
	case OpLdxw:
		if !f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 4
		}
	case OpLdxdw:
		if !f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 8
		}
	case OpStb:
		if !f.moveMem {
			return false, true, s.Dst(), 0, true, 1
		}
	case OpSth:
		if !f.moveMem {
			return false, true, s.Dst(), 0, true, 2
		}
	case OpStw:
		if !f.moveMem {
			return false, true, s.Dst(), 0, true, 4
		}
	case OpStdw:
		if !f.moveMem {
			return false, true, s.Dst(), 0, true, 8
		}
	case OpStxb:
		if !f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 1
		}
	case OpStxh:
		if !f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 2
		}
	case OpStxw:
		if !f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 4
		}
	case OpStxdw:
		if !f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 8
		}
	case OpLd4BReg:
		if f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 4
		}
	case OpSt4BReg:
		if f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 4
		}
	case OpNeg64:
		if f.disableNeg && f.moveMem {
			return false, true, s.Dst(), 0, true, 4
		}
	case OpMul32Reg:
		if f.pqr && f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 1
		}
	case OpDiv32Reg:
		if f.pqr && f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 2
		}
	case OpMod32Reg:
		if f.pqr && f.moveMem {
			return true, false, s.Src(), s.Dst(), false, 8
		}
	case OpMul64Imm:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), 0, true, 1
		}
	case OpMul64Reg:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 1
		}
	case OpDiv64Imm:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), 0, true, 2
		}
	case OpDiv64Reg:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 2
		}
	case OpMod64Imm:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), 0, true, 8
		}
	case OpMod64Reg:
		if f.pqr && f.moveMem {
			return false, true, s.Dst(), s.Src(), false, 8
		}
	}
	return false, false, 0, 0, false, 0
}

// isSafeCoalescedAlu reports whether slot at k (within [0, end)) is a non-bailing
// ALU/MOV/LDDW/endian op that never touches xRDX and never writes base0.
// Returns (safe, slotWidth).
func (c *jitCompiler) isSafeCoalescedAlu(k, end int, base0 uint8) (bool, int) {
	s := c.text[k]
	op := s.Op()
	if c.jmp32 && op&0x07 == ClassPqr {
		return false, 0
	}
	if s.Dst() == base0 {
		return false, 0
	}
	f := c.f
	uimm := s.Uimm()
	switch op {
	case OpAdd64Imm, OpAdd64Reg, OpSub64Imm, OpSub64Reg,
		OpOr64Imm, OpOr64Reg, OpAnd64Imm, OpAnd64Reg,
		OpXor64Imm, OpXor64Reg, OpMov64Imm, OpMov64Reg,
		OpLsh64Imm, OpLsh64Reg, OpRsh64Imm, OpRsh64Reg,
		OpAdd32Imm, OpAdd32Reg, OpSub32Imm, OpSub32Reg,
		OpOr32Imm, OpOr32Reg, OpAnd32Imm, OpAnd32Reg,
		OpXor32Imm, OpXor32Reg, OpMov32Imm, OpMov32Reg,
		OpLsh32Imm, OpLsh32Reg, OpRsh32Imm, OpRsh32Reg:
		return true, 1
	case OpArsh64Imm:
		return uimm <= 63, 1
	case OpArsh32Imm:
		return uimm <= 31, 1
	case OpNeg64, OpNeg32:
		return !f.disableNeg, 1
	case OpMul64Imm, OpMul64Reg, OpMul32Imm, OpMul32Reg:
		return !f.pqr, 1
	case OpHor64Imm:
		return f.disableLddw, 1
	case OpLddw:
		if !f.disableLddw && k+1 < end {
			return true, 2
		}
		return false, 0
	case OpLe:
		return !c.disableLe && (uimm == 16 || uimm == 32 || uimm == 64), 1
	case OpBe:
		return uimm == 16 || uimm == 32 || uimm == 64, 1
	}
	return false, 0
}

// emitSafeCoalescedAlu emits a verified non-bailing, non-xRDX-touching ALU op.
// Returns slotWidth (1 or 2 for OpLddw).
func (c *jitCompiler) emitSafeCoalescedAlu(k int) int {
	s := c.text[k]
	op := s.Op()
	dst := s.Dst()
	src := s.Src()
	imm := s.Imm()
	uimm := s.Uimm()
	f := c.f
	switch op {
	case OpAdd64Imm:
		c.emitAlu64Imm(aluExtAdd, dst, imm)
	case OpAdd64Reg:
		c.emitAlu64Reg(0x01, dst, src)
	case OpSub64Imm:
		if f.swapSub {
			c.x.movRI64S32(xRAX, imm)
			if dst < jitNumHwRegs {
				c.x.aluRR64(0x29, xRAX, jitRegMap[dst])
				c.x.movRR64(jitRegMap[dst], xRAX)
			} else {
				c.x.aluRM64(0x2B, xRAX, xR15, jitRegDisp(dst))
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		} else {
			c.emitAlu64Imm(aluExtSub, dst, imm)
		}
	case OpSub64Reg:
		c.emitAlu64Reg(0x29, dst, src)
	case OpOr64Imm:
		c.emitAlu64Imm(aluExtOr, dst, imm)
	case OpOr64Reg:
		c.emitAlu64Reg(0x09, dst, src)
	case OpAnd64Imm:
		c.emitAlu64Imm(aluExtAnd, dst, imm)
	case OpAnd64Reg:
		c.emitAlu64Reg(0x21, dst, src)
	case OpXor64Imm:
		c.emitAlu64Imm(aluExtXor, dst, imm)
	case OpXor64Reg:
		c.emitAlu64Reg(0x31, dst, src)
	case OpMov64Imm:
		if dst < jitNumHwRegs {
			c.x.movRI64S32(jitRegMap[dst], imm)
		} else {
			c.x.movMI64S32(xR15, jitRegDisp(dst), imm)
		}
	case OpMov64Reg:
		if dst != src {
			if dst < jitNumHwRegs && src < jitNumHwRegs {
				c.x.movRR64(jitRegMap[dst], jitRegMap[src])
			} else if dst < jitNumHwRegs {
				c.x.movRM64(jitRegMap[dst], xR15, jitRegDisp(src))
			} else if src < jitNumHwRegs {
				c.x.movMR64(xR15, jitRegDisp(dst), jitRegMap[src])
			} else {
				c.x.movRM64(xRAX, xR15, jitRegDisp(src))
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpLsh64Imm:
		if sh := uint8(uimm & 63); sh != 0 {
			if dst < jitNumHwRegs {
				c.x.shiftRI64(shExtShl, jitRegMap[dst], sh)
			} else {
				c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
				c.x.shiftRI64(shExtShl, xRAX, sh)
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpLsh64Reg:
		c.loadReg64(xRCX, src)
		if dst < jitNumHwRegs {
			c.x.shiftRCL64(shExtShl, jitRegMap[dst])
		} else {
			c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
			c.x.shiftRCL64(shExtShl, xRAX)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	case OpRsh64Imm:
		if sh := uint8(uimm & 63); sh != 0 {
			if dst < jitNumHwRegs {
				c.x.shiftRI64(shExtShr, jitRegMap[dst], sh)
			} else {
				c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
				c.x.shiftRI64(shExtShr, xRAX, sh)
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpRsh64Reg:
		c.loadReg64(xRCX, src)
		if dst < jitNumHwRegs {
			c.x.shiftRCL64(shExtShr, jitRegMap[dst])
		} else {
			c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
			c.x.shiftRCL64(shExtShr, xRAX)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	case OpArsh64Imm:
		if uimm != 0 {
			if dst < jitNumHwRegs {
				c.x.shiftRI64(shExtSar, jitRegMap[dst], uint8(uimm))
			} else {
				c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
				c.x.shiftRI64(shExtSar, xRAX, uint8(uimm))
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpNeg64:
		if dst < jitNumHwRegs {
			c.x.negR64(jitRegMap[dst])
		} else {
			c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
			c.x.negR64(xRAX)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	case OpHor64Imm:
		if uimm != 0 {
			c.x.movRI64(xRAX, uint64(uimm)<<32)
			if dst < jitNumHwRegs {
				c.x.aluRR64(0x09, jitRegMap[dst], xRAX)
			} else {
				c.x.aluMR64(0x09, xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpLddw:
		imm64 := uint64(uimm) | (uint64(c.text[k+1].Uimm()) << 32)
		if dst < jitNumHwRegs {
			c.x.movRI64(jitRegMap[dst], imm64)
		} else {
			c.x.movRI64(xRAX, imm64)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
		return 2
	case OpMul64Imm:
		if dst < jitNumHwRegs {
			c.x.imulRRI64(jitRegMap[dst], jitRegMap[dst], imm)
		} else {
			c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
			c.x.imulRRI64(xRAX, xRAX, imm)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	case OpMul64Reg:
		if dst < jitNumHwRegs && src < jitNumHwRegs {
			c.x.imulRR64(jitRegMap[dst], jitRegMap[src])
		} else {
			c.loadReg64(xRAX, dst)
			c.loadReg64(xRCX, src)
			c.x.imulRR64(xRAX, xRCX)
			c.storeReg64(dst, xRAX)
		}
	case OpMul32Imm:
		c.loadReg32(xRAX, dst)
		c.x.imulRRI32(xRAX, xRAX, imm)
		c.emitStore32Result(dst, true)
	case OpMul32Reg:
		c.loadReg32(xRAX, dst)
		c.loadReg32(xRCX, src)
		c.x.imulRR32(xRAX, xRCX)
		c.emitStore32Result(dst, true)
	case OpAdd32Imm:
		if dst < jitNumHwRegs {
			c.x.aluRI32(aluExtAdd, jitRegMap[dst], imm)
			if !f.explicitSext {
				c.x.movsxdRR(jitRegMap[dst], jitRegMap[dst])
			}
		} else {
			c.loadReg32(xRAX, dst)
			c.x.aluRI32(aluExtAdd, xRAX, imm)
			c.emitStore32Result(dst, !f.explicitSext)
		}
	case OpAdd32Reg:
		c.loadReg32(xRAX, dst)
		c.loadReg32(xRCX, src)
		c.x.aluRR32(0x01, xRAX, xRCX)
		c.emitStore32Result(dst, !f.explicitSext)
	case OpSub32Imm:
		if f.swapSub {
			c.x.movRI32(xRAX, uimm)
			c.loadReg32(xRCX, dst)
			c.x.aluRR32(0x29, xRAX, xRCX)
			c.emitStore32Result(dst, !f.explicitSext)
		} else if dst < jitNumHwRegs {
			c.x.aluRI32(aluExtSub, jitRegMap[dst], imm)
			if !f.explicitSext {
				c.x.movsxdRR(jitRegMap[dst], jitRegMap[dst])
			}
		} else {
			c.loadReg32(xRAX, dst)
			c.x.aluRI32(aluExtSub, xRAX, imm)
			c.emitStore32Result(dst, !f.explicitSext)
		}
	case OpSub32Reg:
		c.loadReg32(xRAX, dst)
		c.loadReg32(xRCX, src)
		c.x.aluRR32(0x29, xRAX, xRCX)
		c.emitStore32Result(dst, !f.explicitSext)
	case OpOr32Imm:
		if dst < jitNumHwRegs {
			c.x.aluRI32(aluExtOr, jitRegMap[dst], imm)
		} else {
			c.loadReg32(xRAX, dst)
			c.x.aluRI32(aluExtOr, xRAX, imm)
			c.emitStore32Result(dst, false)
		}
	case OpOr32Reg:
		if dst < jitNumHwRegs && src < jitNumHwRegs {
			c.x.aluRR32(0x09, jitRegMap[dst], jitRegMap[src])
		} else {
			c.loadReg32(xRAX, dst)
			c.loadReg32(xRCX, src)
			c.x.aluRR32(0x09, xRAX, xRCX)
			c.emitStore32Result(dst, false)
		}
	case OpAnd32Imm:
		if dst < jitNumHwRegs {
			c.x.aluRI32(aluExtAnd, jitRegMap[dst], imm)
		} else {
			c.loadReg32(xRAX, dst)
			c.x.aluRI32(aluExtAnd, xRAX, imm)
			c.emitStore32Result(dst, false)
		}
	case OpAnd32Reg:
		if dst < jitNumHwRegs && src < jitNumHwRegs {
			c.x.aluRR32(0x21, jitRegMap[dst], jitRegMap[src])
		} else {
			c.loadReg32(xRAX, dst)
			c.loadReg32(xRCX, src)
			c.x.aluRR32(0x21, xRAX, xRCX)
			c.emitStore32Result(dst, false)
		}
	case OpXor32Imm:
		if dst < jitNumHwRegs {
			c.x.aluRI32(aluExtXor, jitRegMap[dst], imm)
		} else {
			c.loadReg32(xRAX, dst)
			c.x.aluRI32(aluExtXor, xRAX, imm)
			c.emitStore32Result(dst, false)
		}
	case OpXor32Reg:
		if dst < jitNumHwRegs && src < jitNumHwRegs {
			c.x.aluRR32(0x31, jitRegMap[dst], jitRegMap[src])
		} else {
			c.loadReg32(xRAX, dst)
			c.loadReg32(xRCX, src)
			c.x.aluRR32(0x31, xRAX, xRCX)
			c.emitStore32Result(dst, false)
		}
	case OpLsh32Imm:
		if dst < jitNumHwRegs {
			if sh := uint8(uimm & 31); sh != 0 {
				c.x.shiftRI32(shExtShl, jitRegMap[dst], sh)
			} else {
				c.x.movRR32(jitRegMap[dst], jitRegMap[dst])
			}
		} else {
			c.loadReg32(xRAX, dst)
			if sh := uint8(uimm & 31); sh != 0 {
				c.x.shiftRI32(shExtShl, xRAX, sh)
			}
			c.emitStore32Result(dst, false)
		}
	case OpLsh32Reg:
		c.loadReg32(xRAX, dst)
		c.loadReg64(xRCX, src)
		c.x.shiftRCL32(shExtShl, xRAX)
		c.emitStore32Result(dst, false)
	case OpRsh32Imm:
		if dst < jitNumHwRegs {
			if sh := uint8(uimm & 31); sh != 0 {
				c.x.shiftRI32(shExtShr, jitRegMap[dst], sh)
			} else {
				c.x.movRR32(jitRegMap[dst], jitRegMap[dst])
			}
		} else {
			c.loadReg32(xRAX, dst)
			if sh := uint8(uimm & 31); sh != 0 {
				c.x.shiftRI32(shExtShr, xRAX, sh)
			}
			c.emitStore32Result(dst, false)
		}
	case OpRsh32Reg:
		c.loadReg32(xRAX, dst)
		c.loadReg64(xRCX, src)
		c.x.shiftRCL32(shExtShr, xRAX)
		c.emitStore32Result(dst, false)
	case OpArsh32Imm:
		if dst < jitNumHwRegs {
			if uimm != 0 {
				c.x.shiftRI32(shExtSar, jitRegMap[dst], uint8(uimm))
			} else {
				c.x.movRR32(jitRegMap[dst], jitRegMap[dst])
			}
		} else {
			c.loadReg32(xRAX, dst)
			if uimm != 0 {
				c.x.shiftRI32(shExtSar, xRAX, uint8(uimm))
			}
			c.emitStore32Result(dst, false)
		}
	case OpMov32Imm:
		if dst < jitNumHwRegs {
			c.x.movRI32(jitRegMap[dst], uimm)
		} else {
			c.x.movRI32(xRAX, uimm)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	case OpMov32Reg:
		c.loadReg32(xRAX, src)
		c.emitStore32Result(dst, f.explicitSext)
	case OpNeg32:
		c.loadReg32(xRAX, dst)
		c.x.negR32(xRAX)
		c.emitStore32Result(dst, true)
	case OpLe:
		switch uimm {
		case 16:
			if dst < jitNumHwRegs {
				c.x.movzxRR16(jitRegMap[dst], jitRegMap[dst])
			} else {
				c.x.movzxRM16(xRAX, xR15, jitRegDisp(dst))
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		case 32:
			if dst < jitNumHwRegs {
				c.x.movRR32(jitRegMap[dst], jitRegMap[dst])
			} else {
				c.x.movRM32(xRAX, xR15, jitRegDisp(dst))
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	case OpBe:
		switch uimm {
		case 16:
			c.loadReg32(xRAX, dst)
			c.x.rol16Imm8(xRAX, 8)
			c.x.movzxRR16(xRAX, xRAX)
			c.emitStore32Result(dst, false)
		case 32:
			c.loadReg32(xRAX, dst)
			c.x.bswap32(xRAX)
			c.emitStore32Result(dst, false)
		case 64:
			if dst < jitNumHwRegs {
				c.x.bswap64(jitRegMap[dst])
			} else {
				c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
				c.x.bswap64(xRAX)
				c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
			}
		}
	}
	return 1
}

// tryEmitCoalescedMem coalesces 2+ non-r10 loads/stores sharing the same base
// register within [pc, end) and a 4 KiB span — including across interleaved
// unchecked v0 r10 stack ops and safe non-bailing, non-RDX-clobbering ALU ops
// (e.g. struct copies between stack and accounts, and in-place RMW sequences).
// Returns (slotsConsumed, cuConsumed); (0, 0) if not coalesced.
func (c *jitCompiler) tryEmitCoalescedMem(pc, end int, refund int32) (int, int32) {
	if pc+1 >= end {
		return 0, 0
	}
	s0 := c.text[pc]
	isLoad0, isStore0, base0, val0, _, size0 := decodeMemSlot(s0, c.f)
	if (!isLoad0 && !isStore0) || base0 == 10 {
		return 0, 0
	}
	if isLoad0 && val0 == base0 {
		return 0, 0
	}
	fastR10 := !c.dynamicStackFrames && !c.writesR10
	minOff := int64(s0.Off())
	maxEnd := minOff + int64(size0)
	hasStore := isStore0
	baseMemCount := 1

	bestEnd := pc + 1
	bestCU := int32(1)
	bestMinOff := minOff
	bestMaxEnd := maxEnd
	bestHasStore := hasStore

	k := pc + 1
	cu := int32(1)
	maxScan := min(end, pc+32)
	for k < maxScan {
		sk := c.text[k]
		lk, stk, bk, vk, _, sz := decodeMemSlot(sk, c.f)
		if lk || stk {
			if bk == base0 {
				offk := int64(sk.Off())
				nMin := min(minOff, offk)
				nMax := max(maxEnd, offk+int64(sz))
				if nMax-nMin > 4096 || nMin < -32768 || nMin > 32767 {
					break
				}
				minOff = nMin
				maxEnd = nMax
				if stk {
					hasStore = true
				}
				baseMemCount++
				k++
				cu++
				bestEnd = k
				bestCU = cu
				bestMinOff = minOff
				bestMaxEnd = maxEnd
				bestHasStore = hasStore
				if lk && vk == base0 {
					// Safe to overwrite base on the very last load, then stop.
					break
				}
				continue
			}
			if bk == 10 && fastR10 && int64(sk.Off()) >= -StackFrameSize && int64(sk.Off())+int64(sz) <= 0 {
				if lk && vk == base0 {
					break
				}
				k++
				cu++
				continue
			}
			break
		}
		safe, width := c.isSafeCoalescedAlu(k, maxScan, base0)
		if !safe {
			break
		}
		k += width
		cu++
	}
	if baseMemCount < 2 {
		return 0, 0
	}

	span := uint32(bestMaxEnd - bestMinOff)
	lenOff := jitOffRegRlen
	if bestHasStore {
		lenOff = jitOffRegWlen
	}

	// Single window + bounds (+ dirty if bestHasStore) check for [base0+bestMinOff, +span).
	c.emitAddr(base0, int16(bestMinOff))
	c.x.movRR64(xRCX, xRAX)
	c.x.shiftRI64(shExtShr, xRCX, 32)
	c.x.aluRI64(aluExtCmp, xRCX, int32(numFastRegions))
	c.addBail(c.x.jccRel32(jccAE), int64(pc), refund)
	c.x.shiftRI64(shExtShl, xRCX, 6)
	c.x.aluRR64(0x01, xRCX, xR12)
	c.x.aluRM32(0x2B, xRAX, xRCX, jitOffRegStart)
	c.x.leaRM64(xRDX, xRAX, int32(span))
	c.x.aluRM64(0x3B, xRDX, xRCX, lenOff)
	missPatch := c.x.jccRel32(jccA)
	// Keep hostAddr in xRDX (untouched by emitRawLoad, emitRawStore, and all safe ALU ops).
	c.x.movRR64(xRDX, xRAX)
	c.x.aluRM64(0x03, xRDX, xRCX, jitOffRegBase)
	if bestHasStore {
		c.x.shiftRI64(shExtShr, xRAX, 12)
		c.x.aluRM64(0x3B, xRAX, xRCX, jitOffRegFullStart)
		skipDirty := c.x.jccRel8(jccAE)
		c.x.movMR64(xRSP, 24, xRCX)
		c.x.movRR32(xRCX, xRAX)
		c.x.movRI32(xRAX, 3)
		c.x.shiftRCL64(shExtShl, xRAX)
		c.x.movRM64(xRCX, xRSP, 24)
		c.x.aluMR64(0x09, xRCX, jitOffRegDirty, xRAX)
		c.x.patchRel8(skipDirty, c.x.pos())
	}

	// Cold inMiss stub jumps straight back here with RDX = hostAddr (VaddrInput needs no dirty bits).
	resumeOff := c.x.pos()
	for j := pc; j < bestEnd; {
		sj := c.text[j]
		lj, stj, bj, vj, ij, sz := decodeMemSlot(sj, c.f)
		if lj || stj {
			if bj == base0 {
				disp := int32(int64(sj.Off()) - bestMinOff)
				if lj {
					c.emitRawLoad(vj, xRDX, disp, sz)
				} else {
					c.emitRawStore(xRDX, disp, ij, vj, sj.Imm(), sz)
				}
			} else {
				// Unchecked v0 r10 stack op via pinned hostR10 (R11).
				if lj {
					c.emitRawLoad(vj, xR11, int32(sj.Off()), sz)
				} else {
					c.emitRawStore(xR11, int32(sj.Off()), ij, vj, sj.Imm(), sz)
				}
			}
			j++
			continue
		}
		j += c.emitSafeCoalescedAlu(j)
	}

	c.inMisses = append(c.inMisses, jitInputMissStub{
		patchOff:  missPatch,
		resumeOff: resumeOff,
		pc:        int64(pc),
		refund:    refund,
		isStore:   bestHasStore,
		coalesced: true,
		span:      span,
	})
	return bestEnd - pc, bestCU
}

func (c *jitCompiler) emitJumpTarget(cc uint8, target int64) {
	var p int
	if cc == 0 {
		p = c.x.jmpRel32()
	} else {
		p = c.x.jccRel32(cc)
	}
	if target >= 0 && target < int64(c.textLen) {
		c.fixups = append(c.fixups, jitFixup{patchOff: p, targetPC: target})
	} else {
		c.oobFixups = append(c.oobFixups, jitFixup{patchOff: p, targetPC: target})
	}
}

// emitAlu64Imm emits: r[dst] op= int64(imm)
func (c *jitCompiler) emitAlu64Imm(ext, dst uint8, imm int32) {
	if dst < jitNumHwRegs {
		c.x.aluRI64(ext, jitRegMap[dst], imm)
	} else {
		c.x.aluMI64(ext, xR15, jitRegDisp(dst), imm)
	}
}

// emitAlu64Reg emits: r[dst] op= r[src] (opMR: 01=ADD,09=OR,21=AND,29=SUB,31=XOR; opRM: opMR+2)
func (c *jitCompiler) emitAlu64Reg(opMR, dst, src uint8) {
	if dst < jitNumHwRegs && src < jitNumHwRegs {
		c.x.aluRR64(opMR, jitRegMap[dst], jitRegMap[src])
	} else if dst < jitNumHwRegs {
		c.x.aluRM64(opMR+2, jitRegMap[dst], xR15, jitRegDisp(src))
	} else if src < jitNumHwRegs {
		c.x.aluMR64(opMR, xR15, jitRegDisp(dst), jitRegMap[src])
	} else {
		c.x.movRM64(xRAX, xR15, jitRegDisp(src))
		c.x.aluMR64(opMR, xR15, jitRegDisp(dst), xRAX)
	}
}

// emitSext32Result finishes a 32-bit ALU result in xRAX (already zero-extended)
// and stores it into r[dst], sign-extending if !explicitSext.
func (c *jitCompiler) emitStore32Result(dst uint8, signExtend bool) {
	if signExtend {
		if dst < jitNumHwRegs {
			c.x.movsxdRR(jitRegMap[dst], xRAX)
		} else {
			c.x.movsxdRR(xRAX, xRAX)
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	} else {
		if dst < jitNumHwRegs {
			c.x.movRR32(jitRegMap[dst], xRAX)
		} else {
			c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
		}
	}
}

func isBranchOp(op uint8, jmp32 bool) bool {
	if jmp32 && op&0x07 == ClassPqr {
		return true
	}
	switch op {
	case OpJa,
		OpJeqImm, OpJeqReg, OpJgtImm, OpJgtReg, OpJgeImm, OpJgeReg,
		OpJltImm, OpJltReg, OpJleImm, OpJleReg, OpJsetImm, OpJsetReg,
		OpJneImm, OpJneReg, OpJsgtImm, OpJsgtReg, OpJsgeImm, OpJsgeReg,
		OpJsltImm, OpJsltReg, OpJsleImm, OpJsleReg:
		return true
	}
	return false
}

func opCanWriteR10(op uint8, dst uint8, f fastFlags) bool {
	if dst != 10 {
		return false
	}
	switch op {
	case OpJa, OpCall, OpCallx, OpExit,
		OpJeqImm, OpJeqReg, OpJgtImm, OpJgtReg, OpJgeImm, OpJgeReg,
		OpJltImm, OpJltReg, OpJleImm, OpJleReg, OpJsetImm, OpJsetReg,
		OpJneImm, OpJneReg, OpJsgtImm, OpJsgtReg, OpJsgeImm, OpJsgeReg,
		OpJsltImm, OpJsltReg, OpJsleImm, OpJsleReg,
		OpStb, OpSth, OpStw, OpStdw, OpStxb, OpStxh, OpStxw, OpStxdw:
		return false
	}
	if f.moveMem {
		switch op {
		case OpSt1BImm, OpSt2BImm, OpSt4BImm, OpSt8BImm,
			OpSt1BReg, OpSt2BReg, OpSt4BReg, OpSt8BReg:
			return false
		}
	}
	return true
}

func compileJit(text []Slot, f fastFlags, jmp32, disableLe bool, fastCalls []int32, funcs map[uint32]int64, dynamicStackFrames bool, entry uint64) (*jitCode, error) {
	var c jitCompiler
	return c.compile(text, f, jmp32, disableLe, fastCalls, funcs, dynamicStackFrames, entry)
}

func (c *jitCompiler) compile(text []Slot, f fastFlags, jmp32, disableLe bool, fastCalls []int32, funcs map[uint32]int64, dynamicStackFrames bool, entry uint64) (*jitCode, error) {
	n := len(text)
	if n == 0 {
		return nil, nil
	}
	if n > jitMaxSlots {
		return nil, fmt.Errorf("sbpf jit: slot count %d exceeds limit %d", n, jitMaxSlots)
	}

	// Reuse compiler scratch buffers across compilations to eliminate GC churn.
	if cap(c.isBlock) < n+1 {
		c.isBlock = make([]bool, n+1)
	} else {
		c.isBlock = c.isBlock[:n+1]
		clear(c.isBlock)
	}
	isBlock := c.isBlock
	isBlock[0] = true
	isBlock[n] = true
	if entry < uint64(n) {
		isBlock[entry] = true
	}
	for _, t := range funcs {
		if t >= 0 && t < int64(n) {
			isBlock[t] = true
		}
	}

	writesR10 := false
	hasFC := len(fastCalls) == n
	skipLddw := false

	for pc := 0; pc < n; pc++ {
		if skipLddw {
			skipLddw = false
			continue
		}
		s := text[pc]
		op := s.Op()
		if opCanWriteR10(op, s.Dst(), f) {
			writesR10 = true
		}
		if !f.disableLddw && op == OpLddw {
			if pc+1 < n {
				skipLddw = true
			} else {
				isBlock[pc] = true
			}
			continue
		}
		if isBranchOp(op, jmp32) {
			if !(jmp32 && op&0x07 == ClassPqr) {
				t := int64(pc) + int64(s.Off()) + 1
				if t >= 0 && t < int64(n) {
					isBlock[t] = true
				}
			} else {
				// Jmp32 bails to Go in v1; mark pc+1 so re-entry works cleanly.
				t := int64(pc) + int64(s.Off()) + 1
				if t >= 0 && t < int64(n) {
					isBlock[t] = true
				}
			}
			if pc+1 < n {
				isBlock[pc+1] = true
			}
			continue
		}
		if op == OpCall {
			if pc+1 < n {
				isBlock[pc+1] = true
			}
			if f.staticSyscalls {
				if s.Src() == 1 {
					t := int64(pc) + int64(s.Imm()) + 1
					if t >= 0 && t < int64(n) {
						isBlock[t] = true
					}
				}
			} else if hasFC {
				if t := fastCalls[pc]; t >= 0 && int(t) < n {
					isBlock[t] = true
				}
			}
			continue
		}
		if op == OpExit || op == OpCallx {
			if pc+1 < n {
				isBlock[pc+1] = true
			}
		}
	}

	wantCode := n*16 + 1024
	if cap(c.x.b) < wantCode {
		c.x.b = make([]byte, 0, wantCode)
	} else {
		c.x.b = c.x.b[:0]
	}
	c.x.err = nil
	c.text = text
	c.f = f
	c.jmp32 = jmp32
	c.fastCalls = fastCalls
	c.dynamicStackFrames = dynamicStackFrames
	c.writesR10 = writesR10
	c.textLen = n
	if cap(c.blockOffs) < n+1 {
		c.blockOffs = make([]int, n+1)
	} else {
		c.blockOffs = c.blockOffs[:n+1]
	}
	for i := range c.blockOffs {
		c.blockOffs[i] = -1
	}
	c.fixups = c.fixups[:0]
	c.bails = c.bails[:0]
	c.reentries = c.reentries[:0]
	c.oobFixups = c.oobFixups[:0]
	c.disableLe = disableLe
	c.callFixups = c.callFixups[:0]
	c.exitFixups = c.exitFixups[:0]
	c.memcpyFixups = c.memcpyFixups[:0]
	c.memsetFixups = c.memsetFixups[:0]
	c.memcmpFixups = c.memcmpFixups[:0]
	c.inMisses = c.inMisses[:0]

	// Pass 2: emit native x86-64 code basic block by basic block.
	for start := 0; start < n; {
		if c.x.err != nil {
			return nil, c.x.err
		}
		if len(c.x.b) > jitMaxCodeBytes {
			return nil, fmt.Errorf("sbpf jit: compiled code size %d exceeds limit %d", len(c.x.b), jitMaxCodeBytes)
		}
		if len(c.inMisses) > jitMaxInMisses {
			return nil, fmt.Errorf("sbpf jit: inMiss stub count %d exceeds limit %d", len(c.inMisses), jitMaxInMisses)
		}
		// Find end of this basic block and count CU units (Lddw = 1 CU, 2 slots).
		end := start
		cuCount := int32(0)
		for end < n {
			if end > start && isBlock[end] {
				break
			}
			s := text[end]
			op := s.Op()
			if !f.disableLddw && op == OpLddw {
				if end+1 < n {
					cuCount++
					end += 2
					continue
				}
				cuCount++
				end++
				break
			}
			cuCount++
			end++
			if isBranchOp(op, jmp32) || op == OpCall || op == OpExit || op == OpCallx {
				break
			}
		}

		// Record block entry offset & emit single basic-block CU check.
		c.blockOffs[start] = c.x.pos()
		c.x.aluRI64(aluExtSub, xR13, cuCount)
		c.addBail(c.x.jccRel32(jccB), int64(start), cuCount)

		// Emit instructions in [start, end).
		idxInBlock := int32(0)
		prevCanBail := false
		for pc := start; pc < end; {
			if c.x.err != nil {
				return nil, c.x.err
			}
			if len(c.x.b) > jitMaxCodeBytes {
				return nil, fmt.Errorf("sbpf jit: compiled code size %d exceeds limit %d", len(c.x.b), jitMaxCodeBytes)
			}
			if len(c.inMisses) > jitMaxInMisses {
				return nil, fmt.Errorf("sbpf jit: inMiss stub count %d exceeds limit %d", len(c.inMisses), jitMaxInMisses)
			}
			refund := cuCount - idxInBlock // CU to refund if this instruction bails BEFORE executing
			if prevCanBail && pc > start {
				c.reentries = append(c.reentries, jitReentryStub{
					pc:       pc,
					bodyOff:  c.x.pos(),
					remCount: refund,
				})
			}

			if consumed, cuConsumed := c.tryEmitCoalescedMem(pc, end, refund); consumed > 0 {
				prevCanBail = true
				idxInBlock += cuConsumed
				pc += consumed
				continue
			}

			s := text[pc]
			op := s.Op()
			dst := s.Dst()
			src := s.Src()
			off := s.Off()
			imm := s.Imm()
			uimm := s.Uimm()

			nextPC := pc + 1
			canBail := false

			if jmp32 && op&0x07 == ClassPqr {
				c.emitBailInline(int64(pc), refund)
				prevCanBail = true
				idxInBlock++
				pc = nextPC
				continue
			}

			handled := true
			switch op {
			// ---- Loads (legacy) ----
			case OpLdxb:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitLoad(int64(pc), refund, dst, src, off, 1)
				}
			case OpLdxh:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitLoad(int64(pc), refund, dst, src, off, 2)
				}
			case OpLdxw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitLoad(int64(pc), refund, dst, src, off, 4)
				}
			case OpLdxdw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitLoad(int64(pc), refund, dst, src, off, 8)
				}
			// ---- Stores Imm (legacy) ----
			case OpStb:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 1)
				}
			case OpSth:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 2)
				}
			case OpStw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 4)
				}
			case OpStdw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 8)
				}
			// ---- Stores Reg (legacy) ----
			case OpStxb:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 1)
				}
			case OpStxh:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 2)
				}
			case OpStxw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 4)
				}
			case OpStxdw:
				if f.moveMem {
					handled = false
				} else {
					canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 8)
				}

			// ---- Relocated memory ops (v2/v3 moveMem) ----
			case OpLd4BReg:
				if f.moveMem {
					canBail = c.emitLoad(int64(pc), refund, dst, src, off, 4)
				} else {
					handled = false
				}
			case OpSt4BReg:
				if f.moveMem {
					canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 4)
				} else {
					handled = false
				}

			// ---- 64-bit ALU ----
			case OpAdd64Imm:
				c.emitAlu64Imm(aluExtAdd, dst, imm)
			case OpAdd64Reg:
				c.emitAlu64Reg(0x01, dst, src)
			case OpSub64Imm:
				if f.swapSub {
					c.x.movRI64S32(xRAX, imm)
					if dst < jitNumHwRegs {
						c.x.aluRR64(0x29, xRAX, jitRegMap[dst])
						c.x.movRR64(jitRegMap[dst], xRAX)
					} else {
						c.x.aluRM64(0x2B, xRAX, xR15, jitRegDisp(dst))
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				} else {
					c.emitAlu64Imm(aluExtSub, dst, imm)
				}
			case OpSub64Reg:
				c.emitAlu64Reg(0x29, dst, src)
			case OpOr64Imm:
				c.emitAlu64Imm(aluExtOr, dst, imm)
			case OpOr64Reg:
				c.emitAlu64Reg(0x09, dst, src)
			case OpAnd64Imm:
				c.emitAlu64Imm(aluExtAnd, dst, imm)
			case OpAnd64Reg:
				c.emitAlu64Reg(0x21, dst, src)
			case OpXor64Imm:
				c.emitAlu64Imm(aluExtXor, dst, imm)
			case OpXor64Reg:
				c.emitAlu64Reg(0x31, dst, src)
			case OpMov64Imm:
				if dst < jitNumHwRegs {
					c.x.movRI64S32(jitRegMap[dst], imm)
				} else {
					c.x.movMI64S32(xR15, jitRegDisp(dst), imm)
				}
			case OpMov64Reg:
				if dst != src {
					if dst < jitNumHwRegs && src < jitNumHwRegs {
						c.x.movRR64(jitRegMap[dst], jitRegMap[src])
					} else if dst < jitNumHwRegs {
						c.x.movRM64(jitRegMap[dst], xR15, jitRegDisp(src))
					} else if src < jitNumHwRegs {
						c.x.movMR64(xR15, jitRegDisp(dst), jitRegMap[src])
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(src))
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpLsh64Imm:
				if sh := uint8(uimm & 63); sh != 0 {
					if dst < jitNumHwRegs {
						c.x.shiftRI64(shExtShl, jitRegMap[dst], sh)
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.shiftRI64(shExtShl, xRAX, sh)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpLsh64Reg:
				c.loadReg64(xRCX, src)
				if dst < jitNumHwRegs {
					c.x.shiftRCL64(shExtShl, jitRegMap[dst])
				} else {
					c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
					c.x.shiftRCL64(shExtShl, xRAX)
					c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
				}
			case OpRsh64Imm:
				if sh := uint8(uimm & 63); sh != 0 {
					if dst < jitNumHwRegs {
						c.x.shiftRI64(shExtShr, jitRegMap[dst], sh)
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.shiftRI64(shExtShr, xRAX, sh)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpRsh64Reg:
				c.loadReg64(xRCX, src)
				if dst < jitNumHwRegs {
					c.x.shiftRCL64(shExtShr, jitRegMap[dst])
				} else {
					c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
					c.x.shiftRCL64(shExtShr, xRAX)
					c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
				}
			case OpArsh64Imm:
				if uimm > 63 {
					handled = false
				} else if uimm != 0 {
					if dst < jitNumHwRegs {
						c.x.shiftRI64(shExtSar, jitRegMap[dst], uint8(uimm))
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.shiftRI64(shExtSar, xRAX, uint8(uimm))
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpArsh64Reg:
				c.loadReg64(xRCX, src)
				c.x.aluRI64(aluExtCmp, xRCX, 63)
				c.addBail(c.x.jccRel32(jccA), int64(pc), refund)
				canBail = true
				if dst < jitNumHwRegs {
					c.x.shiftRCL64(shExtSar, jitRegMap[dst])
				} else {
					c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
					c.x.shiftRCL64(shExtSar, xRAX)
					c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
				}
			case OpNeg64: // shares encoding with OpSt4BImm under moveMem && disableNeg
				if f.disableNeg {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 4)
					} else {
						handled = false
					}
				} else {
					if dst < jitNumHwRegs {
						c.x.negR64(jitRegMap[dst])
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.negR64(xRAX)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpHor64Imm:
				if !f.disableLddw {
					handled = false
				} else if uimm != 0 {
					c.x.movRI64(xRAX, uint64(uimm)<<32)
					if dst < jitNumHwRegs {
						c.x.aluRR64(0x09, jitRegMap[dst], xRAX)
					} else {
						c.x.aluMR64(0x09, xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpLddw:
				if f.disableLddw || pc+1 >= n {
					handled = false
				} else {
					imm64 := uint64(uimm) | (uint64(text[pc+1].Uimm()) << 32)
					if dst < jitNumHwRegs {
						c.x.movRI64(jitRegMap[dst], imm64)
					} else {
						c.x.movRI64(xRAX, imm64)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
					nextPC = pc + 2
				}

			// ---- Legacy Mul/Div/Mod OR relocated PQR memory ops ----
			// Under pqr+moveMem: Mul=1B, Div=2B, Mod=8B.
			case OpMul64Imm: // == OpSt1BImm under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 1)
					} else {
						handled = false
					}
				} else {
					if dst < jitNumHwRegs {
						c.x.imulRRI64(jitRegMap[dst], jitRegMap[dst], imm)
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.imulRRI64(xRAX, xRAX, imm)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				}
			case OpMul64Reg: // == OpSt1BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 1)
					} else {
						handled = false
					}
				} else {
					if dst < jitNumHwRegs && src < jitNumHwRegs {
						c.x.imulRR64(jitRegMap[dst], jitRegMap[src])
					} else {
						c.loadReg64(xRAX, dst)
						c.loadReg64(xRCX, src)
						c.x.imulRR64(xRAX, xRCX)
						c.storeReg64(dst, xRAX)
					}
				}
			case OpDiv64Imm: // == OpSt2BImm under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 2)
					} else {
						handled = false
					}
				} else if imm == 0 {
					handled = false
				} else {
					c.x.movRI64S32(xRCX, imm)
					c.loadReg64(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR64(xRCX)
					c.storeReg64(dst, xRAX)
				}
			case OpDiv64Reg: // == OpSt2BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 2)
					} else {
						handled = false
					}
				} else {
					c.loadReg64(xRCX, src)
					c.x.testRR64(xRCX, xRCX)
					c.addBail(c.x.jccRel32(jccE), int64(pc), refund)
					canBail = true
					c.loadReg64(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR64(xRCX)
					c.storeReg64(dst, xRAX)
				}
			case OpMod64Imm: // == OpSt8BImm under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, 0, off, true, imm, 8)
					} else {
						handled = false
					}
				} else if imm == 0 {
					handled = false
				} else {
					c.x.movRI64S32(xRCX, imm)
					c.loadReg64(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR64(xRCX)
					c.storeReg64(dst, xRDX)
				}
			case OpMod64Reg: // == OpSt8BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitStore(int64(pc), refund, dst, src, off, false, 0, 8)
					} else {
						handled = false
					}
				} else {
					c.loadReg64(xRCX, src)
					c.x.testRR64(xRCX, xRCX)
					c.addBail(c.x.jccRel32(jccE), int64(pc), refund)
					canBail = true
					c.loadReg64(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR64(xRCX)
					c.storeReg64(dst, xRDX)
				}
			case OpMul32Reg: // == OpLd1BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitLoad(int64(pc), refund, dst, src, off, 1)
					} else {
						handled = false
					}
				} else {
					c.loadReg32(xRAX, dst)
					c.loadReg32(xRCX, src)
					c.x.imulRR32(xRAX, xRCX)
					c.emitStore32Result(dst, true) // Mul32 always sign-extends
				}
			case OpDiv32Reg: // == OpLd2BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitLoad(int64(pc), refund, dst, src, off, 2)
					} else {
						handled = false
					}
				} else {
					c.loadReg32(xRCX, src)
					c.x.testRR32(xRCX, xRCX)
					c.addBail(c.x.jccRel32(jccE), int64(pc), refund)
					canBail = true
					c.loadReg32(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR32(xRCX)
					c.emitStore32Result(dst, false)
				}
			case OpMod32Reg: // == OpLd8BReg under pqr+moveMem
				if f.pqr {
					if f.moveMem {
						canBail = c.emitLoad(int64(pc), refund, dst, src, off, 8)
					} else {
						handled = false
					}
				} else {
					c.loadReg32(xRCX, src)
					c.x.testRR32(xRCX, xRCX)
					c.addBail(c.x.jccRel32(jccE), int64(pc), refund)
					canBail = true
					c.loadReg32(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR32(xRCX)
					c.x.movRR32(xRAX, xRDX)
					c.emitStore32Result(dst, false)
				}

			// ---- 32-bit ALU ----
			case OpAdd32Imm:
				if dst < jitNumHwRegs {
					c.x.aluRI32(aluExtAdd, jitRegMap[dst], imm)
					if !f.explicitSext {
						c.x.movsxdRR(jitRegMap[dst], jitRegMap[dst])
					}
				} else {
					c.loadReg32(xRAX, dst)
					c.x.aluRI32(aluExtAdd, xRAX, imm)
					c.emitStore32Result(dst, !f.explicitSext)
				}
			case OpAdd32Reg:
				c.loadReg32(xRAX, dst)
				c.loadReg32(xRCX, src)
				c.x.aluRR32(0x01, xRAX, xRCX)
				c.emitStore32Result(dst, !f.explicitSext)
			case OpSub32Imm:
				if f.swapSub {
					c.x.movRI32(xRAX, uimm)
					c.loadReg32(xRCX, dst)
					c.x.aluRR32(0x29, xRAX, xRCX)
				} else {
					c.loadReg32(xRAX, dst)
					c.x.aluRI32(aluExtSub, xRAX, imm)
				}
				c.emitStore32Result(dst, !f.explicitSext)
			case OpSub32Reg:
				c.loadReg32(xRAX, dst)
				c.loadReg32(xRCX, src)
				c.x.aluRR32(0x29, xRAX, xRCX)
				c.emitStore32Result(dst, !f.explicitSext)
			case OpMul32Imm:
				c.loadReg32(xRAX, dst)
				c.x.imulRRI32(xRAX, xRAX, imm)
				c.emitStore32Result(dst, true) // Mul32 always sign-extends
			case OpOr32Imm:
				if dst < jitNumHwRegs {
					c.x.aluRI32(aluExtOr, jitRegMap[dst], imm)
				} else {
					c.loadReg32(xRAX, dst)
					c.x.aluRI32(aluExtOr, xRAX, imm)
					c.emitStore32Result(dst, false)
				}
			case OpOr32Reg:
				if dst < jitNumHwRegs && src < jitNumHwRegs {
					c.x.aluRR32(0x09, jitRegMap[dst], jitRegMap[src])
				} else {
					c.loadReg32(xRAX, dst)
					c.loadReg32(xRCX, src)
					c.x.aluRR32(0x09, xRAX, xRCX)
					c.emitStore32Result(dst, false)
				}
			case OpAnd32Imm:
				if dst < jitNumHwRegs {
					c.x.aluRI32(aluExtAnd, jitRegMap[dst], imm)
				} else {
					c.loadReg32(xRAX, dst)
					c.x.aluRI32(aluExtAnd, xRAX, imm)
					c.emitStore32Result(dst, false)
				}
			case OpAnd32Reg:
				if dst < jitNumHwRegs && src < jitNumHwRegs {
					c.x.aluRR32(0x21, jitRegMap[dst], jitRegMap[src])
				} else {
					c.loadReg32(xRAX, dst)
					c.loadReg32(xRCX, src)
					c.x.aluRR32(0x21, xRAX, xRCX)
					c.emitStore32Result(dst, false)
				}
			case OpXor32Imm:
				if dst < jitNumHwRegs {
					c.x.aluRI32(aluExtXor, jitRegMap[dst], imm)
				} else {
					c.loadReg32(xRAX, dst)
					c.x.aluRI32(aluExtXor, xRAX, imm)
					c.emitStore32Result(dst, false)
				}
			case OpXor32Reg:
				if dst < jitNumHwRegs && src < jitNumHwRegs {
					c.x.aluRR32(0x31, jitRegMap[dst], jitRegMap[src])
				} else {
					c.loadReg32(xRAX, dst)
					c.loadReg32(xRCX, src)
					c.x.aluRR32(0x31, xRAX, xRCX)
					c.emitStore32Result(dst, false)
				}
			case OpLsh32Imm:
				c.loadReg32(xRAX, dst)
				if sh := uint8(uimm & 31); sh != 0 {
					c.x.shiftRI32(shExtShl, xRAX, sh)
				}
				c.emitStore32Result(dst, false)
			case OpLsh32Reg:
				c.loadReg32(xRAX, dst)
				c.loadReg64(xRCX, src)
				c.x.shiftRCL32(shExtShl, xRAX)
				c.emitStore32Result(dst, false)
			case OpRsh32Imm:
				c.loadReg32(xRAX, dst)
				if sh := uint8(uimm & 31); sh != 0 {
					c.x.shiftRI32(shExtShr, xRAX, sh)
				}
				c.emitStore32Result(dst, false)
			case OpRsh32Reg:
				c.loadReg32(xRAX, dst)
				c.loadReg64(xRCX, src)
				c.x.shiftRCL32(shExtShr, xRAX)
				c.emitStore32Result(dst, false)
			case OpArsh32Imm:
				if uimm > 31 {
					handled = false
				} else {
					c.loadReg32(xRAX, dst)
					if uimm != 0 {
						c.x.shiftRI32(shExtSar, xRAX, uint8(uimm))
					}
					c.emitStore32Result(dst, false)
				}
			case OpArsh32Reg:
				c.loadReg32(xRCX, src)
				c.x.aluRI32(aluExtCmp, xRCX, 31)
				c.addBail(c.x.jccRel32(jccA), int64(pc), refund)
				canBail = true
				c.loadReg32(xRAX, dst)
				c.x.shiftRCL32(shExtSar, xRAX)
				c.emitStore32Result(dst, false)
			case OpMov32Imm:
				if dst < jitNumHwRegs {
					c.x.movRI32(jitRegMap[dst], uimm)
				} else {
					c.x.movRI32(xRAX, uimm)
					c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
				}
			case OpMov32Reg:
				// Mov32Reg sign-extends when explicitSext is true (opposite of Add32).
				c.loadReg32(xRAX, src)
				c.emitStore32Result(dst, f.explicitSext)
			case OpNeg32:
				if f.disableNeg {
					handled = false
				} else {
					c.loadReg32(xRAX, dst)
					c.x.negR32(xRAX)
					c.emitStore32Result(dst, true)
				}
			case OpDiv32Imm:
				if uimm == 0 {
					handled = false
				} else {
					c.x.movRI32(xRCX, uimm)
					c.loadReg32(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR32(xRCX)
					c.emitStore32Result(dst, false)
				}
			case OpMod32Imm:
				if uimm == 0 {
					handled = false
				} else {
					c.x.movRI32(xRCX, uimm)
					c.loadReg32(xRAX, dst)
					c.x.xorRR32(xRDX, xRDX)
					c.x.divR32(xRCX)
					c.x.movRR32(xRAX, xRDX)
					c.emitStore32Result(dst, false)
				}
			case OpLe:
				if disableLe {
					handled = false
				} else {
					switch uimm {
					case 16:
						if dst < jitNumHwRegs {
							c.x.movzxRR16(jitRegMap[dst], jitRegMap[dst])
						} else {
							c.x.movzxRM16(xRAX, xR15, jitRegDisp(dst))
							c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
						}
					case 32:
						if dst < jitNumHwRegs {
							c.x.movRR32(jitRegMap[dst], jitRegMap[dst])
						} else {
							c.x.movRM32(xRAX, xR15, jitRegDisp(dst))
							c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
						}
					case 64:
						// Little-endian 64-bit is a no-op on amd64.
					default:
						handled = false
					}
				}
			case OpBe:
				switch uimm {
				case 16:
					c.loadReg32(xRAX, dst)
					c.x.rol16Imm8(xRAX, 8)
					c.x.movzxRR16(xRAX, xRAX)
					c.emitStore32Result(dst, false)
				case 32:
					c.loadReg32(xRAX, dst)
					c.x.bswap32(xRAX)
					c.emitStore32Result(dst, false)
				case 64:
					if dst < jitNumHwRegs {
						c.x.bswap64(jitRegMap[dst])
					} else {
						c.x.movRM64(xRAX, xR15, jitRegDisp(dst))
						c.x.bswap64(xRAX)
						c.x.movMR64(xR15, jitRegDisp(dst), xRAX)
					}
				default:
					handled = false
				}

			// ---- 64-bit Jumps ----
			case OpJa:
				c.emitJumpTarget(0, int64(pc)+int64(off)+1)
			case OpJeqImm, OpJgtImm, OpJgeImm, OpJltImm, OpJleImm, OpJneImm,
				OpJsgtImm, OpJsgeImm, OpJsltImm, OpJsleImm:
				c.emitAlu64Imm(aluExtCmp, dst, imm)
				c.emitJumpTarget(jccForOp(op), int64(pc)+int64(off)+1)
			case OpJsetImm:
				if dst < jitNumHwRegs {
					c.x.testRI64(jitRegMap[dst], imm)
				} else {
					c.x.testMI64(xR15, jitRegDisp(dst), imm)
				}
				c.emitJumpTarget(jccNE, int64(pc)+int64(off)+1)
			case OpJeqReg, OpJgtReg, OpJgeReg, OpJltReg, OpJleReg, OpJneReg,
				OpJsgtReg, OpJsgeReg, OpJsltReg, OpJsleReg:
				c.emitAlu64Reg(0x39, dst, src)
				c.emitJumpTarget(jccForOp(op), int64(pc)+int64(off)+1)
			case OpJsetReg:
				if dst < jitNumHwRegs && src < jitNumHwRegs {
					c.x.testRR64(jitRegMap[dst], jitRegMap[src])
				} else {
					c.loadReg64(xRAX, dst)
					c.loadReg64(xRCX, src)
					c.x.testRR64(xRAX, xRCX)
				}
				c.emitJumpTarget(jccNE, int64(pc)+int64(off)+1)

			// ---- Calls & Exits ----
			case OpCall:
				target := int64(-1)
				if f.staticSyscalls {
					if src == 1 {
						t := int64(pc) + int64(imm) + 1
						if t >= 0 && t < int64(n) {
							target = t
						}
					}
				} else if hasFC {
					if t := fastCalls[pc]; t >= 0 && int(t) < n {
						target = int64(t)
					}
				}
				if target < 0 {
					if (!f.staticSyscalls || src == 0) && refund == 1 {
						switch uimm {
						case jitHashMemcpy:
							c.x.movRI32(xRAX, uint32(pc))
							c.memcpyFixups = append(c.memcpyFixups, c.x.callRel32())
							canBail = true
						case jitHashMemset:
							c.x.movRI32(xRAX, uint32(pc))
							c.memsetFixups = append(c.memsetFixups, c.x.callRel32())
							canBail = true
						case jitHashMemcmp:
							c.x.movRI32(xRAX, uint32(pc))
							c.memcmpFixups = append(c.memcmpFixups, c.x.callRel32())
							canBail = true
						default:
							handled = false
						}
					} else {
						handled = false
					}
				} else {
					if refund != 1 {
						panic("sbpf jit: OpCall must terminate basic block")
					}
					// Compact 15-byte call site: MOV $pc, EAX; CALL sharedCallPush; JMP target.
					c.x.movRI32(xRAX, uint32(pc))
					c.callFixups = append(c.callFixups, c.x.callRel32())
					canBail = true
					c.emitJumpTarget(0, target)
				}
			case OpExit:
				if refund != 1 {
					panic("sbpf jit: OpExit must terminate basic block")
				}
				// Compact 10-byte exit site: MOV $pc, EAX; JMP sharedExit.
				c.x.movRI32(xRAX, uint32(pc))
				c.exitFixups = append(c.exitFixups, c.x.jmpRel32())
				canBail = true

			default:
				handled = false
			}

			if !handled {
				c.emitBailInline(int64(pc), refund)
				canBail = true
			}

			prevCanBail = canBail
			idxInBlock++
			pc = nextPC
		}

		// If the last block fell off the end of text without jumping, return pc=n.
		if end == n {
			c.x.movRI32(xRAX, uint32(n))
			c.x.ret()
		}
		start = end
	}

	// EOF sentinel block at pc = n.
	c.blockOffs[n] = c.x.pos()
	c.x.movRI32(xRAX, uint32(n))
	c.x.ret()

	// Shared 1-byte RET for Exit returning an OOB or unmapped RetAddr in RAX.
	c.oobRaxOff = c.x.pos()
	c.x.ret()

	// Emit shared OpCall frame-push helper once per module (saves ~70B per call site).
	// Entered via CALL rel32 (so RSP is shifted by +8: 16(RSP)=stack, 32(RSP)=scratch, RAX=pc).
	if len(c.callFixups) > 0 {
		callHelperOff := c.x.pos()
		for _, p := range c.callFixups {
			c.x.patchRel32(p, callHelperOff)
		}
		c.x.movRM64(xRCX, xRSP, 16)                          // RCX = stack
		c.x.movRM64(xRDX, xRCX, jitOffStackShadow+8)         // RDX = oldLen
		c.x.aluRM64(0x3B, xRDX, xRCX, jitOffStackShadow+16)  // CMPQ oldLen, cap
		bailOvf := c.x.jccRel32(jccGE)                       // JGE overflow
		c.x.movMR64(xRSP, 32, xRAX)                          // save pc in scratch
		c.x.movRR64(xRAX, xRDX)                              // RAX = oldLen
		c.x.shiftRI64(shExtShl, xRDX, 6)                     // oldLen * 64
		c.x.aluRM64(0x03, xRDX, xRCX, jitOffStackShadow)     // RDX = &shadow[oldLen]
		c.x.aluRI64(aluExtAdd, xRAX, 1)                      // RAX = oldLen + 1
		c.x.movMR64(xRCX, jitOffStackShadow+8, xRAX)         // shadow.len = oldLen + 1
		c.x.aluRM64(0x3B, xRAX, xRCX, jitOffStackMaxDepth)   // CMPQ oldLen+1, maxDepth
		skipMax := c.x.jccRel8(jccLE)
		c.x.movMR64(xRCX, jitOffStackMaxDepth, xRAX)
		c.x.patchRel8(skipMax, c.x.pos())
		if !dynamicStackFrames && !writesR10 {
			// Mark new frame page (oldLen) dirty once on call so unchecked r10 stores skip dirty-bit ops.
			c.x.leaRM64(xRCX, xRAX, -1) // RCX = oldLen (1..63)
			c.x.movRI32(xRAX, 1)
			c.x.shiftRCL64(shExtShl, xRAX)
			c.x.aluMR64(0x09, xR12, jitStackRegOff+jitOffRegDirty, xRAX)
		}
		// Save NVRegs (r6..r9 contiguous at 48(R15)..79(R15)) via 2x SSE2 MOVDQU.
		c.x.movdquXM(0, xR15, jitRegDisp(6))
		c.x.movdquMX(xRDX, jitOffFrameNVRegs, 0)
		c.x.movdquXM(1, xR15, jitRegDisp(8))
		c.x.movdquMX(xRDX, jitOffFrameNVRegs+16, 1)
		c.x.movRM64(xRAX, xR15, jitRegDisp(10))
		c.x.movMR64(xRDX, jitOffFrameFramePtr, xRAX)
		c.x.movRM64(xRAX, xRSP, 32)
		c.x.aluRI64(aluExtAdd, xRAX, 1)
		c.x.movMR64(xRDX, jitOffFrameRetAddr, xRAX)
		if !dynamicStackFrames {
			c.x.aluMI64(aluExtAdd, xR15, jitRegDisp(10), StackFrameSize)
			c.x.aluRI64(aluExtAdd, xR11, StackFrameSize)
		}
		c.x.ret()
		// Overflow: pop helper return address, refund 1 CU, return RAX=pc to runJitLoop.
		c.x.patchRel32(bailOvf, c.x.pos())
		c.x.aluRI64(aluExtAdd, xRSP, 8)
		c.x.aluRI64(aluExtAdd, xR13, 1)
		c.x.ret()
	}

	// Emit shared OpExit frame-pop helper once per module (saves ~80B per exit site).
	// Entered via JMP rel32 (8(RSP)=stack, 16(RSP)=pcTable, RAX=pc).
	if len(c.exitFixups) > 0 {
		exitHelperOff := c.x.pos()
		for _, p := range c.exitFixups {
			c.x.patchRel32(p, exitHelperOff)
		}
		c.x.movRM64(xRCX, xRSP, 8)                         // RCX = stack
		c.x.movRM64(xRDX, xRCX, jitOffStackShadow+8)       // RDX = len(shadow)
		c.x.aluRI64(aluExtCmp, xRDX, 1)                    // len <= 1 (entry frame)?
		bailEntry := c.x.jccRel32(jccLE)
		c.x.aluRI64(aluExtSub, xRDX, 1)                    // RDX = len - 1
		c.x.movMR64(xRCX, jitOffStackShadow+8, xRDX)       // shadow.len = len - 1
		c.x.shiftRI64(shExtShl, xRDX, 6)                   // (len-1) * 64
		c.x.aluRM64(0x03, xRDX, xRCX, jitOffStackShadow)   // RDX = &shadow[len-1]
		// Restore r6..r9 via 2x SSE2 MOVDQU.
		c.x.movdquXM(0, xRDX, jitOffFrameNVRegs)
		c.x.movdquMX(xR15, jitRegDisp(6), 0)
		c.x.movdquXM(1, xRDX, jitOffFrameNVRegs+16)
		c.x.movdquMX(xR15, jitRegDisp(8), 1)
		// Restore r10 and refresh pinned hostR10 (R11).
		c.x.movRM64(xRAX, xRDX, jitOffFrameFramePtr)
		c.x.movMR64(xR15, jitRegDisp(10), xRAX)
		if !dynamicStackFrames && !writesR10 {
			c.x.aluRI64(aluExtSub, xR11, StackFrameSize)
		}
		c.x.movRM64(xRAX, xRDX, jitOffFrameRetAddr)        // RAX = RetAddr
		c.x.aluRI64(aluExtCmp, xRAX, int32(n))             // unsigned >= n?
		c.oobFixups = append(c.oobFixups, jitFixup{patchOff: c.x.jccRel32(jccAE), targetPC: -1 << 62})
		c.x.movRM64(xRCX, xRSP, 16)                        // RCX = pcTable
		// MOVQ (RCX)(RAX*8), RDX
		c.x.rex(true, xRDX, xRAX, xRCX)
		c.x.u8(0x8B)
		c.x.u8(modRM(0, xRDX, 4))
		c.x.u8((3 << 6) | ((xRAX & 7) << 3) | (xRCX & 7))
		c.x.testRR64(xRDX, xRDX)
		c.oobFixups = append(c.oobFixups, jitFixup{patchOff: c.x.jccRel32(jccE), targetPC: -1 << 62})
		// JMP RDX (FF /4)
		c.x.rex(false, 0, 0, xRDX)
		c.x.u8(0xFF)
		c.x.u8(modRM(3, 4, xRDX))
		// Entry frame exit: refund 1 CU and return RAX=pc to runJitLoop.
		c.x.patchRel32(bailEntry, c.x.pos())
		c.x.aluRI64(aluExtAdd, xR13, 1)
		c.x.ret()
	}

	// Emit shared in-JIT 8-entry InputRegion cache lookup helpers (zero Go bailouts
	// when programs alternate across multiple accounts inside VaddrInput).
	var inMissReadOff, inMissWriteOff int
	hasMemSyscalls := len(c.memcpyFixups) > 0 || len(c.memsetFixups) > 0 || len(c.memcmpFixups) > 0
	if len(c.inMisses) > 0 || hasMemSyscalls {
		emitInputMissHelper := func(lenOff int32) int {
			off := c.x.pos()
			// Inputs: RAX = uint32(vma) - uint32(regions[win].start), RCX = &regions[win], RDX = size.
			// Stack after CALL (safe at both 1-level and 2-level nested CALL from sharedMem*):
			// 40(RSP)=scratch0 (S0+24 at 1-lvl, S0+16 at 2-lvl), 48(RSP)=scratch1 (S0+32 / S0+24).
			c.x.aluRR64(0x29, xRCX, xR12)                            // RCX = win * 64
			c.x.aluRI64(aluExtCmp, xRCX, jitInputRegOff)             // win == 4 (VaddrInput)?
			fail1 := c.x.jccRel32(jccNE)
			c.x.aluRM32(0x03, xRAX, xR12, jitInputRegOff+jitOffRegStart) // EAX = uint32(vma) (zero-ext to 64)
			c.x.movRM64(xRCX, xR12, jitInCacheCountOff)              // RCX = inCacheCount
			c.x.testRR64(xRCX, xRCX)
			fail2 := c.x.jccRel32(jccE)
			c.x.movMR64(xRSP, 40, xRAX)                              // 40(RSP) = offset
			c.x.movMR64(xRSP, 48, xRDX)                              // 48(RSP) = size
			c.x.shiftRI64(shExtShl, xRCX, 6)                         // RCX = count * 64
			c.x.leaRM64(xRDX, xR12, jitInCacheOff)                   // RDX = &inCache[0]
			c.x.aluRR64(0x01, xRCX, xRDX)                            // RCX = &inCache[count]
			loopOff := c.x.pos()
			c.x.movRM64(xRAX, xRSP, 40)                              // RAX = offset
			c.x.aluRM64(0x2B, xRAX, xRDX, jitOffRegStart)            // RAX = offset - entry.start; CF=1 if <
			next1 := c.x.jccRel8(jccB)
			c.x.aluRM64(0x03, xRAX, xRSP, 48)                        // RAX = (offset - entry.start) + size
			c.x.aluRM64(0x3B, xRAX, xRDX, lenOff)                    // CMPQ RAX, entry.rlen/wlen
			hitJmp := c.x.jccRel8(jccBE)
			c.x.patchRel8(next1, c.x.pos())
			c.x.aluRI64(aluExtAdd, xRDX, 64)
			c.x.aluRR64(0x39, xRDX, xRCX)                            // CMPQ RDX, end
			c.x.patchRel32(c.x.jccRel32(jccB), loopOff)
			// Miss: return RAX = 0.
			failOff := c.x.pos()
			c.x.patchRel32(fail1, failOff)
			c.x.patchRel32(fail2, failOff)
			c.x.xorRR32(xRAX, xRAX)
			c.x.ret()
			// Hit: RDX = &inCache[i], RAX = (offset - entry.start) + size.
			c.x.patchRel8(hitJmp, c.x.pos())
			c.x.aluRM64(0x2B, xRAX, xRSP, 48)                        // RAX = offset - entry.start
			c.x.aluRM64(0x03, xRAX, xRDX, jitOffRegBase)             // RAX = entry.base + off
			// Swap inCache[i] ([RDX]) with regions[4] ([R12+256]) via 4x SSE2 MOVDQU.
			for k := uint8(0); k < 4; k++ {
				c.x.movdquXM(k, xRDX, int32(k)*16)
			}
			for k := uint8(0); k < 4; k++ {
				c.x.movdquXM(4+k, xR12, jitInputRegOff+int32(k)*16)
			}
			for k := uint8(0); k < 4; k++ {
				c.x.movdquMX(xRDX, int32(k)*16, 4+k)
			}
			for k := uint8(0); k < 4; k++ {
				c.x.movdquMX(xR12, jitInputRegOff+int32(k)*16, k)
			}
			c.x.ret()
			return off
		}
		inMissReadOff = emitInputMissHelper(jitOffRegRlen)
		inMissWriteOff = emitInputMissHelper(jitOffRegWlen)

		for _, m := range c.inMisses {
			c.x.patchRel32(m.patchOff, c.x.pos())
			c.x.movRI32(xRDX, m.span)
			callOff := c.x.callRel32()
			if m.isStore {
				c.x.patchRel32(callOff, inMissWriteOff)
			} else {
				c.x.patchRel32(callOff, inMissReadOff)
			}
			c.x.testRR64(xRAX, xRAX)
			if !m.coalesced {
				bailJmp := c.x.jccRel8(jccE)
				if m.isStore {
					c.emitRawStore(xRAX, 0, m.isImm, m.regSbf, m.imm, int(m.size))
				} else {
					c.emitRawLoad(m.regSbf, xRAX, 0, int(m.size))
				}
				c.x.patchRel32(c.x.jmpRel32(), m.resumeOff)
				c.x.patchRel8(bailJmp, c.x.pos())
			} else {
				bailJmp := c.x.jccRel8(jccE)
				c.x.movRR64(xRDX, xRAX)
				c.x.patchRel32(c.x.jmpRel32(), m.resumeOff)
				c.x.patchRel8(bailJmp, c.x.pos())
			}
			c.emitBailInline(m.pc, m.refund)
		}
	}

	// Helper to emit guest->host translation inside sharedMemcpy/Memset/Memcmp.
	// Inputs: guestAddr in addrReg (RSI/RDI/R9), len in lenReg (R8) or imm4 (when lenReg==0).
	// Output: hostAddr in RAX. Clobbers RAX, RCX, RDX. Jumps to bailPatches on miss/OOB.
	// Uses stack slots 24(RSP)/32(RSP) only via nested CALL to inMissRead/Write; never touches 48..88(RSP).
	emitHelperTranslate := func(addrReg uint8, lenReg uint8, write bool, bailPatches *[]int) {
		lenOff := jitOffRegRlen
		missHelper := inMissReadOff
		if write {
			lenOff = jitOffRegWlen
			missHelper = inMissWriteOff
		}
		c.x.movRR64(xRAX, addrReg)
		c.x.movRR64(xRCX, xRAX)
		c.x.shiftRI64(shExtShr, xRCX, 32)
		c.x.aluRI64(aluExtCmp, xRCX, int32(numFastRegions))
		*bailPatches = append(*bailPatches, c.x.jccRel32(jccAE))
		c.x.shiftRI64(shExtShl, xRCX, 6)
		c.x.aluRR64(0x01, xRCX, xR12)
		c.x.aluRM32(0x2B, xRAX, xRCX, jitOffRegStart) // EAX = uint32(addr) - uint32(start)
		if lenReg == 0 {
			c.x.leaRM64(xRDX, xRAX, 4)
		} else {
			c.x.movRR64(xRDX, xRAX)
			c.x.aluRR64(0x01, xRDX, lenReg) // RDX = off + n
		}
		c.x.aluRM64(0x3B, xRDX, xRCX, lenOff)
		missJmp := c.x.jccRel8(jccA)
		// Fast hit: RAX = off, RCX = &regions[win].
		if write {
			c.x.movRR64(xRDX, xRAX)
			c.x.aluRM64(0x03, xRDX, xRCX, jitOffRegBase) // RDX = hostAddr
			c.x.shiftRI64(shExtShr, xRAX, 12)
			c.x.aluRM64(0x3B, xRAX, xRCX, jitOffRegFullStart)
			skipDirty := c.x.jccRel8(jccAE)
			c.x.movMR64(xRSP, 32, xRCX)
			c.x.movRR32(xRCX, xRAX)
			c.x.movRI32(xRAX, 3)
			c.x.shiftRCL64(shExtShl, xRAX)
			c.x.movRM64(xRCX, xRSP, 32)
			c.x.aluMR64(0x09, xRCX, jitOffRegDirty, xRAX)
			c.x.patchRel8(skipDirty, c.x.pos())
			c.x.movRR64(xRAX, xRDX)
		} else {
			c.x.aluRM64(0x03, xRAX, xRCX, jitOffRegBase) // RAX = hostAddr
		}
		doneJmp := c.x.jmpRel32()
		// Cold in-JIT inCache lookup (VaddrInput):
		c.x.patchRel8(missJmp, c.x.pos())
		if lenReg == 0 {
			c.x.movRI32(xRDX, 4)
		} else {
			c.x.movRR64(xRDX, lenReg)
		}
		c.x.patchRel32(c.x.callRel32(), missHelper)
		c.x.testRR64(xRAX, xRAX)
		*bailPatches = append(*bailPatches, c.x.jccRel32(jccE))
		c.x.patchRel32(doneJmp, c.x.pos())
	}

	// Emit shared in-JIT sol_memcpy_(r1=dst[RSI], r2=src[RDI], r3=n[R8]) helper.
	if len(c.memcpyFixups) > 0 {
		off := c.x.pos()
		for _, p := range c.memcpyFixups {
			c.x.patchRel32(p, off)
		}
		var earlyBails []int
		c.x.aluMI64(aluExtCmp, xR12, jitFastMemOff, 0)
		earlyBails = append(earlyBails, c.x.jccRel32(jccE))
		c.x.aluRI64(aluExtCmp, xR8, 2500) // n < 2500 => cost == 10 CU
		earlyBails = append(earlyBails, c.x.jccRel32(jccAE))
		c.x.aluRI64(aluExtCmp, xR13, 10)
		earlyBails = append(earlyBails, c.x.jccRel32(jccB))
		// Non-overlap check: (dst - src) >= n && (src - dst) >= n (unsigned).
		c.x.movRR64(xRCX, xRSI)
		c.x.aluRR64(0x29, xRCX, xRDI)
		c.x.aluRR64(0x39, xRCX, xR8)
		earlyBails = append(earlyBails, c.x.jccRel32(jccB))
		c.x.movRR64(xRCX, xRDI)
		c.x.aluRR64(0x29, xRCX, xRSI)
		c.x.aluRR64(0x39, xRCX, xR8)
		earlyBails = append(earlyBails, c.x.jccRel32(jccB))
		// Zero length: charge 10 CU, r0 = 0, return.
		c.x.testRR64(xR8, xR8)
		zeroJmp := c.x.jccRel32(jccE)
		c.x.movMR64(xRSP, 56, xRAX) // save pc
		var lateBails []int
		emitHelperTranslate(xRSI, xR8, true, &lateBails)  // translate dst (write)
		c.x.movMR64(xRSP, 64, xRAX)                       // 56(RSP) = hostDst
		emitHelperTranslate(xRDI, xR8, false, &lateBails) // translate src (read) -> RAX = hostSrc
		// Save RSI/RDI, run REP MOVSB, restore RSI/RDI.
		c.x.movMR64(xRSP, 88, xRSI)
		c.x.movMR64(xRSP, 96, xRDI)
		c.x.movRM64(xRDI, xRSP, 64) // RDI = hostDst
		c.x.movRR64(xRSI, xRAX)     // RSI = hostSrc
		c.x.movRR64(xRCX, xR8)      // RCX = n
		c.x.repMovsb()
		c.x.movRM64(xRSI, xRSP, 88)
		c.x.movRM64(xRDI, xRSP, 96)
		c.x.patchRel32(zeroJmp, c.x.pos())
		c.x.aluRI64(aluExtSub, xR13, 10)
		c.x.xorRR32(xRBX, xRBX) // r0 = 0
		c.x.ret()
		// Late bail: restore pc from 48(RSP), fall into early bail.
		lateOff := c.x.pos()
		for _, bp := range lateBails {
			c.x.patchRel32(bp, lateOff)
		}
		c.x.movRM64(xRAX, xRSP, 56)
		earlyOff := c.x.pos()
		for _, bp := range earlyBails {
			c.x.patchRel32(bp, earlyOff)
		}
		c.x.aluRI64(aluExtAdd, xRSP, 8) // pop helper return addr
		c.x.aluRI64(aluExtAdd, xR13, 1) // refund 1 CU for OpCall
		c.x.ret()
	}

	// Emit shared in-JIT sol_memset_(r1=dst[RSI], r2=c[RDI], r3=n[R8]) helper.
	if len(c.memsetFixups) > 0 {
		off := c.x.pos()
		for _, p := range c.memsetFixups {
			c.x.patchRel32(p, off)
		}
		var earlyBails []int
		c.x.aluMI64(aluExtCmp, xR12, jitFastMemOff, 0)
		earlyBails = append(earlyBails, c.x.jccRel32(jccE))
		c.x.aluRI64(aluExtCmp, xR8, 2500)
		earlyBails = append(earlyBails, c.x.jccRel32(jccAE))
		c.x.aluRI64(aluExtCmp, xR13, 10)
		earlyBails = append(earlyBails, c.x.jccRel32(jccB))
		c.x.testRR64(xR8, xR8)
		zeroJmp := c.x.jccRel32(jccE)
		c.x.movMR64(xRSP, 56, xRAX)
		var lateBails []int
		emitHelperTranslate(xRSI, xR8, true, &lateBails) // RAX = hostDst
		c.x.movMR64(xRSP, 96, xRDI)                      // save RDI (c)
		c.x.movRR64(xRCX, xR8)                           // RCX = n
		c.x.movRR64(xRDX, xRDI)                          // RDX = c
		c.x.movRR64(xRDI, xRAX)                          // RDI = hostDst
		c.x.movRR32(xRAX, xRDX)                          // AL = byte(c)
		c.x.repStosb()
		c.x.movRM64(xRDI, xRSP, 96)
		c.x.patchRel32(zeroJmp, c.x.pos())
		c.x.aluRI64(aluExtSub, xR13, 10)
		c.x.xorRR32(xRBX, xRBX)
		c.x.ret()
		lateOff := c.x.pos()
		for _, bp := range lateBails {
			c.x.patchRel32(bp, lateOff)
		}
		c.x.movRM64(xRAX, xRSP, 56)
		earlyOff := c.x.pos()
		for _, bp := range earlyBails {
			c.x.patchRel32(bp, earlyOff)
		}
		c.x.aluRI64(aluExtAdd, xRSP, 8)
		c.x.aluRI64(aluExtAdd, xR13, 1)
		c.x.ret()
	}

	// Emit shared in-JIT sol_memcmp_(r1=s1[RSI], r2=s2[RDI], r3=n[R8], r4=resPtr[R9]) helper.
	if len(c.memcmpFixups) > 0 {
		off := c.x.pos()
		for _, p := range c.memcmpFixups {
			c.x.patchRel32(p, off)
		}
		var earlyBails []int
		c.x.aluMI64(aluExtCmp, xR12, jitFastMemOff, 0)
		earlyBails = append(earlyBails, c.x.jccRel32(jccE))
		c.x.aluRI64(aluExtCmp, xR8, 2500)
		earlyBails = append(earlyBails, c.x.jccRel32(jccAE))
		c.x.aluRI64(aluExtCmp, xR13, 10)
		earlyBails = append(earlyBails, c.x.jccRel32(jccB))
		c.x.movMR64(xRSP, 56, xRAX) // save pc
		var lateBails []int
		c.x.testRR64(xR8, xR8)
		nZeroJmp := c.x.jccRel32(jccE)
		emitHelperTranslate(xRSI, xR8, false, &lateBails) // s1
		c.x.movMR64(xRSP, 64, xRAX)
		emitHelperTranslate(xRDI, xR8, false, &lateBails) // s2
		c.x.movMR64(xRSP, 72, xRAX)
		emitHelperTranslate(xR9, 0, true, &lateBails)     // resPtr (4 bytes, write)
		c.x.movMR64(xRSP, 80, xRAX)
		// Save RSI/RDI and compare 8 bytes at a time, then 1 byte at a time.
		c.x.movMR64(xRSP, 88, xRSI)
		c.x.movMR64(xRSP, 96, xRDI)
		c.x.movRM64(xRSI, xRSP, 64) // hostS1
		c.x.movRM64(xRDI, xRSP, 72) // hostS2
		c.x.movRR64(xRCX, xR8)      // remaining bytes
		qLoop := c.x.pos()
		c.x.aluRI64(aluExtCmp, xRCX, 8)
		toByte := c.x.jccRel8(jccB)
		c.x.movRM64(xRAX, xRSI, 0)
		c.x.aluRM64(0x3B, xRAX, xRDI, 0) // CMPQ RAX, [RDI]
		toByteDiff := c.x.jccRel8(jccNE)
		c.x.aluRI64(aluExtAdd, xRSI, 8)
		c.x.aluRI64(aluExtAdd, xRDI, 8)
		c.x.aluRI64(aluExtSub, xRCX, 8)
		c.x.patchRel32(c.x.jmpRel32(), qLoop)
		// Byte loop: find first differing byte or reach RCX==0.
		bLoop := c.x.pos()
		c.x.patchRel8(toByte, bLoop)
		c.x.patchRel8(toByteDiff, bLoop)
		c.x.testRR64(xRCX, xRCX)
		equalJmp := c.x.jccRel8(jccE)
		c.x.movzxRM8(xRAX, xRSI, 0)
		c.x.movzxRM8(xRDX, xRDI, 0)
		c.x.aluRR32(0x29, xRAX, xRDX) // EAX = int32(a[i]) - int32(b[i])
		doneDiff := c.x.jccRel8(jccNE)
		c.x.aluRI64(aluExtAdd, xRSI, 1)
		c.x.aluRI64(aluExtAdd, xRDI, 1)
		c.x.aluRI64(aluExtSub, xRCX, 1)
		c.x.patchRel32(c.x.jmpRel32(), bLoop)
		c.x.patchRel8(equalJmp, c.x.pos())
		c.x.xorRR32(xRAX, xRAX)
		c.x.patchRel8(doneDiff, c.x.pos())
		c.x.movRM64(xRDX, xRSP, 80) // hostResPtr
		c.x.movMR32(xRDX, 0, xRAX)  // *resPtr = int32(diff)
		c.x.movRM64(xRSI, xRSP, 88)
		c.x.movRM64(xRDI, xRSP, 96)
		finishCmp := c.x.jmpRel32()
		// n == 0 path: skip s1/s2 translate, still translate resPtr (4 bytes) and store 0.
		c.x.patchRel32(nZeroJmp, c.x.pos())
		emitHelperTranslate(xR9, 0, true, &lateBails)
		c.x.movMI32(xRAX, 0, 0)
		c.x.patchRel32(finishCmp, c.x.pos())
		c.x.aluRI64(aluExtSub, xR13, 10)
		c.x.xorRR32(xRBX, xRBX)
		c.x.ret()
		lateOff := c.x.pos()
		for _, bp := range lateBails {
			c.x.patchRel32(bp, lateOff)
		}
		c.x.movRM64(xRAX, xRSP, 56)
		earlyOff := c.x.pos()
		for _, bp := range earlyBails {
			c.x.patchRel32(bp, earlyOff)
		}
		c.x.aluRI64(aluExtAdd, xRSP, 8)
		c.x.aluRI64(aluExtAdd, xR13, 1)
		c.x.ret()
	}

	// Emit cold bail stubs (refund CU + MOV pc, RAX + RET).
	for _, b := range c.bails {
		c.x.patchRel32(b.patchOff, c.x.pos())
		c.emitBailInline(b.pc, b.refund)
	}

	// Emit cold OOB jump target stubs.
	for _, o := range c.oobFixups {
		if o.targetPC == -1<<62 {
			c.x.patchRel32(o.patchOff, c.oobRaxOff)
			continue
		}
		c.x.patchRel32(o.patchOff, c.x.pos())
		c.x.movRI64(xRAX, uint64(o.targetPC))
		c.x.ret()
	}

	// Patch all in-bounds branch/call fixups.
	for _, fx := range c.fixups {
		off := c.blockOffs[fx.targetPC]
		if off < 0 {
			return nil, fmt.Errorf("sbpf jit: missing block header for pc %d", fx.targetPC)
		}
		c.x.patchRel32(fx.patchOff, off)
	}

	// Emit cold re-entry stubs for post-bail PCs inside basic blocks.
	if cap(c.reentryOffs) < len(c.reentries) {
		c.reentryOffs = make([]int, len(c.reentries))
	} else {
		c.reentryOffs = c.reentryOffs[:len(c.reentries)]
	}
	reentryOffs := c.reentryOffs
	for i, re := range c.reentries {
		reentryOffs[i] = c.x.pos()
		c.x.aluRI64(aluExtSub, xR13, re.remCount)
		bailJmp := c.x.jccRel8(jccB)
		bodyJmp := c.x.jmpRel32()
		c.x.patchRel32(bodyJmp, re.bodyOff)
		c.x.patchRel8(bailJmp, c.x.pos())
		c.x.aluRI64(aluExtAdd, xR13, re.remCount)
		c.x.movRI32(xRAX, uint32(re.pc))
		c.x.ret()
	}

	if c.x.err != nil {
		return nil, c.x.err
	}
	if len(c.x.b) > jitMaxCodeBytes {
		return nil, fmt.Errorf("sbpf jit: compiled code size %d exceeds limit %d", len(c.x.b), jitMaxCodeBytes)
	}
	if len(c.inMisses) > jitMaxInMisses {
		return nil, fmt.Errorf("sbpf jit: inMiss stub count %d exceeds limit %d", len(c.inMisses), jitMaxInMisses)
	}

	// Place code into refcounted dual-mapped W^X arena (zero mprotect/TLB shootdown).
	base, slab, ownedMem, err := allocJitCode(c.x.b)
	if err != nil {
		return nil, err
	}

	pcTable := make([]uintptr, n+1)
	for pc := 0; pc <= n; pc++ {
		if off := c.blockOffs[pc]; off >= 0 {
			pcTable[pc] = base + uintptr(off)
		}
	}
	for i, re := range c.reentries {
		if pcTable[re.pc] == 0 {
			pcTable[re.pc] = base + uintptr(reentryOffs[i])
		}
	}

	jc := &jitCode{
		mem:       ownedMem,
		base:      base,
		pcTable:   pcTable,
		codeLen:   len(c.x.b),
		textLen:   n,
		fastStack: !dynamicStackFrames && !writesR10,
	}
	if slab != nil {
		runtime.AddCleanup(jc, func(s *jitSlab) { s.release() }, slab)
	} else if ownedMem != nil {
		runtime.AddCleanup(jc, munmapJit, ownedMem)
	}
	return jc, nil
}

func jccForOp(op uint8) uint8 {
	switch op {
	case OpJeqImm, OpJeqReg:
		return jccE
	case OpJneImm, OpJneReg:
		return jccNE
	case OpJgtImm, OpJgtReg:
		return jccA
	case OpJgeImm, OpJgeReg:
		return jccAE
	case OpJltImm, OpJltReg:
		return jccB
	case OpJleImm, OpJleReg:
		return jccBE
	case OpJsgtImm, OpJsgtReg:
		return jccG
	case OpJsgeImm, OpJsgeReg:
		return jccGE
	case OpJsltImm, OpJsltReg:
		return jccL
	case OpJsleImm, OpJsleReg:
		return jccLE
	}
	panic(fmt.Sprintf("sbpf jit: unexpected jcc op %#x", op))
}

type jitCompileJob struct {
	p         *Program
	f         fastFlags
	jmp32     bool
	disableLe bool
	fastCalls []int32
	dyn       int
	hasFC     int
}

var (
	jitWorkersOnce sync.Once
	jitWorkCh      chan jitCompileJob
)

func (c *jitCompiler) shrinkScratch() {
	c.text = nil
	c.fastCalls = nil
	if cap(c.x.b) > 256<<10 {
		c.x.b = nil
	}
	if cap(c.blockOffs) > 32768 {
		c.blockOffs = nil
	}
	if cap(c.isBlock) > 32768 {
		c.isBlock = nil
	}
	if cap(c.fixups) > 4096 {
		c.fixups = nil
	}
	if cap(c.bails) > 4096 {
		c.bails = nil
	}
	if cap(c.reentries) > 4096 {
		c.reentries = nil
	}
	if cap(c.reentryOffs) > 4096 {
		c.reentryOffs = nil
	}
	if cap(c.inMisses) > 4096 {
		c.inMisses = nil
	}
	if cap(c.oobFixups) > 1024 {
		c.oobFixups = nil
	}
	if cap(c.callFixups) > 1024 {
		c.callFixups = nil
	}
	if cap(c.exitFixups) > 1024 {
		c.exitFixups = nil
	}
	if cap(c.memcpyFixups) > 1024 {
		c.memcpyFixups = nil
	}
	if cap(c.memsetFixups) > 1024 {
		c.memsetFixups = nil
	}
	if cap(c.memcmpFixups) > 1024 {
		c.memcmpFixups = nil
	}
}

func startJitWorkers() {
	jitWorkCh = make(chan jitCompileJob, 512)
	for range 4 {
		go func() {
			var c jitCompiler
			for job := range jitWorkCh {
				jc, err := c.compile(
					job.p.Text, job.f, job.jmp32, job.disableLe,
					job.fastCalls, job.p.Funcs, job.dyn == 1, job.p.Entrypoint,
				)
				if err == nil && jc != nil {
					job.p.jitCode[job.dyn][job.hasFC].Store(jc)
				}
				job.p.jitState[job.dyn][job.hasFC].Store(2)
				c.shrinkScratch()
			}
		}()
	}
}

func (ip *Interpreter) jitProgram(f fastFlags) *jitCode {
	if !useJitLoop || len(ip.text) == 0 {
		return nil
	}
	p := ip.program
	if asmRegionsHaveGaps(&ip.regions) || p == nil || ip.sbpfVersion != p.SbpfVersion ||
		len(p.Text) != len(ip.text) || &p.Text[0] != &ip.text[0] ||
		cap(ip.stack.shadow) > StackMax/StackFrameSize {
		return nil
	}
	sr := &ip.regions[VaddrStack>>32]
	if sr.rlen != StackMax || sr.wlen != StackMax || sr.start != 0 || sr.fullStart != VaddrStack {
		return nil
	}
	dyn := 0
	if ip.stack.dynamicStackFrames {
		dyn = 1
	}
	hasFC := 0
	if len(ip.fastCalls) == len(ip.text) && len(ip.fastCalls) > 0 {
		hasFC = 1
	}
	// Hot path: single atomic load (~0.3 ns).
	if jc := p.jitCode[dyn][hasFC].Load(); jc != nil {
		return jc
	}
	if jitSyncCompile {
		if p.jitState[dyn][hasFC].CompareAndSwap(0, 1) {
			jc, err := compileJit(p.Text, f, ip.sbpfVersion.EnableJmp32(), ip.sbpfVersion.DisableLe(), ip.fastCalls, p.Funcs, dyn == 1, p.Entrypoint)
			if err == nil && jc != nil {
				p.jitCode[dyn][hasFC].Store(jc)
			}
			p.jitState[dyn][hasFC].Store(2)
		}
		return p.jitCode[dyn][hasFC].Load()
	}
	if p.jitState[dyn][hasFC].Load() != 0 {
		// Already queued/compiling in background (or permanently failed): run asmLoop with zero stall!
		return nil
	}
	if jitThreshold > 1 {
		if p.jitCalls.Load() < jitThreshold {
			if p.jitCalls.Add(1) < jitThreshold {
				return nil
			}
		}
	}
	if p.jitState[dyn][hasFC].CompareAndSwap(0, 1) {
		jitWorkersOnce.Do(startJitWorkers)
		job := jitCompileJob{
			p:         p,
			f:         f,
			jmp32:     ip.sbpfVersion.EnableJmp32(),
			disableLe: ip.sbpfVersion.DisableLe(),
			fastCalls: ip.fastCalls,
			dyn:       dyn,
			hasFC:     hasFC,
		}
		select {
		case jitWorkCh <- job:
		default:
			p.jitState[dyn][hasFC].Store(0)
		}
	}
	return nil
}

// runJit runs compiled native code from pc up to limit-due instructions.
// Returns (newPC, newDue, handled). If handled is false, caller should fall
// back to the asm/Go loop for this pc.
func (ip *Interpreter) runJit(jc *jitCode, r *[16]uint64, pc int64, due, limit uint64) (int64, uint64, bool) {
	if pc < 0 || pc >= int64(jc.textLen) || due >= limit {
		return pc, due, true
	}
	entry := jc.pcTable[pc]
	if entry == 0 {
		return pc, due, false
	}
	if jc.fastStack {
		if d := len(ip.stack.shadow); d > 0 {
			if d >= 64 {
				ip.regions[VaddrStack>>32].dirty = ^uint64(0)
			} else {
				ip.regions[VaddrStack>>32].dirty |= (uint64(1) << d) - 1
			}
		}
	}
	rem := min(limit-due, asmChunk)
	newPC, left := runJitLoop(entry, r, &ip.regions, &ip.stack, rem, &jc.pcTable[0])
	executed := rem - left
	pc = newPC
	due += executed
	if due >= limit || pc < 0 || pc >= int64(jc.textLen) {
		runtime.KeepAlive(jc)
		return pc, due, true
	}
	// If we executed instructions and stopped near the end of an asmChunk
	// (either left == 0 or left < next block length), yield and continue in JIT!
	for executed > 0 && due < limit && pc >= 0 && pc < int64(jc.textLen) && (left == 0 || left < 256) {
		nextEntry := jc.pcTable[pc]
		if nextEntry == 0 {
			break
		}
		nextRem := min(limit-due, asmChunk)
		if nextRem <= left {
			// Remaining total budget is still too small for the next block; let Go finish.
			break
		}
		asmYield()
		newPC, left = runJitLoop(nextEntry, r, &ip.regions, &ip.stack, nextRem, &jc.pcTable[0])
		executed = nextRem - left
		pc = newPC
		due += executed
	}
	runtime.KeepAlive(jc)
	return pc, due, true
}
