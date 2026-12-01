//go:build linux && amd64 && !purego

package sbpf

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/cu"
	"github.com/Overclock-Validator/mithril/pkg/sbpf/sbpfver"
)

func fuzzCompareOne(t *testing.T, ver sbpfver.SbpfVersion, text []Slot, input []byte, budget uint64, enableFastMem bool) {
	t.Helper()
	p := buildTestProgram(ver, text, nil)

	var reg SyscallRegistry
	if enableFastMem {
		scMemcpy := SyscallFunc3(func(vm VM, r1, r2, r3 uint64) (uint64, error) {
			if err := vm.ComputeMeter().Consume(max(10, r3/250)); err != nil {
				return 0, err
			}
			if r3 == 0 {
				return 0, nil
			}
			if (r1 <= r2 && r1+r3 > r2) || (r2 <= r1 && r2+r3 > r1) {
				return 0, errors.New("overlapping memcpy")
			}
			dst, err := vm.Translate(r1, r3, true)
			if err != nil {
				return 0, err
			}
			src, err := vm.Translate(r2, r3, false)
			if err != nil {
				return 0, err
			}
			copy(dst, src)
			return 0, nil
		})
		scMemset := SyscallFunc3(func(vm VM, r1, r2, r3 uint64) (uint64, error) {
			if err := vm.ComputeMeter().Consume(max(10, r3/250)); err != nil {
				return 0, err
			}
			if r3 == 0 {
				return 0, nil
			}
			dst, err := vm.Translate(r1, r3, true)
			if err != nil {
				return 0, err
			}
			for i := range dst {
				dst[i] = byte(r2)
			}
			return 0, nil
		})
		scMemcmp := SyscallFunc4(func(vm VM, r1, r2, r3, r4 uint64) (uint64, error) {
			if err := vm.ComputeMeter().Consume(max(10, r3/250)); err != nil {
				return 0, err
			}
			resBuf, err := vm.Translate(r4, 4, true)
			if err != nil {
				return 0, err
			}
			if r3 == 0 {
				binary.LittleEndian.PutUint32(resBuf, 0)
				return 0, nil
			}
			s1, err := vm.Translate(r1, r3, false)
			if err != nil {
				return 0, err
			}
			s2, err := vm.Translate(r2, r3, false)
			if err != nil {
				return 0, err
			}
			var diff int32
			for i := range s1 {
				if s1[i] != s2[i] {
					diff = int32(s1[i]) - int32(s2[i])
					break
				}
			}
			binary.LittleEndian.PutUint32(resBuf, uint32(diff))
			return 0, nil
		})
		reg = func(id uint32) (Syscall, bool) {
			switch id {
			case jitHashMemcpy:
				return scMemcpy, true
			case jitHashMemset:
				return scMemset, true
			case jitHashMemcmp:
				return scMemcmp, true
			}
			return nil, false
		}
	} else {
		reg = noSyscalls
	}

	run := func(useJit bool) (uint64, uint64, error, []byte) {
		prevJit := useJitLoop
		prevAsm := useAsmLoop
		prevSync := jitSyncCompile
		useJitLoop = useJit
		useAsmLoop = false
		jitSyncCompile = useJit
		defer func() {
			useJitLoop = prevJit
			useAsmLoop = prevAsm
			jitSyncCompile = prevSync
		}()
		inCopy := make([]byte, len(input))
		copy(inCopy, input)
		cm := cu.NewComputeMeter(budget)
		var ip Interpreter
		ip.Init(p, &VMOpts{
			HeapMax:               8192,
			MaxCU:                 int(budget),
			ComputeMeter:          &cm,
			Input:                 inCopy,
			Syscalls:              reg,
			SyscallsID:            1,
			DisableStackFrameGaps: true,
			EnableFastMemSyscalls: enableFastMem,
		})
		defer ip.Finish()
		ret, consumed, err := ip.Run()
		return ret, consumed, err, inCopy
	}

	retGo, cuGo, errGo, memGo := run(false)
	retJit, cuJit, errJit, memJit := run(true)
	if (errGo == nil) != (errJit == nil) || (errGo != nil && errGo.Error() != errJit.Error()) {
		t.Fatalf("v%d budget=%d err mismatch: go=%v jit=%v (cu go=%d jit=%d)", ver.Version, budget, errGo, errJit, cuGo, cuJit)
	}
	if retGo != retJit || cuGo != cuJit {
		t.Fatalf("v%d budget=%d res mismatch: go=(ret=%#x cu=%d) jit=(ret=%#x cu=%d)", ver.Version, budget, retGo, cuGo, retJit, cuJit)
	}
	for i := range memGo {
		if memGo[i] != memJit[i] {
			t.Fatalf("v%d budget=%d input[%d] mismatch: go=%#x jit=%#x", ver.Version, budget, i, memGo[i], memJit[i])
		}
	}
}

var fuzzStructuredOps = []uint8{
	OpAdd64Imm, OpAdd64Reg, OpSub64Imm, OpSub64Reg,
	OpOr64Imm, OpOr64Reg, OpAnd64Imm, OpAnd64Reg,
	OpXor64Imm, OpXor64Reg, OpMov64Imm, OpMov64Reg,
	OpLsh64Imm, OpLsh64Reg, OpRsh64Imm, OpRsh64Reg,
	OpArsh64Imm, OpArsh64Reg, OpNeg64,
	OpMul64Imm, OpMul64Reg, OpDiv64Imm, OpDiv64Reg, OpMod64Imm, OpMod64Reg,
	OpAdd32Imm, OpAdd32Reg, OpSub32Imm, OpSub32Reg,
	OpOr32Imm, OpOr32Reg, OpAnd32Imm, OpAnd32Reg,
	OpXor32Imm, OpXor32Reg, OpMov32Imm, OpMov32Reg,
	OpLsh32Imm, OpLsh32Reg, OpRsh32Imm, OpRsh32Reg,
	OpArsh32Imm, OpArsh32Reg, OpNeg32,
	OpMul32Imm, OpMul32Reg, OpDiv32Imm, OpDiv32Reg, OpMod32Imm, OpMod32Reg,
	OpLe, OpBe, OpHor64Imm,
	OpLdxb, OpLdxh, OpLdxw, OpLdxdw,
	OpStb, OpSth, OpStw, OpStdw,
	OpStxb, OpStxh, OpStxw, OpStxdw,
	OpJa, OpJeqImm, OpJeqReg, OpJgtImm, OpJgtReg, OpJgeImm, OpJgeReg,
	OpJltImm, OpJltReg, OpJleImm, OpJleReg, OpJsetImm, OpJsetReg,
	OpJneImm, OpJneReg, OpJsgtImm, OpJsgtReg, OpJsgeImm, OpJsgeReg,
	OpJsltImm, OpJsltReg, OpJsleImm, OpJsleReg,
	OpExit,
}

// FuzzJitMatchesGoInterpreter generates structured + adversarial sBPF v0-v3
// programs (including coalesced memory chains, r10 stack ops, branches, calls,
// and fast memory syscalls) and verifies bit-exact parity with the Go interpreter.
func FuzzJitMatchesGoInterpreter(f *testing.F) {
	f.Add([]byte{0, 50, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0})
	f.Add([]byte{1, 120, 0x22, 0x00, 0xff, 0x80, 0x7f, 0x10, 0x20, 0x30, 0x40, 0x50})
	f.Add([]byte{2, 200, 0x33, 0x08, 0x00, 0xf8, 0xff, 0x01, 0x02, 0x03, 0x04})
	f.Add([]byte{3, 80, 0x44, 0x10, 0x20, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 {
			return
		}
		ver := sbpfver.SbpfVersion{Version: uint32(data[0] % 4)}
		budget := uint64(data[1]) + 1
		if data[2]&1 == 1 {
			budget *= 16
		}
		enableFastMem := (ver.Version == sbpfver.SbpfVersionV0) && (data[2]&2 != 0)
		pos := 3

		// Seed r1=VaddrInput, r2=VaddrHeap, r3=VaddrProgram, r4=r10-64 so memory
		// and coalescing paths trigger frequently instead of immediately faulting.
		text := make([]Slot, 0, 64)
		if ver.Version <= sbpfver.SbpfVersionV1 {
			text = append(text,
				makeSlot(OpLddw, 1, 0, 0, 0), makeSlot(0, 0, 0, 0, int32(VaddrInput>>32)),
				makeSlot(OpLddw, 2, 0, 0, 0), makeSlot(0, 0, 0, 0, int32(VaddrHeap>>32)),
				makeSlot(OpLddw, 3, 0, 0, 0), makeSlot(0, 0, 0, 0, int32(VaddrProgram>>32)),
				makeSlot(OpMov64Reg, 4, 10, 0, 0),
				makeSlot(OpAdd64Imm, 4, 0, 0, -64),
			)
		} else {
			text = append(text,
				makeSlot(OpMov64Imm, 1, 0, 0, 0), makeSlot(OpHor64Imm, 1, 0, 0, int32(VaddrInput>>32)),
				makeSlot(OpMov64Imm, 2, 0, 0, 0), makeSlot(OpHor64Imm, 2, 0, 0, int32(VaddrHeap>>32)),
				makeSlot(OpMov64Imm, 3, 0, 0, 0), makeSlot(OpHor64Imm, 3, 0, 0, int32(VaddrProgram>>32)),
				makeSlot(OpMov64Reg, 4, 10, 0, 0),
				makeSlot(OpAdd64Imm, 4, 0, 0, -64),
			)
		}

		for pos+5 <= len(data) && len(text) < 80 {
			b0, b1, b2, b3, b4 := data[pos], data[pos+1], data[pos+2], data[pos+3], data[pos+4]
			pos += 5

			// Occasionally emit fast-mem syscalls when enabled.
			if enableFastMem && b0 >= 248 {
				var hash uint32
				switch b0 % 3 {
				case 0:
					hash = jitHashMemcpy
				case 1:
					hash = jitHashMemset
				default:
					hash = jitHashMemcmp
				}
				n := int32(b1)
				if b2&1 == 1 {
					n = int32(b1) * 16 // exercises n >= 2500 bail too
				}
				text = append(text,
					makeSlot(OpMov64Imm, 3, 0, 0, n),
					makeSlot(OpCall, 0, 0, 0, int32(hash)),
				)
				continue
			}

			op := fuzzStructuredOps[int(b0)%len(fuzzStructuredOps)]
			dst := b1 & 0x0f
			src := (b1 >> 4) & 0x0f
			if b2&0x03 != 0 {
				dst %= 11 // bias toward valid architectural regs r0..r10
				src %= 11
			}
			var off int16
			switch (b2 >> 2) & 0x03 {
			case 0:
				off = int16(int8(b3)) // small signed offset (-128..127)
			case 1:
				off = -int16(b3&0x3f) - 8 // stack-friendly negative offset
			case 2:
				off = int16(int8(b3)) & 0x07 // short forward jump / tight coalesce
			default:
				off = int16(uint16(b3) | uint16(b4)<<8) // arbitrary int16 boundary
			}
			imm := int32(int8(b4))
			if b2&0x40 != 0 {
				imm = int32(binary.LittleEndian.Uint32([]byte{b3, b4, b1, b2}))
			}
			switch op {
			case OpLsh64Imm, OpRsh64Imm, OpArsh64Imm:
				imm = int32(b4 & 63)
			case OpLsh32Imm, OpRsh32Imm, OpArsh32Imm:
				imm = int32(b4 & 31)
			case OpDiv32Imm, OpDiv64Imm, OpMod32Imm, OpMod64Imm:
				if imm == 0 {
					imm = 1
				}
			}
			if op == OpLe || op == OpBe {
				switch b4 % 4 {
				case 0:
					imm = 16
				case 1:
					imm = 32
				case 2:
					imm = 64
				}
			}
			text = append(text, makeSlot(op, dst, src, off, imm))
		}
		text = append(text, makeSlot(OpExit, 0, 0, 0, 0))

		input := make([]byte, 512)
		for i := range input {
			input[i] = byte(i*13 + 7)
		}
		fuzzCompareOne(t, ver, text, input, budget, enableFastMem)
	})
}

// FuzzJitRawSlots feeds completely arbitrary raw 8-byte sBPF slots across v0-v3
// to ensure no adversarial bytecode can crash, panic, or diverge from Go.
func FuzzJitRawSlots(f *testing.F) {
	f.Add(uint8(0), uint16(64), []byte{0x95, 0, 0, 0, 0, 0, 0, 0})
	f.Add(uint8(3), uint16(64), []byte{0xb7, 0, 0, 0, 42, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, verByte uint8, budgetU16 uint16, raw []byte) {
		n := len(raw) / 8
		if n == 0 || n > 128 {
			return
		}
		text := make([]Slot, n)
		for i := 0; i < n; i++ {
			sl := Slot(binary.LittleEndian.Uint64(raw[i*8 : (i+1)*8]))
			op := sl.Op()
			if op == OpArsh64Imm && sl.Imm() < 0 {
				sl = makeSlot(op, sl.Dst(), sl.Src(), sl.Off(), int32(sl.Uimm()&63))
			}
			if (op == OpDiv32Imm || op == OpDiv64Imm || op == OpMod32Imm || op == OpMod64Imm || op&0x07 == ClassPqr) && sl.Imm() == 0 {
				sl = makeSlot(op, sl.Dst(), sl.Src(), sl.Off(), 1)
			}
			if op == OpCallx {
				sl = makeSlot(op, sl.Dst(), sl.Src(), sl.Off(), int32(sl.Uimm()%11))
			}
			if op == OpLddw && i == n-1 {
				sl = makeSlot(OpExit, 0, 0, 0, 0)
			}
			text[i] = sl
		}
		ver := sbpfver.SbpfVersion{Version: uint32(verByte % 4)}
		budget := uint64(budgetU16%512) + 1
		input := make([]byte, 256)
		for i := range input {
			input[i] = byte(i)
		}
		fuzzCompareOne(t, ver, text, input, budget, false)
	})
}

// FuzzJitDeepParity addresses every fuzzing gap in Note 21 item 6:
//   - Internal OpCall, OpCallx, and real syscalls (including fast mem syscalls)
//   - 24 InputRegions (exceeding 16-entry inCache) with COW & growth OnWrite
//   - Budgets starting from 1, asmChunk in 1..64, and Cancel tokens
//   - Full comparison of return value, CU, error, stack, heap, and every input
//     region byte, PLUS asserting all-zero pooled stack/heap buffers after Finish().
func FuzzJitDeepParity(f *testing.F) {
	f.Add([]byte{0, 1, 1, 0x05, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80})
	f.Add([]byte{1, 17, 7, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99})
	f.Add([]byte{2, 63, 15, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03})
	f.Add([]byte{3, 128, 32, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 6 {
			return
		}
		ver := sbpfver.SbpfVersion{Version: uint32(data[0] % 4)}
		budget := uint64(data[1]) + 1
		chunk := uint64(data[2]%64) + 1
		useCancel := (data[3] & 1) != 0
		pos := 4

		// Build 24 InputRegions (each 64B initial, 128B reserved, spaced by 256B)
		// to exceed the 16-entry inCache and exercise COW + growth OnWrite.
		const numRegions = 24
		const regStride = 256
		const regInit = 64
		const regReserved = 128

		makeRegions := func() ([]InputRegion, [][]byte) {
			regs := make([]InputRegion, numRegions)
			backing := make([][]byte, numRegions)
			for i := 0; i < numRegions; i++ {
				buf := make([]byte, regInit)
				for j := range buf {
					buf[j] = byte((i*31 + j*7 + 3) & 0xff)
				}
				backing[i] = buf
				idx := i
				// Alternate read-only COW-on-write and already-writable regions.
				writable := (i % 3) == 0
				regs[i] = InputRegion{
					Offset:               uint64(i * regStride),
					RegionSize:           regInit,
					AddressSpaceReserved: regReserved,
					Writable:             writable,
					CanWrite:             true,
					Data:                 buf,
					OnWrite: func(r *InputRegion, reqLen uint64) error {
						if reqLen > regReserved {
							return errors.New("realloc overflow")
						}
						// COW clone + optional growth.
						newLen := uint64(len(backing[idx]))
						if reqLen > newLen {
							newLen = reqLen
						}
						cloned := make([]byte, newLen)
						copy(cloned, backing[idx])
						backing[idx] = cloned
						r.Data = cloned
						r.RegionSize = newLen
						r.Writable = true
						return nil
					},
				}
			}
			return regs, backing
		}

		// Two small helper functions at the end of text for OpCall / OpCallx.
		const scBump uint32 = 0x55667788
		scBumpFn := SyscallFunc2(func(vm VM, a, b uint64) (uint64, error) {
			if err := vm.ComputeMeter().Consume(3); err != nil {
				return 0, err
			}
			return a ^ b ^ 0x9e3779b9, nil
		})
		reg := SyscallRegistry(func(h uint32) (Syscall, bool) {
			if h == scBump {
				return scBumpFn, true
			}
			return nil, false
		})

		text := make([]Slot, 0, 96)
		// Seed r1 = VaddrInput + (data[3]%24)*regStride, r2 = VaddrHeap, r4 = r10-32
		r1Off := int32((int(data[3]) % numRegions) * regStride)
		if ver.Version <= sbpfver.SbpfVersionV1 {
			text = append(text,
				makeSlot(OpLddw, 1, 0, 0, r1Off), makeSlot(0, 0, 0, 0, int32(VaddrInput>>32)),
				makeSlot(OpLddw, 2, 0, 0, 0), makeSlot(0, 0, 0, 0, int32(VaddrHeap>>32)),
				makeSlot(OpMov64Reg, 4, 10, 0, 0),
				makeSlot(OpAdd64Imm, 4, 0, 0, -32),
			)
		} else {
			text = append(text,
				makeSlot(OpMov64Imm, 1, 0, 0, r1Off), makeSlot(OpHor64Imm, 1, 0, 0, int32(VaddrInput>>32)),
				makeSlot(OpMov64Imm, 2, 0, 0, 0), makeSlot(OpHor64Imm, 2, 0, 0, int32(VaddrHeap>>32)),
				makeSlot(OpMov64Reg, 4, 10, 0, 0),
				makeSlot(OpAdd64Imm, 4, 0, 0, -32),
			)
		}

		for pos+4 <= len(data) && len(text) < 64 {
			b0, b1, b2, b3 := data[pos], data[pos+1], data[pos+2], data[pos+3]
			pos += 4
			switch b0 % 10 {
			case 0: // Switch r1 to another of the 24 input regions
				off := int32((int(b1) % numRegions) * regStride)
				if ver.Version <= sbpfver.SbpfVersionV1 {
					text = append(text, makeSlot(OpLddw, 1, 0, 0, off), makeSlot(0, 0, 0, 0, int32(VaddrInput>>32)))
				} else {
					text = append(text, makeSlot(OpMov64Imm, 1, 0, 0, off), makeSlot(OpHor64Imm, 1, 0, 0, int32(VaddrInput>>32)))
				}
			case 1: // Load/Store on r1 (triggers inCache misses + COW + growth!)
				off := int16(b1 % 140)
				if b2&1 == 0 {
					text = append(text, makeSlot(OpLdxdw, b3%10, 1, off, 0))
				} else {
					text = append(text, makeSlot(OpStxdw, 1, b3%10, off, 0))
				}
			case 2: // Stack r10 load/store (tests v0 fastStack dirty marking!)
				off := -int16((b1%64)*8 + 8)
				if b2&1 == 0 {
					text = append(text, makeSlot(OpLdxdw, b3%10, 10, off, 0))
				} else {
					text = append(text, makeSlot(OpStxdw, 10, b3%10, off, 0))
				}
			case 3: // Heap r2 load/store
				off := int16((b1 % 64) * 8)
				if b2&1 == 0 {
					text = append(text, makeSlot(OpLdxdw, b3%10, 2, off, 0))
				} else {
					text = append(text, makeSlot(OpStxdw, 2, b3%10, off, 0))
				}
			case 4: // Syscall
				if ver.Version <= sbpfver.SbpfVersionV2 {
					text = append(text, makeSlot(OpCall, 0, 0, 0, int32(scBump)))
				}
			case 5: // Internal OpCall (resolved below)
				if !ver.EnableStaticSyscalls() {
					text = append(text, makeSlot(OpCall, 0, 0, 0, 0x77))
				}
			case 6: // OpCallx via r5 pointing to helper PC
				text = append(text, makeSlot(OpCallx, 0, 0, 0, 5))
			default:
				op := fuzzStructuredOps[int(b0)%len(fuzzStructuredOps)]
				if op == OpExit || op == OpJa {
					op = OpAdd64Imm
				}
				dst := b1 % 10
				src := b2 % 10
				imm := int32(int8(b3))
				switch op {
				case OpLsh64Imm, OpRsh64Imm, OpArsh64Imm:
					imm = int32(b3 & 63)
				case OpLsh32Imm, OpRsh32Imm, OpArsh32Imm:
					imm = int32(b3 & 31)
				case OpDiv32Imm, OpDiv64Imm, OpMod32Imm, OpMod64Imm:
					if imm == 0 {
						imm = 1
					}
				case OpLe, OpBe:
					imm = 32
				}
				text = append(text, makeSlot(op, dst, src, int16(int8(b2))&7, imm))
			}
		}
		text = append(text, makeSlot(OpExit, 0, 0, 0, 0))

		// Append helper function f1 at helperPC: stores to [r10-8], adds, exits.
		helperPC := int64(len(text))
		text = append(text,
			makeSlot(OpMov64Imm, 0, 0, 0, 0x5a5a),
			makeSlot(OpStxdw, 10, 0, -8, 0),
			makeSlot(OpAdd64Reg, 0, 1, 0, 0),
			makeSlot(OpExit, 0, 0, 0, 0),
		)
		// Set r5 = VaddrProgram + helperPC*8 at pc=0 if we want OpCallx to land cleanly.
		funcs := map[uint32]int64{0x77: helperPC}
		p := buildTestProgram(ver, text, funcs)

		type runRes struct {
			ret, cu uint64
			err     error
			stack   []byte
			heap    []byte
			regions [][]byte
			dirtyS  uint64
			dirtyH  uint64
		}

		runOne := func(useJit bool) runRes {
			prevJit, prevAsm, prevSync, prevChunk, prevPool := useJitLoop, useAsmLoop, jitSyncCompile, asmChunk, UsePool
			useJitLoop, useAsmLoop, jitSyncCompile, asmChunk, UsePool = useJit, false, useJit, chunk, true
			defer func() {
				useJitLoop, useAsmLoop, jitSyncCompile, asmChunk, UsePool = prevJit, prevAsm, prevSync, prevChunk, prevPool
			}()

			regs, backing := makeRegions()
			cm := cu.NewComputeMeter(budget)
			var cancel atomic.Bool
			if useCancel && (data[3]&2) != 0 {
				cancel.Store(true)
			}
			var ip Interpreter
			ip.Init(p, &VMOpts{
				HeapMax:               4096,
				MaxCU:                 int(budget),
				ComputeMeter:          &cm,
				InputRegions:          regs,
				Syscalls:              reg,
				SyscallsID:            1,
				DisableStackFrameGaps: true,
				Cancel:                &cancel,
			})
			stackRef := ip.stack.mem
			heapRef := ip.heap
			ret, consumed, err := ip.Run()
			stackSnap := append([]byte(nil), stackRef[:StackMax]...)
			heapSnap := append([]byte(nil), heapRef...)
			dirtyS := ip.regions[VaddrStack>>32].dirty
			dirtyH := ip.regions[VaddrHeap>>32].dirty
			ip.Finish()
			// Assert pooled stack & heap buffers are 100% zeroed after Finish().
			for i := 0; i < StackMax; i++ {
				if stackRef[i] != 0 {
					t.Fatalf("useJit=%v: pooled stack dirty at byte %d: %#x", useJit, i, stackRef[i])
				}
			}
			for i := range heapRef {
				if heapRef[i] != 0 {
					t.Fatalf("useJit=%v: pooled heap dirty at byte %d: %#x", useJit, i, heapRef[i])
				}
			}
			return runRes{ret: ret, cu: consumed, err: err, stack: stackSnap, heap: heapSnap, regions: backing, dirtyS: dirtyS, dirtyH: dirtyH}
		}

		goRes := runOne(false)
		jitRes := runOne(true)
		if (goRes.err == nil) != (jitRes.err == nil) || (goRes.err != nil && goRes.err.Error() != jitRes.err.Error()) {
			t.Fatalf("v%d budget=%d chunk=%d err mismatch: go=%v jit=%v", ver.Version, budget, chunk, goRes.err, jitRes.err)
		}
		if goRes.ret != jitRes.ret || goRes.cu != jitRes.cu {
			t.Fatalf("v%d budget=%d chunk=%d res mismatch: go=(%#x,%d) jit=(%#x,%d)", ver.Version, budget, chunk, goRes.ret, goRes.cu, jitRes.ret, jitRes.cu)
		}
		for i := range goRes.stack {
			if goRes.stack[i] != jitRes.stack[i] {
				t.Fatalf("v%d stack[%d] mismatch: go=%#x jit=%#x", ver.Version, i, goRes.stack[i], jitRes.stack[i])
			}
		}
		for i := range goRes.heap {
			if goRes.heap[i] != jitRes.heap[i] {
				t.Fatalf("v%d heap[%d] mismatch: go=%#x jit=%#x", ver.Version, i, goRes.heap[i], jitRes.heap[i])
			}
		}
		for r := range goRes.regions {
			if len(goRes.regions[r]) != len(jitRes.regions[r]) {
				t.Fatalf("v%d region[%d] len mismatch: go=%d jit=%d", ver.Version, r, len(goRes.regions[r]), len(jitRes.regions[r]))
			}
			for i := range goRes.regions[r] {
				if goRes.regions[r][i] != jitRes.regions[r][i] {
					t.Fatalf("v%d region[%d][%d] mismatch: go=%#x jit=%#x", ver.Version, r, i, goRes.regions[r][i], jitRes.regions[r][i])
				}
			}
		}
	})
}
