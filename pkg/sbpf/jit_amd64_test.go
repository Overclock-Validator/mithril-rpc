//go:build linux && amd64 && !purego

package sbpf

import (
	"fmt"
	"math/rand"
	"runtime"
	"sync"
	"testing"
	"unsafe"

	"github.com/Overclock-Validator/mithril/pkg/cu"
	"github.com/Overclock-Validator/mithril/pkg/sbpf/sbpfver"
)

func runInterpWithMode(t *testing.T, p *Program, input []byte, budget uint64, useJit, useAsm bool) (uint64, uint64, error, []byte) {
	t.Helper()
	prevJit := useJitLoop
	prevAsm := useAsmLoop
	prevSync := jitSyncCompile
	useJitLoop = useJit
	useAsmLoop = useAsm
	jitSyncCompile = useJit
	defer func() {
		useJitLoop = prevJit
		useAsmLoop = prevAsm
		jitSyncCompile = prevSync
	}()

	inCopy := make([]byte, len(input))
	copy(inCopy, input)

	cm := cu.NewComputeMeter(budget)
	ip := NewInterpreter(p, &VMOpts{
		HeapMax:               4096,
		ComputeMeter:          &cm,
		Input:                 inCopy,
		Syscalls:              noSyscalls,
		SyscallsID:            uint64(1),
		DisableStackFrameGaps: true,
	})
	defer ip.Finish()
	ret, consumed, err := ip.Run()
	return ret, consumed, err, inCopy
}

func makeSlot(op, dst, src uint8, off int16, imm int32) Slot {
	return Slot(op) |
		(Slot(dst&0xf) << 8) |
		(Slot(src&0xf) << 12) |
		(Slot(uint16(off)) << 16) |
		(Slot(uint32(imm)) << 32)
}

func TestJitMatchesGoInterpreter(t *testing.T) {
	versions := []sbpfver.SbpfVersion{
		{Version: sbpfver.SbpfVersionV0},
		{Version: sbpfver.SbpfVersionV1},
		{Version: sbpfver.SbpfVersionV2},
		{Version: sbpfver.SbpfVersionV3},
	}

	for _, ver := range versions {
		t.Run(fmt.Sprintf("v%d", ver.Version), func(t *testing.T) {
			testJitArithmeticAndBranches(t, ver)
			testJitStackAndCalls(t, ver)
			testJitBudgetBoundaries(t, ver)
			testJitMemoryAndInput(t, ver)
			testJitEdgeFaults(t, ver)
		})
	}
}

func buildTestProgram(ver sbpfver.SbpfVersion, text []Slot, funcs map[uint32]int64) *Program {
	p := &Program{
		RO:          make([]byte, 256),
		Text:        text,
		TextVA:      VaddrProgram,
		Entrypoint:  0,
		Funcs:       funcs,
		SbpfVersion: ver,
	}
	for i := range p.RO {
		p.RO[i] = byte(i*37 + 11)
	}
	p.ResolveCallTargets()
	return p
}

func assertJitEqualsGo(t *testing.T, p *Program, input []byte, budget uint64) {
	t.Helper()
	retGo, cuGo, errGo, memGo := runInterpWithMode(t, p, input, budget, false, false)
	retJit, cuJit, errJit, memJit := runInterpWithMode(t, p, input, budget, true, false)

	if (errGo == nil) != (errJit == nil) || (errGo != nil && errGo.Error() != errJit.Error()) {
		t.Fatalf("budget=%d err mismatch: go=%v jit=%v (cu go=%d jit=%d)", budget, errGo, errJit, cuGo, cuJit)
	}
	if retGo != retJit || cuGo != cuJit {
		t.Fatalf("budget=%d result mismatch: go=(ret=%#x cu=%d) jit=(ret=%#x cu=%d)", budget, retGo, cuGo, retJit, cuJit)
	}
	for i := range memGo {
		if memGo[i] != memJit[i] {
			t.Fatalf("budget=%d input byte %d mismatch: go=%#x jit=%#x", budget, i, memGo[i], memJit[i])
		}
	}
}

func testJitArithmeticAndBranches(t *testing.T, ver sbpfver.SbpfVersion) {
	var text []Slot
	text = append(text,
		makeSlot(OpMov64Imm, 0, 0, 0, -12345),
		makeSlot(OpMov64Imm, 1, 0, 0, 0x1234567),
		makeSlot(OpMov64Imm, 2, 0, 0, -98765),
		makeSlot(OpMov64Imm, 3, 0, 0, 42),
		makeSlot(OpMov64Imm, 4, 0, 0, 7),
		makeSlot(OpMov64Imm, 5, 0, 0, 3),
		makeSlot(OpMov64Imm, 6, 0, 0, -1),
		makeSlot(OpMov64Imm, 7, 0, 0, 0x7654321),
		makeSlot(OpMov64Imm, 8, 0, 0, -55555),
		makeSlot(OpMov64Imm, 9, 0, 0, 19),

		makeSlot(OpAdd64Imm, 0, 0, 0, 500),
		makeSlot(OpAdd64Reg, 0, 7, 0, 0),
		makeSlot(OpAdd64Reg, 7, 8, 0, 0),
		makeSlot(OpAdd64Reg, 8, 1, 0, 0),
		makeSlot(OpSub64Imm, 1, 0, 0, 999),
		makeSlot(OpSub64Imm, 8, 0, 0, -77),
		makeSlot(OpSub64Reg, 2, 9, 0, 0),
		makeSlot(OpSub64Reg, 9, 8, 0, 0),
		makeSlot(OpOr64Imm, 3, 0, 0, 0x55aa),
		makeSlot(OpOr64Reg, 7, 3, 0, 0),
		makeSlot(OpAnd64Imm, 7, 0, 0, 0xffff),
		makeSlot(OpAnd64Reg, 8, 7, 0, 0),
		makeSlot(OpXor64Imm, 4, 0, 0, -1),
		makeSlot(OpXor64Reg, 9, 4, 0, 0),
		makeSlot(OpLsh64Imm, 3, 0, 0, 5),
		makeSlot(OpLsh64Reg, 7, 5, 0, 0),
		makeSlot(OpRsh64Imm, 7, 0, 0, 2),
		makeSlot(OpRsh64Reg, 8, 5, 0, 0),
		makeSlot(OpArsh64Imm, 2, 0, 0, 3),
		makeSlot(OpArsh64Reg, 6, 5, 0, 0),
		makeSlot(OpArsh64Reg, 8, 8, 0, 0), // >63 bail path

		// 32-bit ALU
		makeSlot(OpAdd32Imm, 0, 0, 0, -10),
		makeSlot(OpAdd32Reg, 7, 1, 0, 0),
		makeSlot(OpSub32Imm, 1, 0, 0, 100),
		makeSlot(OpSub32Reg, 8, 2, 0, 0),
		makeSlot(OpMul32Imm, 3, 0, 0, -7),
		makeSlot(OpOr32Imm, 4, 0, 0, 0x1234),
		makeSlot(OpOr32Reg, 7, 4, 0, 0),
		makeSlot(OpAnd32Imm, 7, 0, 0, 0x0ff0),
		makeSlot(OpAnd32Reg, 8, 7, 0, 0),
		makeSlot(OpXor32Imm, 5, 0, 0, 0x777),
		makeSlot(OpXor32Reg, 9, 5, 0, 0),
		makeSlot(OpLsh32Imm, 3, 0, 0, 4),
		makeSlot(OpLsh32Reg, 7, 5, 0, 0),
		makeSlot(OpRsh32Imm, 7, 0, 0, 1),
		makeSlot(OpRsh32Reg, 8, 5, 0, 0),
		makeSlot(OpArsh32Imm, 2, 0, 0, 2),
		makeSlot(OpArsh32Reg, 6, 5, 0, 0),
		makeSlot(OpMov32Imm, 4, 0, 0, -5),
		makeSlot(OpMov32Reg, 5, 6, 0, 0),
		makeSlot(OpMov32Reg, 8, 7, 0, 0),
		makeSlot(OpDiv32Imm, 1, 0, 0, 13),
		makeSlot(OpMod32Imm, 7, 0, 0, 17),
		makeSlot(OpBe, 1, 0, 0, 16),
		makeSlot(OpBe, 7, 0, 0, 32),
		makeSlot(OpBe, 8, 0, 0, 64),
		makeSlot(OpBe, 0, 0, 0, 64),
	)
	if !ver.DisableLe() {
		text = append(text,
			makeSlot(OpLe, 0, 0, 0, 16),
			makeSlot(OpLe, 7, 0, 0, 32),
			makeSlot(OpLe, 8, 0, 0, 64),
		)
	}
	if !ver.DisableNeg() {
		text = append(text,
			makeSlot(OpNeg64, 0, 0, 0, 0),
			makeSlot(OpNeg64, 8, 0, 0, 0),
			makeSlot(OpNeg32, 1, 0, 0, 0),
			makeSlot(OpNeg32, 7, 0, 0, 0),
		)
	}
	if !ver.EnablePqr() {
		text = append(text,
			makeSlot(OpMul64Imm, 0, 0, 0, -3),
			makeSlot(OpMul64Imm, 7, 0, 0, 11),
			makeSlot(OpMul64Reg, 0, 7, 0, 0),
			makeSlot(OpMul32Reg, 1, 8, 0, 0),
			makeSlot(OpDiv64Imm, 7, 0, 0, 5),
			makeSlot(OpMod64Imm, 8, 0, 0, 7),
			makeSlot(OpMov64Imm, 4, 0, 0, 13),
			makeSlot(OpDiv64Reg, 0, 4, 0, 0),
			makeSlot(OpMod64Reg, 7, 4, 0, 0),
			makeSlot(OpDiv32Reg, 1, 4, 0, 0),
			makeSlot(OpMod32Reg, 8, 4, 0, 0),
		)
	}
	if !ver.DisableLddw() {
		text = append(text,
			makeSlot(OpLddw, 0, 0, 0, 0x11223344),
			makeSlot(0, 0, 0, 0, 0x55667701),
			makeSlot(OpLddw, 8, 0, 0, -1),
			makeSlot(0, 0, 0, 0, 0x12345678),
		)
	} else {
		text = append(text,
			makeSlot(OpHor64Imm, 0, 0, 0, 0x1234),
			makeSlot(OpHor64Imm, 8, 0, 0, 0x5678),
		)
	}
	// Loop + branches (unsigned, signed, jset)
	text = append(text,
		makeSlot(OpMov64Imm, 2, 0, 0, 20),
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpAdd64Reg, 0, 7, 0, 0),
		makeSlot(OpXor64Reg, 0, 8, 0, 0),
		makeSlot(OpXor64Reg, 0, 9, 0, 0),
		makeSlot(OpSub64Imm, 2, 0, 0, 1),
		makeSlot(OpJneImm, 2, 0, -6, 0),
		makeSlot(OpJsetImm, 0, 0, 1, 1),
		makeSlot(OpAdd64Imm, 0, 0, 0, 777),
		makeSlot(OpJsetReg, 8, 7, 1, 0),
		makeSlot(OpAdd64Imm, 0, 0, 0, 333),
		makeSlot(OpJsgtImm, 0, 0, 1, -1),
		makeSlot(OpAdd64Imm, 0, 0, 0, 111),
		makeSlot(OpJltReg, 7, 8, 1, 0),
		makeSlot(OpAdd64Imm, 0, 0, 0, 222),
		makeSlot(OpExit, 0, 0, 0, 0),
	)

	p := buildTestProgram(ver, text, nil)
	assertJitEqualsGo(t, p, make([]byte, 128), 100000)
}

func testJitStackAndCalls(t *testing.T, ver sbpfver.SbpfVersion) {
	st8Reg := uint8(OpStxdw)
	st4Reg := uint8(OpStxw)
	st1Reg := uint8(OpStxb)
	st8Imm := uint8(OpStdw)
	ld8Reg := uint8(OpLdxdw)
	ld4Reg := uint8(OpLdxw)
	ld1Reg := uint8(OpLdxb)
	if ver.MoveMemoryInstructionClasses() {
		st8Reg = OpSt8BReg
		st4Reg = OpSt4BReg
		st1Reg = OpSt1BReg
		st8Imm = OpSt8BImm
		ld8Reg = OpLd8BReg
		ld4Reg = OpLd4BReg
		ld1Reg = OpLd1BReg
	}

	var callSlot Slot
	var funcs map[uint32]int64
	if ver.EnableStaticSyscalls() {
		callSlot = makeSlot(OpCall, 0, 1, 0, 3)
	} else {
		funcs = map[uint32]int64{0x12345: 12}
		callSlot = makeSlot(OpCall, 0, 0, 0, 0x12345)
	}

	text := []Slot{
		makeSlot(OpMov64Imm, 1, 0, 0, 100),
		makeSlot(OpMov64Imm, 6, 0, 0, 0x600),
		makeSlot(OpMov64Imm, 7, 0, 0, 0x700),
		makeSlot(OpMov64Imm, 8, 0, 0, 0x800),
		makeSlot(OpMov64Imm, 9, 0, 0, 0x900),
		makeSlot(st8Reg, 10, 8, -16, 0), // r10 store from spilled r8
		makeSlot(st8Imm, 10, 0, -24, -42),
		makeSlot(st4Reg, 10, 7, -32, 0),
		callSlot,                        // pc 8 -> calls pc 12
		makeSlot(ld8Reg, 2, 10, -16, 0), // pc 9
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0), // pc 11

		// pc 12..21: callee
		makeSlot(st8Reg, 10, 1, -8, 0),
		makeSlot(st1Reg, 10, 9, -9, 0),
		makeSlot(ld8Reg, 7, 10, -8, 0),
		makeSlot(ld1Reg, 8, 10, -9, 0),
		makeSlot(ld4Reg, 9, 10, -8, 0),
		makeSlot(OpMov64Imm, 6, 0, 0, 9999),
		makeSlot(OpAdd64Reg, 7, 8, 0, 0),
		makeSlot(OpAdd64Reg, 7, 9, 0, 0),
		makeSlot(OpMov64Reg, 0, 7, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}

	p := buildTestProgram(ver, text, funcs)
	assertJitEqualsGo(t, p, make([]byte, 64), 100000)
}

func testJitBudgetBoundaries(t *testing.T, ver sbpfver.SbpfVersion) {
	text := []Slot{
		makeSlot(OpMov64Imm, 0, 0, 0, 0),
		makeSlot(OpMov64Imm, 1, 0, 0, 15),
		makeSlot(OpAdd64Reg, 0, 1, 0, 0),
		makeSlot(OpAdd64Imm, 0, 0, 0, 3),
		makeSlot(OpSub64Imm, 1, 0, 0, 1),
		makeSlot(OpJneImm, 1, 0, -4, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(ver, text, nil)
	for b := uint64(1); b <= 65; b++ {
		assertJitEqualsGo(t, p, make([]byte, 32), b)
	}
}

func testJitMemoryAndInput(t *testing.T, ver sbpfver.SbpfVersion) {
	st8Reg := uint8(OpStxdw)
	st4Reg := uint8(OpStxw)
	st2Reg := uint8(OpStxh)
	st1Reg := uint8(OpStxb)
	ld8Reg := uint8(OpLdxdw)
	ld4Reg := uint8(OpLdxw)
	ld2Reg := uint8(OpLdxh)
	ld1Reg := uint8(OpLdxb)
	if ver.MoveMemoryInstructionClasses() {
		st8Reg = OpSt8BReg
		st4Reg = OpSt4BReg
		st2Reg = OpSt2BReg
		st1Reg = OpSt1BReg
		ld8Reg = OpLd8BReg
		ld4Reg = OpLd4BReg
		ld2Reg = OpLd2BReg
		ld1Reg = OpLd1BReg
	}

	rng := rand.New(rand.NewSource(42))
	input := make([]byte, 128)
	rng.Read(input)

	text := []Slot{
		makeSlot(ld8Reg, 0, 1, 0, 0),
		makeSlot(ld4Reg, 2, 1, 8, 0),
		makeSlot(ld2Reg, 3, 1, 12, 0),
		makeSlot(ld1Reg, 4, 1, 14, 0),
		makeSlot(ld8Reg, 7, 1, 16, 0),
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpAdd64Reg, 0, 4, 0, 0),
		makeSlot(OpXor64Reg, 0, 7, 0, 0),
		makeSlot(st8Reg, 1, 0, 32, 0),
		makeSlot(st4Reg, 1, 7, 40, 0),
		makeSlot(st2Reg, 1, 3, 44, 0),
		makeSlot(st1Reg, 1, 4, 46, 0),
		makeSlot(st1Reg, 1, 7, 47, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(ver, text, nil)
	assertJitEqualsGo(t, p, input, 10000)
}

func testJitEdgeFaults(t *testing.T, ver sbpfver.SbpfVersion) {
	ld8 := uint8(OpLdxdw)
	if ver.MoveMemoryInstructionClasses() {
		ld8 = OpLd8BReg
	}
	// Stack underflow must fault identically to Go.
	p1 := buildTestProgram(ver, []Slot{
		makeSlot(ld8, 1, 10, -4104, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}, nil)
	assertJitEqualsGo(t, p1, make([]byte, 32), 100)

	// OOB jump must fault identically to Go.
	p2 := buildTestProgram(ver, []Slot{
		makeSlot(OpJa, 0, 0, 100, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}, nil)
	assertJitEqualsGo(t, p2, make([]byte, 32), 100)

	// Div by zero (v0/v1).
	if !ver.EnablePqr() {
		p3 := buildTestProgram(ver, []Slot{
			makeSlot(OpMov64Imm, 1, 0, 0, 10),
			makeSlot(OpMov64Imm, 2, 0, 0, 0),
			makeSlot(OpDiv64Reg, 1, 2, 0, 0),
			makeSlot(OpExit, 0, 0, 0, 0),
		}, nil)
		assertJitEqualsGo(t, p3, make([]byte, 32), 100)
	}
}

func TestJitAsyncCompile(t *testing.T) {
	prevJit := useJitLoop
	prevSync := jitSyncCompile
	prevThr := jitThreshold
	useJitLoop = true
	jitSyncCompile = false
	jitThreshold = 2
	defer func() {
		useJitLoop = prevJit
		jitSyncCompile = prevSync
		jitThreshold = prevThr
	}()

	ver := sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}
	text := []Slot{
		makeSlot(OpMov64Imm, 0, 0, 0, 0),
		makeSlot(OpMov64Imm, 1, 0, 0, 50),
		makeSlot(OpStxdw, 10, 1, -8, 0),
		makeSlot(OpLdxdw, 2, 10, -8, 0),
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpSub64Imm, 1, 0, 0, 1),
		makeSlot(OpJneImm, 1, 0, -5, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(ver, text, nil)
	wantRet, wantCU, wantErr, _ := runInterpWithMode(t, p, make([]byte, 32), 10000, false, false)
	if wantErr != nil {
		t.Fatalf("unexpected go error: %v", wantErr)
	}

	// Re-create clean Program so async compile runs from scratch across 16 concurrent goroutines.
	p = buildTestProgram(ver, text, nil)
	const workers = 16
	const iters = 40
	errCh := make(chan error, workers)
	for range workers {
		go func() {
			for range iters {
				cm := cu.NewComputeMeter(10000)
				ip := NewInterpreter(p, &VMOpts{
					HeapMax:               4096,
					ComputeMeter:          &cm,
					Input:                 make([]byte, 32),
					Syscalls:              noSyscalls,
					SyscallsID:            uint64(1),
					DisableStackFrameGaps: true,
				})
				ret, consumed, err := ip.Run()
				ip.Finish()
				if err != nil || ret != wantRet || consumed != wantCU {
					errCh <- fmt.Errorf("async jit mismatch: got (%#x,%d,%v) want (%#x,%d,nil)", ret, consumed, err, wantRet, wantCU)
					return
				}
			}
			errCh <- nil
		}()
	}
	for range workers {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
}

func TestJitMultiAccountInputCache(t *testing.T) {
	// Exercise 10 distinct InputRegions with ping-pong loads/stores and COW
	// promotion via OnWrite, verifying exact parity between JIT and Go.
	ver := sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}
	// Program loops 20 times, reading from regions 0..7 and writing to regions 0..3.
	// r1 starts at VaddrInput (region 0 = offset 0, region k = offset k*0x1000).
	text := []Slot{
		makeSlot(OpMov64Imm, 0, 0, 0, 0),    // r0 = acc
		makeSlot(OpMov64Imm, 2, 0, 0, 20),   // r2 = loop count
		// Loop body (pc=2):
		makeSlot(OpLdxdw, 3, 1, 0, 0),       // region 0
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x1000, 0),  // region 1
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x2000, 0),  // region 2
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x3000, 0),  // region 3
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x4000, 0),  // region 4 (ro)
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x5000, 0),  // region 5 (ro)
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x6000, 0),  // region 6 (ro)
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 0x7000, 0),  // region 7 (ro)
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		// Stores to regions 0..3 (triggers COW on iter 0, then pure in-JIT hits on iters 1..19!)
		makeSlot(OpStxdw, 1, 0, 8, 0),       // region 0 write
		makeSlot(OpStxdw, 1, 0, 0x1008, 0),  // region 1 write
		makeSlot(OpStxdw, 1, 0, 0x2008, 0),  // region 2 write
		makeSlot(OpStxdw, 1, 0, 0x3008, 0),  // region 3 write
		// Read back written value from region 0
		makeSlot(OpLdxdw, 4, 1, 8, 0),
		makeSlot(OpXor64Reg, 0, 4, 0, 0),
		makeSlot(OpSub64Imm, 2, 0, 0, 1),
		makeSlot(OpJneImm, 2, 0, -24, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(ver, text, nil)

	runRegions := func(useJit bool) (uint64, uint64, error, [][]byte) {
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

		const numRegs = 8
		datas := make([][]byte, numRegs)
		regs := make([]InputRegion, numRegs)
		for i := range numRegs {
			buf := make([]byte, 64)
			for j := range buf {
				buf[j] = byte(i*17 + j + 1)
			}
			datas[i] = buf
			regs[i] = InputRegion{
				Offset:               uint64(i) * 0x1000,
				RegionSize:           64,
				AddressSpaceReserved: 64,
				Data:                 buf,
				Writable:             false,
				CanWrite:             i < 4,
				TxAccountIdx:         uint64(i),
			}
		}
		onWrite := func(_ any, r *InputRegion, _ uint64) error {
			if !r.CanWrite {
				return fmt.Errorf("readonly")
			}
			cloned := make([]byte, len(r.Data))
			copy(cloned, r.Data)
			r.Data = cloned
			r.Writable = true
			datas[r.TxAccountIdx] = cloned
			return nil
		}

		cm := cu.NewComputeMeter(100000)
		ip := NewInterpreter(p, &VMOpts{
			HeapMax:               4096,
			ComputeMeter:          &cm,
			InputRegions:          regs,
			InputOnWrite:          onWrite,
			Syscalls:              noSyscalls,
			SyscallsID:            uint64(1),
			DisableStackFrameGaps: true,
		})
		defer ip.Finish()
		ret, consumed, err := ip.Run()
		return ret, consumed, err, datas
	}

	retGo, cuGo, errGo, dGo := runRegions(false)
	retJit, cuJit, errJit, dJit := runRegions(true)
	if errGo != nil || errJit != nil {
		t.Fatalf("unexpected err: go=%v jit=%v", errGo, errJit)
	}
	if retGo != retJit || cuGo != cuJit {
		t.Fatalf("mismatch: go=(%#x,%d) jit=(%#x,%d)", retGo, cuGo, retJit, cuJit)
	}
	for i := range dGo {
		for j := range dGo[i] {
			if dGo[i][j] != dJit[i][j] {
				t.Fatalf("region %d byte %d mismatch: go=%#x jit=%#x", i, j, dGo[i][j], dJit[i][j])
			}
		}
	}
}

func TestJitCoalescedLoadsStores(t *testing.T) {
	ver := sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}
	rng := rand.New(rand.NewSource(99))
	input := make([]byte, 256)
	rng.Read(input)

	// 1. Coalesced 4x Ldxdw (including spilled r6, r7, r8, r9) + coalesced 4x Stxdw
	//    + non-monotonic mixed-size coalesced loads + dst==base on last load.
	text := []Slot{
		// Coalesced 4-load run into r2, r6, r7, r8 from r1 (base)
		makeSlot(OpLdxdw, 2, 1, 0, 0),
		makeSlot(OpLdxdw, 6, 1, 8, 0),
		makeSlot(OpLdxdw, 7, 1, 16, 0),
		makeSlot(OpLdxdw, 8, 1, 24, 0),
		// Coalesced 4-store run (including imm store and spilled r6, r7, r8) to r1+64..95
		makeSlot(OpStxdw, 1, 2, 64, 0),
		makeSlot(OpStxdw, 1, 6, 72, 0),
		makeSlot(OpStxdw, 1, 7, 80, 0),
		makeSlot(OpStdw, 1, 0, 88, -123456),
		makeSlot(OpStxdw, 1, 8, 96, 0),
		// Non-monotonic mixed-size coalesced loads, overwriting base r3 on last load
		makeSlot(OpMov64Reg, 3, 1, 0, 0),
		makeSlot(OpLdxw, 4, 3, 76, 0),
		makeSlot(OpLdxb, 5, 3, 64, 0),
		makeSlot(OpLdxh, 9, 3, 90, 0),
		makeSlot(OpLdxdw, 3, 3, 96, 0), // dst == base on last load!
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpAdd64Reg, 0, 4, 0, 0),
		makeSlot(OpAdd64Reg, 0, 5, 0, 0),
		makeSlot(OpXor64Reg, 0, 9, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(ver, text, nil)
	assertJitEqualsGo(t, p, input, 10000)

	// 2. Mid-run OOB fault: 1st load in-bounds (offset 248, 8B), 2nd load OOB (offset 256, 8B).
	//    Must fault at exact same PC and CU as Go interpreter!
	oobText := []Slot{
		makeSlot(OpLdxdw, 2, 1, 248, 0),
		makeSlot(OpLdxdw, 3, 1, 256, 0), // OOB!
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	pOOB := buildTestProgram(ver, oobText, nil)
	assertJitEqualsGo(t, pOOB, input, 10000)
}




func TestJitCoalescedInterleaved(t *testing.T) {
	origSync := jitSyncCompile
	origUse := useJitLoop
	jitSyncCompile = true
	useJitLoop = true
	defer func() { jitSyncCompile = origSync; useJitLoop = origUse }()

	heapLo := int32(uint32(VaddrHeap & 0xFFFFFFFF))
	heapHi := int32(uint32(VaddrHeap >> 32))
	text := []Slot{
		makeSlot(OpLddw, 1, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 2, 0, 0, 0x11223344),
		makeSlot(OpStxdw, 1, 2, 0, 0),
		makeSlot(OpAdd64Imm, 2, 0, 0, 1),
		makeSlot(OpStxdw, 1, 2, 8, 0),
		makeSlot(OpAdd64Imm, 2, 0, 0, 1),
		makeSlot(OpStxdw, 1, 2, 16, 0),
		// Interleaved LD [r1+off] + ST [r10-off] + ALU
		makeSlot(OpLdxdw, 3, 1, 0, 0),
		makeSlot(OpStxdw, 10, 3, -64, 0),
		makeSlot(OpLdxdw, 4, 1, 8, 0),
		makeSlot(OpAdd64Reg, 4, 3, 0, 0),
		makeSlot(OpStxdw, 10, 4, -56, 0),
		makeSlot(OpLdxdw, 5, 1, 16, 0),
		makeSlot(OpXor64Reg, 5, 4, 0, 0),
		makeSlot(OpStxdw, 10, 5, -48, 0),
		// Interleaved LD [r10-off] + ST [r1+off]
		makeSlot(OpLdxdw, 6, 10, -64, 0),
		makeSlot(OpStxdw, 1, 6, 32, 0),
		makeSlot(OpLdxdw, 7, 10, -56, 0),
		makeSlot(OpStxdw, 1, 7, 40, 0),
		makeSlot(OpLdxdw, 8, 10, -48, 0),
		makeSlot(OpStxdw, 1, 8, 48, 0),
		// Sum r1[32] + r1[40] + r1[48] into r0
		makeSlot(OpLdxdw, 0, 1, 32, 0),
		makeSlot(OpLdxdw, 2, 1, 40, 0),
		makeSlot(OpAdd64Reg, 0, 2, 0, 0),
		makeSlot(OpLdxdw, 3, 1, 48, 0),
		makeSlot(OpAdd64Reg, 0, 3, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	prog := buildTestProgram(sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}, text, nil)
	assertJitEqualsGo(t, prog, nil, 10000)
}

func TestJitFastMemSyscalls(t *testing.T) {
	origSync := jitSyncCompile
	origUse := useJitLoop
	jitSyncCompile = true
	useJitLoop = true
	defer func() { jitSyncCompile = origSync; useJitLoop = origUse }()

	// Syscall registry for reference comparison
	var scMemcpy = SyscallFunc3(func(vm VM, dst, src, n uint64) (uint64, error) {
		cost := uint64(10)
		if n/250 > cost {
			cost = n / 250
		}
		if err := vm.ComputeMeter().Consume(cost); err != nil {
			return 0, err
		}
		if (dst >= src && dst-src < n) || (src >= dst && src-dst < n) {
			return 0, fmt.Errorf("overlap")
		}
		if n == 0 {
			return 0, nil
		}
		d, err := vm.Translate(dst, n, true)
		if err != nil {
			return 0, err
		}
		s, err := vm.Translate(src, n, false)
		if err != nil {
			return 0, err
		}
		copy(d, s)
		return 0, nil
	})
	var scMemset = SyscallFunc3(func(vm VM, dst, c, n uint64) (uint64, error) {
		cost := uint64(10)
		if n/250 > cost {
			cost = n / 250
		}
		if err := vm.ComputeMeter().Consume(cost); err != nil {
			return 0, err
		}
		d, err := vm.Translate(dst, n, true)
		if err != nil {
			return 0, err
		}
		for i := range d {
			d[i] = byte(c)
		}
		return 0, nil
	})
	var scMemcmp = SyscallFunc4(func(vm VM, a1, a2, n, resPtr uint64) (uint64, error) {
		cost := uint64(10)
		if n/250 > cost {
			cost = n / 250
		}
		if err := vm.ComputeMeter().Consume(cost); err != nil {
			return 0, err
		}
		s1, err := vm.Translate(a1, n, false)
		if err != nil {
			return 0, err
		}
		s2, err := vm.Translate(a2, n, false)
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
		out, err := vm.Translate(resPtr, 4, true)
		if err != nil {
			return 0, err
		}
		out[0] = byte(diff)
		out[1] = byte(diff >> 8)
		out[2] = byte(diff >> 16)
		out[3] = byte(diff >> 24)
		return 0, nil
	})
	reg := SyscallRegistry(func(h uint32) (Syscall, bool) {
		switch h {
		case jitHashMemcpy:
			return scMemcpy, true
		case jitHashMemset:
			return scMemset, true
		case jitHashMemcmp:
			return scMemcmp, true
		}
		return nil, false
	})

	runPair := func(name string, text []Slot, maxCU int) {
		t.Helper()
		prog := buildTestProgram(sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}, text, nil)
		runOne := func(useJit bool) (uint64, uint64, error) {
			prev := useJitLoop
			useJitLoop = useJit
			defer func() { useJitLoop = prev }()
			meter := cu.NewComputeMeter(uint64(maxCU))
			var ip Interpreter
			ip.Init(prog, &VMOpts{
				HeapMax:               32768,
				MaxCU:                 maxCU,
				ComputeMeter:          &meter,
				Syscalls:              reg,
				DisableStackFrameGaps: true,
				EnableFastMemSyscalls: true,
			})
			defer ip.Finish()
			ret, cuUsed, err := ip.Run()
			return ret, cuUsed, err
		}
		wRet, wCU, wErr := runOne(false)
		gRet, gCU, gErr := runOne(true)
		if (wErr == nil) != (gErr == nil) || wRet != gRet || wCU != gCU {
			t.Fatalf("%s mismatch: want=(%#x,%d,%v) got=(%#x,%d,%v)", name, wRet, wCU, wErr, gRet, gCU, gErr)
		}
	}

	heapLo := int32(uint32(VaddrHeap & 0xFFFFFFFF))
	heapHi := int32(uint32(VaddrHeap >> 32))
	heap64Lo := int32(uint32((VaddrHeap + 64) & 0xFFFFFFFF))
	heap4Lo := int32(uint32((VaddrHeap + 4) & 0xFFFFFFFF))

	text1 := []Slot{
		makeSlot(OpLddw, 1, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 2, 0, 0, 0xAB),
		makeSlot(OpMov64Imm, 3, 0, 0, 37),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemset)),
		makeSlot(OpLddw, 1, 0, 0, heap64Lo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpLddw, 2, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 3, 0, 0, 37),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcpy)),
		makeSlot(OpLddw, 1, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpLddw, 2, 0, 0, heap64Lo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 3, 0, 0, 37),
		makeSlot(OpMov64Reg, 4, 10, 0, 0),
		makeSlot(OpAdd64Imm, 4, 0, 0, -8),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcmp)),
		makeSlot(OpStb, 2, 0, 35, 0x20),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcmp)),
		makeSlot(OpLdxw, 6, 10, -8, 0),
		makeSlot(OpMov64Imm, 3, 0, 0, 0),
		makeSlot(OpAdd64Imm, 4, 0, 0, -8),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcmp)),
		makeSlot(OpLdxw, 0, 10, -16, 0),
		makeSlot(OpAdd64Reg, 0, 6, 0, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	runPair("memset+memcpy+memcmp", text1, 10000)

	text2 := []Slot{
		makeSlot(OpLddw, 1, 0, 0, heap4Lo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpLddw, 2, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 3, 0, 0, 16),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcpy)),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	runPair("overlap-memcpy", text2, 10000)

	text3 := []Slot{
		makeSlot(OpLddw, 1, 0, 0, heapLo),
		makeSlot(0, 0, 0, 0, heapHi),
		makeSlot(OpMov64Imm, 2, 0, 0, 0x55),
		makeSlot(OpMov64Imm, 3, 0, 0, 3000),
		makeSlot(OpCall, 0, 0, 0, int32(jitHashMemset)),
		makeSlot(OpLdxb, 0, 1, 2999, 0),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	runPair("large-memset-bail", text3, 10000)
}

// TestJitUnmarkedStackPagesCleanAfterFinish reproduces the exact sequence from
// review Note 21 item 1:
//   1. runJit declines entry at pc=0 (entry==0), so runFast pushes f1 (depth 2)
//      and f2 (depth 3).
//   2. f2 invokes a syscall (returning to Go), then runJit resumes inside f2 at
//      depth 3.
//   3. f2 exits natively into f1 (depth 2), and f1 executes an unchecked v0
//      r10-8 store on frame page 1 (which runFast never marked dirty).
//   4. Finish() must zero frame page 1 so the pooled stack buffer is all-zero.
func TestJitUnmarkedStackPagesCleanAfterFinish(t *testing.T) {
	prevJit, prevAsm, prevSync, prevPool := useJitLoop, useAsmLoop, jitSyncCompile, UsePool
	useJitLoop, useAsmLoop, jitSyncCompile, UsePool = true, false, true, true
	defer func() {
		useJitLoop, useAsmLoop, jitSyncCompile, UsePool = prevJit, prevAsm, prevSync, prevPool
	}()

	const scHash uint32 = 0x12345678
	scNop := SyscallFunc0(func(vm VM) (uint64, error) { return 0, nil })
	reg := SyscallRegistry(func(h uint32) (Syscall, bool) {
		if h == scHash {
			return scNop, true
		}
		return nil, false
	})

	// pc 0: call f1 (pc 2)
	// pc 1: exit
	// pc 2 (f1): call f2 (pc 6)
	// pc 3: mov64 r0, 0x1337
	// pc 4: stxdw [r10-8], r0   <-- unchecked v0 r10 store on frame page 1!
	// pc 5: exit
	// pc 6 (f2): call scNop     <-- forces bail to Go, then runJit resumes at pc 7 (depth 3)
	// pc 7: exit                <-- native OpExit back to f1 (depth 2)
	text := []Slot{
		makeSlot(OpCall, 0, 0, 0, 1),          // 0 -> 2 (f1)
		makeSlot(OpExit, 0, 0, 0, 0),          // 1
		makeSlot(OpCall, 0, 0, 0, 3),          // 2 -> 6 (f2)
		makeSlot(OpMov64Imm, 0, 0, 0, 0x1337), // 3
		makeSlot(OpStxdw, 10, 0, -8, 0),       // 4
		makeSlot(OpExit, 0, 0, 0, 0),          // 5
		makeSlot(OpCall, 0, 0, 0, int32(scHash)), // 6 (syscall)
		makeSlot(OpExit, 0, 0, 0, 0),          // 7
	}
	p := buildTestProgram(sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}, text, map[uint32]int64{
		1: 2,
		3: 6,
	})

	// Pre-compile JIT and force pc=0,2,6 to decline native entry so runFast
	// pushes f1 and f2 before runJit resumes at pc=7 (depth 3).
	cm0 := cu.NewComputeMeter(1000)
	ip0 := NewInterpreter(p, &VMOpts{
		HeapMax:               4096,
		ComputeMeter:          &cm0,
		Syscalls:              reg,
		SyscallsID:            1,
		DisableStackFrameGaps: true,
	})
	ip0.Finish()
	jc := p.jitCode[0][1].Load()
	if jc == nil {
		jc = p.jitCode[0][0].Load()
	}
	if jc == nil {
		// Trigger sync compile via a dry run first.
		cmDry := cu.NewComputeMeter(1000)
		ipDry := NewInterpreter(p, &VMOpts{
			HeapMax:               4096,
			ComputeMeter:          &cmDry,
			Syscalls:              reg,
			DisableStackFrameGaps: true,
		})
		_, _, err := ipDry.Run()
		ipDry.Finish()
		if err != nil {
			t.Fatalf("dry run failed: %v", err)
		}
		jc = p.jitCode[0][1].Load()
		if jc == nil {
			jc = p.jitCode[0][0].Load()
		}
	}
	if jc == nil || !jc.fastStack {
		t.Fatalf("expected fastStack JIT code, got %+v", jc)
	}
	jc.pcTable[0] = 0
	jc.pcTable[2] = 0

	cm := cu.NewComputeMeter(1000)
	ip := NewInterpreter(p, &VMOpts{
		HeapMax:               4096,
		ComputeMeter:          &cm,
		Syscalls:              reg,
		SyscallsID:            1,
		DisableStackFrameGaps: true,
	})
	stackBuf := ip.stack.mem
	ret, _, err := ip.Run()
	if err != nil || ret != 0x1337 {
		ip.Finish()
		t.Fatalf("unexpected run result: ret=%#x err=%v", ret, err)
	}
	if ip.regions[VaddrStack>>32].dirty&(1<<1) == 0 {
		ip.Finish()
		t.Fatalf("expected frame page 1 dirty bit to be set, got dirty=%#x", ip.regions[VaddrStack>>32].dirty)
	}
	ip.Finish()

	// Verify every byte of the stack buffer returned to the pool is zeroed.
	for i := 0; i < StackMax; i++ {
		if stackBuf[i] != 0 {
			t.Fatalf("pooled stack buffer dirty after Finish at byte %d: got %#x", i, stackBuf[i])
		}
	}
}

func TestJitMemoryBytesAndCacheHygiene(t *testing.T) {
	prevJit, prevSync := useJitLoop, jitSyncCompile
	useJitLoop, jitSyncCompile = false, true
	defer func() { useJitLoop, jitSyncCompile = prevJit, prevSync }()

	text := []Slot{
		makeSlot(OpMov64Imm, 0, 0, 0, 42),
		makeSlot(OpExit, 0, 0, 0, 0),
	}
	p := buildTestProgram(sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}, text, nil)
	baseMem := p.MemoryBytes()

	useJitLoop = true
	estMem := p.MemoryBytes()
	if estMem <= baseMem {
		t.Fatalf("expected upfront JIT MemoryBytes > base: base=%d est=%d", baseMem, estMem)
	}
	_, _, err, _ := runInterpWithMode(t, p, make([]byte, 64), 100, true, false)
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	compiledMem := p.MemoryBytes()
	if compiledMem <= baseMem {
		t.Fatalf("expected compiled JIT MemoryBytes > base: base=%d compiled=%d", baseMem, compiledMem)
	}

	// Verify evictInputCache(0) removes real region 0 even if an empty entry precedes it,
	// and SetInputRegionData clears inCache base pointers.
	var ip Interpreter
	dummy := make([]byte, 64)
	ip.inCache[0] = emptyRegion
	ip.inCache[1] = memRegion{base: unsafe.Pointer(&dummy[0]), start: 0, rlen: 64, wlen: 64}
	ip.inCacheCount = 2
	ip.evictInputCache(0)
	if ip.inCacheCount != 0 {
		t.Fatalf("evictInputCache(0) left %d entries", ip.inCacheCount)
	}
	ip.inCache[0] = memRegion{base: unsafe.Pointer(&dummy[0]), start: 64, rlen: 64, wlen: 64}
	ip.inCacheCount = 1
	ip.cacheInputs, ip.inCacheUsed = true, true
	ip.inputRegions = []InputRegion{{Offset: 0, RegionSize: 64, AddressSpaceReserved: 64, Data: dummy}}
	if !ip.SetInputRegionData(VaddrInput, dummy, 64, true, nil) {
		t.Fatalf("SetInputRegionData failed")
	}
	if ip.inCache[0].base != nil {
		t.Fatalf("SetInputRegionData left stale base pointer in inCache[0]")
	}
}

func TestJitEarlyCompileAbort(t *testing.T) {
	// 1. Reject upfront on slot count > jitMaxSlots.
	huge := make([]Slot, jitMaxSlots+1)
	if _, err := compileJit(huge, fastFlags{}, false, false, nil, nil, false, 0); err == nil {
		t.Fatalf("expected error for slot count > jitMaxSlots")
	}

	// 2. Straight-line program with > jitMaxInMisses non-coalesced loads (alternating
	// base regs so each load emits an inMiss stub) must abort mid-block.
	nLoads := jitMaxInMisses + 64
	straight := make([]Slot, nLoads+1)
	for i := 0; i < nLoads; i++ {
		base := uint8(1 + (i & 1))
		straight[i] = makeSlot(OpLdxdw, 0, base, 0, 0)
	}
	straight[nLoads] = makeSlot(OpExit, 0, 0, 0, 0)
	if _, err := compileJit(straight, fastFlags{}, false, false, nil, nil, false, 0); err == nil {
		t.Fatalf("expected early abort for > jitMaxInMisses straight-line loads")
	}
}

func TestJitShrinkScratchReleasesProgram(t *testing.T) {
	// Compile a large enough program to grow code/block/fixup scratch beyond shrink thresholds.
	n := 40000
	text := make([]Slot, n+1)
	for i := 0; i < n; i++ {
		if i%32 == 0 {
			text[i] = makeSlot(OpCall, 0, 0, 0, int32(jitHashMemcpy))
		} else {
			text[i] = makeSlot(OpAdd64Imm, 0, 0, 0, 1)
		}
	}
	text[n] = makeSlot(OpExit, 0, 0, 0, 0)
	var c jitCompiler
	jc, err := c.compile(text, fastFlags{}, false, false, make([]int32, n+1), nil, false, 0)
	if err != nil || jc == nil {
		t.Fatalf("compile failed: jc=%v err=%v", jc, err)
	}
	c.shrinkScratch()
	if c.text != nil || c.fastCalls != nil {
		t.Fatalf("shrinkScratch retained program slices: text=%v fastCalls=%v", c.text != nil, c.fastCalls != nil)
	}
	if c.x.b != nil || c.blockOffs != nil || c.isBlock != nil || c.memcpyFixups != nil {
		t.Fatalf("shrinkScratch failed to release oversized scratch buffers")
	}
}

func TestJitSlabReclaimConcurrent(t *testing.T) {
	prevJit, prevAsm, prevSync := useJitLoop, useAsmLoop, jitSyncCompile
	useJitLoop, useAsmLoop, jitSyncCompile = true, false, true
	defer func() {
		useJitLoop, useAsmLoop, jitSyncCompile = prevJit, prevAsm, prevSync
	}()

	// Emit ~80 KiB native code per program so 60 programs span multiple 4 MiB slabs,
	// executing concurrently while earlier programs are dropped and GCd.
	n := 3000
	text := make([]Slot, n+1)
	for i := 0; i < n; i++ {
		text[i] = makeSlot(OpAdd64Imm, 0, 0, 0, 1)
	}
	text[n] = makeSlot(OpExit, 0, 0, 0, 0)

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				p := buildTestProgram(sbpfver.SbpfVersion{Version: sbpfver.SbpfVersionV0}, text, nil)
				cm := cu.NewComputeMeter(100000)
				ip := NewInterpreter(p, &VMOpts{
					HeapMax:               4096,
					ComputeMeter:          &cm,
					Syscalls:              noSyscalls,
					SyscallsID:            1,
					DisableStackFrameGaps: true,
				})
				ret, _, err := ip.Run()
				ip.Finish()
				if err != nil || ret != uint64(n) {
					t.Errorf("concurrent slab run failed: ret=%d err=%v", ret, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	runtime.GC()
	runtime.GC()
	if got := globalJitArena.activeSlabs.Load(); got > jitMaxSlabs {
		t.Fatalf("activeSlabs exceeded cap: %d", got)
	}
}
