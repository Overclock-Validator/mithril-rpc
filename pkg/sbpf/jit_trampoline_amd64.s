//go:build linux && amd64 && !purego

#include "textflag.h"
#include "funcdata.h"

// func runJitLoop(entry uintptr, r *[16]uint64, regions *[numFastRegions]memRegion, stack *Stack, rem uint64, pcTable *uintptr) (newPC int64, newRem uint64)
//
// Calls into native x86-64 code compiled from Program.Text.
// Register contract inside JIT code:
//   RAX, RCX, RDX  scratch (and DIV/MOD/shift); return value RAX = newPC
//   RBX            SBPF r0
//   RSI            SBPF r1
//   RDI            SBPF r2
//   R8             SBPF r3
//   R9             SBPF r4
//   R10            SBPF r5
//   R11            hostR10 = r[10] - regions[2].fullStart + regions[2].base
//   R12            regions (*[numFastRegions]memRegion)
//   R13            rem (remaining CU budget in chunk; returned as newRem)
//   R14            Go g (untouched)
//   R15            r (*[16]uint64; SBPF r6..r10 live at 48(R15)..80(R15))
//   RBP            frame pointer (untouched)
//   RSP            8(RSP)=stack, 16(RSP)=pcTable, 24(RSP)=scratch
TEXT ·runJitLoop(SB), NOSPLIT, $104-64
	NO_LOCAL_POINTERS
	MOVQ stack+24(FP), AX
	MOVQ AX, 0(SP)
	MOVQ pcTable+40(FP), AX
	MOVQ AX, 8(SP)
	MOVQ entry+0(FP), AX
	MOVQ r+8(FP), R15
	MOVQ regions+16(FP), R12
	MOVQ rem+32(FP), R13
	MOVQ 0(R15), BX
	MOVQ 8(R15), SI
	MOVQ 16(R15), DI
	MOVQ 24(R15), R8
	MOVQ 32(R15), R9
	MOVQ 40(R15), R10
	// R11 = r[10] - regions[2].fullStart(184) + regions[2].base(128)
	MOVQ 80(R15), R11
	SUBQ 184(R12), R11
	ADDQ 128(R12), R11
	CALL AX
	MOVQ BX, 0(R15)
	MOVQ SI, 8(R15)
	MOVQ DI, 16(R15)
	MOVQ R8, 24(R15)
	MOVQ R9, 32(R15)
	MOVQ R10, 40(R15)
	MOVQ AX, newPC+48(FP)
	MOVQ R13, newRem+56(FP)
	RET
