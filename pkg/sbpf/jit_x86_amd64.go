//go:build linux && amd64 && !purego

package sbpf

import (
	"encoding/binary"
	"errors"
)

// x86-64 GPR encodings.
const (
	xRAX uint8 = 0
	xRCX uint8 = 1
	xRDX uint8 = 2
	xRBX uint8 = 3
	xRSP uint8 = 4
	xRBP uint8 = 5
	xRSI uint8 = 6
	xRDI uint8 = 7
	xR8  uint8 = 8
	xR9  uint8 = 9
	xR10 uint8 = 10
	xR11 uint8 = 11
	xR12 uint8 = 12
	xR13 uint8 = 13
	xR14 uint8 = 14
	xR15 uint8 = 15
)

// x86-64 Jcc opcode second bytes (0F 8x rel32).
const (
	jccB  uint8 = 0x82 // JB / JC / JNAE (unsigned <)
	jccAE uint8 = 0x83 // JAE / JNC / JNB (unsigned >=)
	jccE  uint8 = 0x84 // JE / JZ
	jccNE uint8 = 0x85 // JNE / JNZ
	jccBE uint8 = 0x86 // JBE / JNA (unsigned <=)
	jccA  uint8 = 0x87 // JA / JNBE (unsigned >)
	jccL  uint8 = 0x8C // JL / JNGE (signed <)
	jccGE uint8 = 0x8D // JGE / JNL (signed >=)
	jccLE uint8 = 0x8E // JLE / JNG (signed <=)
	jccG  uint8 = 0x8F // JG / JNLE (signed >)
)

// ALU /1 group extensions (0x81 /ext id, 0x83 /ext ib).
const (
	aluExtAdd uint8 = 0
	aluExtOr  uint8 = 1
	aluExtAnd uint8 = 4
	aluExtSub uint8 = 5
	aluExtXor uint8 = 6
	aluExtCmp uint8 = 7
)

// Shift group extensions (0xC1 /ext ib, 0xD3 /ext).
const (
	shExtShl uint8 = 4
	shExtShr uint8 = 5
	shExtSar uint8 = 7
)

type x86Buf struct {
	b   []byte
	err error
}

func (x *x86Buf) pos() int { return len(x.b) }

func (x *x86Buf) u8(v uint8) { x.b = append(x.b, v) }

func (x *x86Buf) u32(v uint32) {
	x.b = binary.LittleEndian.AppendUint32(x.b, v)
}

func (x *x86Buf) u64(v uint64) {
	x.b = binary.LittleEndian.AppendUint64(x.b, v)
}

func (x *x86Buf) patchRel32(patchOff int, targetOff int) {
	rel := int32(targetOff - (patchOff + 4))
	binary.LittleEndian.PutUint32(x.b[patchOff:patchOff+4], uint32(rel))
}

func (x *x86Buf) rex(w bool, reg, idx, rm uint8) {
	var r uint8 = 0x40
	if w {
		r |= 0x08
	}
	if reg >= 8 {
		r |= 0x04
	}
	if idx >= 8 {
		r |= 0x02
	}
	if rm >= 8 {
		r |= 0x01
	}
	if r != 0x40 {
		x.u8(r)
	}
}

func (x *x86Buf) rexForce(w bool, reg, idx, rm uint8) {
	var r uint8 = 0x40
	if w {
		r |= 0x08
	}
	if reg >= 8 {
		r |= 0x04
	}
	if idx >= 8 {
		r |= 0x02
	}
	if rm >= 8 {
		r |= 0x01
	}
	x.u8(r)
}

func modRM(mod, reg, rm uint8) uint8 {
	return (mod << 6) | ((reg & 7) << 3) | (rm & 7)
}

// emitMem emits ModRM (+ SIB if base&7==4) + disp for [base + disp].
func (x *x86Buf) emitMem(reg, base uint8, disp int32) {
	b3 := base & 7
	needSIB := b3 == 4 // RSP or R12
	if disp == 0 && b3 != 5 {
		x.u8(modRM(0, reg, b3))
		if needSIB {
			x.u8(0x24) // scale=0, index=4 (none), base=4
		}
		return
	}
	if disp >= -128 && disp <= 127 {
		x.u8(modRM(1, reg, b3))
		if needSIB {
			x.u8(0x24)
		}
		x.u8(uint8(int8(disp)))
		return
	}
	x.u8(modRM(2, reg, b3))
	if needSIB {
		x.u8(0x24)
	}
	x.u32(uint32(disp))
}

// RET (1 byte)
func (x *x86Buf) ret() { x.u8(0xC3) }

// JMP rel32; returns offset of rel32 to patch.
func (x *x86Buf) jmpRel32() int {
	x.u8(0xE9)
	p := x.pos()
	x.u32(0)
	return p
}

// CALL rel32; returns offset of rel32 to patch.
func (x *x86Buf) callRel32() int {
	x.u8(0xE8)
	p := x.pos()
	x.u32(0)
	return p
}

// Jcc rel32; returns offset of rel32 to patch.
func (x *x86Buf) jccRel32(cc uint8) int {
	x.u8(0x0F)
	x.u8(cc)
	p := x.pos()
	x.u32(0)
	return p
}

// Jcc rel8 (2 bytes); cc is a jcc* constant (0x82..0x8F -> 0x72..0x7F).
func (x *x86Buf) jccRel8(cc uint8) int {
	x.u8(cc - 0x10)
	p := x.pos()
	x.u8(0)
	return p
}

func (x *x86Buf) patchRel8(patchOff int, targetOff int) {
	rel := targetOff - (patchOff + 1)
	if rel < -128 || rel > 127 {
		if x.err == nil {
			x.err = errors.New("sbpf jit: rel8 out of range")
		}
		return
	}
	x.b[patchOff] = uint8(int8(rel))
}

// JMP [base + index*8] (base&7 != 5, index != RSP).
func (x *x86Buf) jmpMemIdx8(base, index uint8) {
	x.rex(false, 0, index, base)
	x.u8(0xFF)
	x.u8(modRM(0, 4, 4)) // /4 = JMP r/m64, rm=4 -> SIB
	x.u8((3 << 6) | ((index & 7) << 3) | (base & 7))
}

// MOV r64, r64 (dst = src)
func (x *x86Buf) movRR64(dst, src uint8) {
	if dst == src {
		return
	}
	x.rex(true, src, 0, dst)
	x.u8(0x89)
	x.u8(modRM(3, src, dst))
}

// MOV r32, r32 (dst = uint64(uint32(src)))
func (x *x86Buf) movRR32(dst, src uint8) {
	x.rex(false, src, 0, dst)
	x.u8(0x89)
	x.u8(modRM(3, src, dst))
}

// MOVSXD r64, r32 (dst = int64(int32(src)))
func (x *x86Buf) movsxdRR(dst, src uint8) {
	x.rex(true, dst, 0, src)
	x.u8(0x63)
	x.u8(modRM(3, dst, src))
}

// MOV r64, [base + disp]
func (x *x86Buf) movRM64(dst, base uint8, disp int32) {
	x.rex(true, dst, 0, base)
	x.u8(0x8B)
	x.emitMem(dst, base, disp)
}

// MOV r32, [base + disp] (zero-extends to 64-bit)
func (x *x86Buf) movRM32(dst, base uint8, disp int32) {
	x.rex(false, dst, 0, base)
	x.u8(0x8B)
	x.emitMem(dst, base, disp)
}

// MOVZX r32, word ptr [base + disp]
func (x *x86Buf) movzxRM16(dst, base uint8, disp int32) {
	x.rex(false, dst, 0, base)
	x.u8(0x0F)
	x.u8(0xB7)
	x.emitMem(dst, base, disp)
}

// MOVZX r32, byte ptr [base + disp]
func (x *x86Buf) movzxRM8(dst, base uint8, disp int32) {
	x.rex(false, dst, 0, base)
	x.u8(0x0F)
	x.u8(0xB6)
	x.emitMem(dst, base, disp)
}

// MOV [base + disp], r64
func (x *x86Buf) movMR64(base uint8, disp int32, src uint8) {
	x.rex(true, src, 0, base)
	x.u8(0x89)
	x.emitMem(src, base, disp)
}

// MOV [base + disp], r32
func (x *x86Buf) movMR32(base uint8, disp int32, src uint8) {
	x.rex(false, src, 0, base)
	x.u8(0x89)
	x.emitMem(src, base, disp)
}

// MOV word ptr [base + disp], r16
func (x *x86Buf) movMR16(base uint8, disp int32, src uint8) {
	x.u8(0x66)
	x.rex(false, src, 0, base)
	x.u8(0x89)
	x.emitMem(src, base, disp)
}

// MOV byte ptr [base + disp], r8
func (x *x86Buf) movMR8(base uint8, disp int32, src uint8) {
	if src >= 4 && src <= 7 {
		x.rexForce(false, src, 0, base)
	} else {
		x.rex(false, src, 0, base)
	}
	x.u8(0x88)
	x.emitMem(src, base, disp)
}

// MOV r32, imm32 (zero-extends to 64-bit)
func (x *x86Buf) movRI32(dst uint8, imm uint32) {
	if imm == 0 {
		x.xorRR32(dst, dst)
		return
	}
	x.rex(false, 0, 0, dst)
	x.u8(0xB8 + (dst & 7))
	x.u32(imm)
}

// MOV r64, sign-extended imm32
func (x *x86Buf) movRI64S32(dst uint8, imm int32) {
	if imm >= 0 {
		x.movRI32(dst, uint32(imm))
		return
	}
	x.rex(true, 0, 0, dst)
	x.u8(0xC7)
	x.u8(modRM(3, 0, dst))
	x.u32(uint32(imm))
}

// MOVABS r64, imm64
func (x *x86Buf) movRI64(dst uint8, imm uint64) {
	if imm <= 0xFFFFFFFF {
		x.movRI32(dst, uint32(imm))
		return
	}
	if int64(imm) >= -0x80000000 && int64(imm) <= 0x7FFFFFFF {
		x.movRI64S32(dst, int32(imm))
		return
	}
	x.rex(true, 0, 0, dst)
	x.u8(0xB8 + (dst & 7))
	x.u64(imm)
}

// MOV qword ptr [base + disp], sign-extended imm32
func (x *x86Buf) movMI64S32(base uint8, disp int32, imm int32) {
	x.rex(true, 0, 0, base)
	x.u8(0xC7)
	x.emitMem(0, base, disp)
	x.u32(uint32(imm))
}

// MOV dword ptr [base + disp], imm32
func (x *x86Buf) movMI32(base uint8, disp int32, imm uint32) {
	x.rex(false, 0, 0, base)
	x.u8(0xC7)
	x.emitMem(0, base, disp)
	x.u32(imm)
}

// MOV word ptr [base + disp], imm16
func (x *x86Buf) movMI16(base uint8, disp int32, imm uint16) {
	x.u8(0x66)
	x.rex(false, 0, 0, base)
	x.u8(0xC7)
	x.emitMem(0, base, disp)
	x.u8(uint8(imm))
	x.u8(uint8(imm >> 8))
}

// MOV byte ptr [base + disp], imm8
func (x *x86Buf) movMI8(base uint8, disp int32, imm uint8) {
	x.rex(false, 0, 0, base)
	x.u8(0xC6)
	x.emitMem(0, base, disp)
	x.u8(imm)
}

// LEA r64, [base + disp]
func (x *x86Buf) leaRM64(dst, base uint8, disp int32) {
	x.rex(true, dst, 0, base)
	x.u8(0x8D)
	x.emitMem(dst, base, disp)
}

// XOR r32, r32
func (x *x86Buf) xorRR32(dst, src uint8) {
	x.rex(false, src, 0, dst)
	x.u8(0x31)
	x.u8(modRM(3, src, dst))
}

// ALU op r64, r64 (opcode: ADD=0x01, OR=0x09, AND=0x21, SUB=0x29, XOR=0x31, CMP=0x39)
func (x *x86Buf) aluRR64(op, dst, src uint8) {
	x.rex(true, src, 0, dst)
	x.u8(op)
	x.u8(modRM(3, src, dst))
}

// ALU op r32, r32
func (x *x86Buf) aluRR32(op, dst, src uint8) {
	x.rex(false, src, 0, dst)
	x.u8(op)
	x.u8(modRM(3, src, dst))
}

// ALU op r64, [base+disp] (opcode: ADD=0x03, OR=0x0B, AND=0x23, SUB=0x2B, XOR=0x33, CMP=0x3B)
func (x *x86Buf) aluRM64(op, dst, base uint8, disp int32) {
	x.rex(true, dst, 0, base)
	x.u8(op)
	x.emitMem(dst, base, disp)
}

// ALU op r32, [base+disp]
func (x *x86Buf) aluRM32(op, dst, base uint8, disp int32) {
	x.rex(false, dst, 0, base)
	x.u8(op)
	x.emitMem(dst, base, disp)
}

// ALU op [base+disp], r64 (opcode: ADD=0x01, OR=0x09, AND=0x21, SUB=0x29, XOR=0x31, CMP=0x39)
func (x *x86Buf) aluMR64(op, base uint8, disp int32, src uint8) {
	x.rex(true, src, 0, base)
	x.u8(op)
	x.emitMem(src, base, disp)
}

// ALU op r64, sign-extended imm32 (ext: aluExt*)
func (x *x86Buf) aluRI64(ext, dst uint8, imm int32) {
	x.rex(true, 0, 0, dst)
	if imm >= -128 && imm <= 127 {
		x.u8(0x83)
		x.u8(modRM(3, ext, dst))
		x.u8(uint8(int8(imm)))
		return
	}
	x.u8(0x81)
	x.u8(modRM(3, ext, dst))
	x.u32(uint32(imm))
}

// ALU op r32, imm32 (ext: aluExt*)
func (x *x86Buf) aluRI32(ext, dst uint8, imm int32) {
	x.rex(false, 0, 0, dst)
	if imm >= -128 && imm <= 127 {
		x.u8(0x83)
		x.u8(modRM(3, ext, dst))
		x.u8(uint8(int8(imm)))
		return
	}
	x.u8(0x81)
	x.u8(modRM(3, ext, dst))
	x.u32(uint32(imm))
}

// ALU op [base+disp], sign-extended imm32 (64-bit)
func (x *x86Buf) aluMI64(ext, base uint8, disp int32, imm int32) {
	x.rex(true, 0, 0, base)
	if imm >= -128 && imm <= 127 {
		x.u8(0x83)
		x.emitMem(ext, base, disp)
		x.u8(uint8(int8(imm)))
		return
	}
	x.u8(0x81)
	x.emitMem(ext, base, disp)
	x.u32(uint32(imm))
}

// TEST r64, r64
func (x *x86Buf) testRR64(a, b uint8) {
	x.rex(true, b, 0, a)
	x.u8(0x85)
	x.u8(modRM(3, b, a))
}

// TEST r32, r32
func (x *x86Buf) testRR32(a, b uint8) {
	x.rex(false, b, 0, a)
	x.u8(0x85)
	x.u8(modRM(3, b, a))
}

// TEST r64, sign-extended imm32
func (x *x86Buf) testRI64(dst uint8, imm int32) {
	x.rex(true, 0, 0, dst)
	x.u8(0xF7)
	x.u8(modRM(3, 0, dst))
	x.u32(uint32(imm))
}

// TEST [base+disp], sign-extended imm32 (64-bit)
func (x *x86Buf) testMI64(base uint8, disp int32, imm int32) {
	x.rex(true, 0, 0, base)
	x.u8(0xF7)
	x.emitMem(0, base, disp)
	x.u32(uint32(imm))
}

// NEG r64 / r32
func (x *x86Buf) negR64(dst uint8) {
	x.rex(true, 0, 0, dst)
	x.u8(0xF7)
	x.u8(modRM(3, 3, dst))
}

func (x *x86Buf) negR32(dst uint8) {
	x.rex(false, 0, 0, dst)
	x.u8(0xF7)
	x.u8(modRM(3, 3, dst))
}

// IMUL r64, r64 (dst *= src)
func (x *x86Buf) imulRR64(dst, src uint8) {
	x.rex(true, dst, 0, src)
	x.u8(0x0F)
	x.u8(0xAF)
	x.u8(modRM(3, dst, src))
}

// IMUL r32, r32 (dst *= src)
func (x *x86Buf) imulRR32(dst, src uint8) {
	x.rex(false, dst, 0, src)
	x.u8(0x0F)
	x.u8(0xAF)
	x.u8(modRM(3, dst, src))
}

// IMUL r64, r64, sign-extended imm32
func (x *x86Buf) imulRRI64(dst, src uint8, imm int32) {
	x.rex(true, dst, 0, src)
	if imm >= -128 && imm <= 127 {
		x.u8(0x6B)
		x.u8(modRM(3, dst, src))
		x.u8(uint8(int8(imm)))
		return
	}
	x.u8(0x69)
	x.u8(modRM(3, dst, src))
	x.u32(uint32(imm))
}

// IMUL r32, r32, imm32
func (x *x86Buf) imulRRI32(dst, src uint8, imm int32) {
	x.rex(false, dst, 0, src)
	if imm >= -128 && imm <= 127 {
		x.u8(0x6B)
		x.u8(modRM(3, dst, src))
		x.u8(uint8(int8(imm)))
		return
	}
	x.u8(0x69)
	x.u8(modRM(3, dst, src))
	x.u32(uint32(imm))
}

// DIV r64 (RDX:RAX / rm -> RAX=quot, RDX=rem)
func (x *x86Buf) divR64(rm uint8) {
	x.rex(true, 0, 0, rm)
	x.u8(0xF7)
	x.u8(modRM(3, 6, rm))
}

// DIV r32 (EDX:EAX / rm -> EAX=quot, EDX=rem)
func (x *x86Buf) divR32(rm uint8) {
	x.rex(false, 0, 0, rm)
	x.u8(0xF7)
	x.u8(modRM(3, 6, rm))
}

// Shift r64 by imm8 (ext: shExtShl, shExtShr, shExtSar)
func (x *x86Buf) shiftRI64(ext, dst, imm uint8) {
	x.rex(true, 0, 0, dst)
	if imm == 1 {
		x.u8(0xD1)
		x.u8(modRM(3, ext, dst))
		return
	}
	x.u8(0xC1)
	x.u8(modRM(3, ext, dst))
	x.u8(imm)
}

// Shift r32 by imm8
func (x *x86Buf) shiftRI32(ext, dst, imm uint8) {
	x.rex(false, 0, 0, dst)
	if imm == 1 {
		x.u8(0xD1)
		x.u8(modRM(3, ext, dst))
		return
	}
	x.u8(0xC1)
	x.u8(modRM(3, ext, dst))
	x.u8(imm)
}

// Shift r64 by CL
func (x *x86Buf) shiftRCL64(ext, dst uint8) {
	x.rex(true, 0, 0, dst)
	x.u8(0xD3)
	x.u8(modRM(3, ext, dst))
}

// Shift r32 by CL
func (x *x86Buf) shiftRCL32(ext, dst uint8) {
	x.rex(false, 0, 0, dst)
	x.u8(0xD3)
	x.u8(modRM(3, ext, dst))
}

// MOVDQU xmm0, [base + disp] (F3 0F 6F /r)
func (x *x86Buf) movdquXM(xmm, base uint8, disp int32) {
	x.u8(0xF3)
	x.rex(false, xmm, 0, base)
	x.u8(0x0F)
	x.u8(0x6F)
	x.emitMem(xmm, base, disp)
}

// MOVDQU [base + disp], xmm0 (F3 0F 7F /r)
func (x *x86Buf) movdquMX(base uint8, disp int32, xmm uint8) {
	x.u8(0xF3)
	x.rex(false, xmm, 0, base)
	x.u8(0x0F)
	x.u8(0x7F)
	x.emitMem(xmm, base, disp)
}

// BSWAP r32 (zero-extends to 64-bit)
func (x *x86Buf) bswap32(dst uint8) {
	x.rex(false, 0, 0, dst)
	x.u8(0x0F)
	x.u8(0xC8 + (dst & 7))
}

// BSWAP r64
func (x *x86Buf) bswap64(dst uint8) {
	x.rex(true, 0, 0, dst)
	x.u8(0x0F)
	x.u8(0xC8 + (dst & 7))
}

// ROL r16, imm8 (66 [REX.B] C1 /0 ib)
func (x *x86Buf) rol16Imm8(dst, imm uint8) {
	x.u8(0x66)
	x.rex(false, 0, 0, dst)
	x.u8(0xC1)
	x.u8(modRM(3, 0, dst))
	x.u8(imm)
}

// MOVZX r32, r16 (zero-extends 16-bit reg to 64-bit)
func (x *x86Buf) movzxRR16(dst, src uint8) {
	x.rex(false, dst, 0, src)
	x.u8(0x0F)
	x.u8(0xB7)
	x.u8(modRM(3, dst, src))
}


// REP MOVSB (F3 A4): copy RCX bytes from [RSI] to [RDI].
func (x *x86Buf) repMovsb() {
	x.u8(0xF3)
	x.u8(0xA4)
}

// REP STOSB (F3 AA): fill RCX bytes at [RDI] with AL.
func (x *x86Buf) repStosb() {
	x.u8(0xF3)
	x.u8(0xAA)
}
