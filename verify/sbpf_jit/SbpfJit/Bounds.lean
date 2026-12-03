import Std.Tactic.BVDecide

/-!
# Formal Bitvector Verification of Mithril SBF JIT Safety Invariants

This module formally verifies the exact x86-64 bitvector arithmetic emitted by
`pkg/sbpf/jit_compile_amd64.go` and `pkg/sbpf/jit_trampoline_amd64.s` using
the Lean 4 kernel-checked `bv_decide` tactic (zero `sorry`s).
-/

namespace Mithril.SbpfJit

/-- Exact x86-64 `SUBL start(RCX), EAX` zero-extended to 64 bits. -/
def jitSubStart (vma : BitVec 64) (start : BitVec 32) : BitVec 64 :=
  BitVec.zeroExtend 64 (vma.truncate 32 - start)

/-- Exact x86-64 bounds check in `emitLoad`, `emitStore`, `tryEmitCoalescedMem`,
    and `emitHelperTranslate`:
    `off = uint64(uint32(vma) - uint32(start))`, `off + span <= regLen`. -/
def jitBoundsOk (vma : BitVec 64) (start : BitVec 32) (regLen : BitVec 64) (span : BitVec 64) : Prop :=
  jitSubStart vma start + span ≤ regLen

/-- Theorem 1 (No 32-bit or 64-bit wraparound in single-access bounds check). -/
theorem single_access_no_wraparound
    (vma regLen span k : BitVec 64) (start : BitVec 32)
    (hRegLen : regLen ≤ 0x100000000#64)
    (hReg : BitVec.zeroExtend 64 start + regLen ≤ 0x100000000#64)
    (hSpanLo : 1#64 ≤ span) (hSpanHi : span ≤ 4096#64)
    (hCheck : jitBoundsOk vma start regLen span)
    (hK : k < span) :
    BitVec.zeroExtend 64 start ≤ BitVec.zeroExtend 64 (vma.truncate 32) ∧
    ((vma + k) >>> 32) = (vma >>> 32) ∧
    BitVec.zeroExtend 64 ((vma + k).truncate 32) =
      BitVec.zeroExtend 64 start + (jitSubStart vma start + k) ∧
    jitSubStart vma start + k < regLen := by
  unfold jitBoundsOk jitSubStart at *
  bv_decide

/-- Theorem 2 (1-byte fast bounds check equivalence). -/
theorem one_byte_bounds_equiv
    (vma regLen : BitVec 64) (start : BitVec 32)
    (hReg : regLen ≤ 0x100000000#64) :
    (jitSubStart vma start < regLen) ↔ jitBoundsOk vma start regLen 1#64 := by
  unfold jitBoundsOk jitSubStart
  bv_decide

/-- Theorem 3 (Coalesced load/store hoisting soundness in `tryEmitCoalescedMem`). -/
theorem coalesced_hoist_sound
    (base regLen span szK : BitVec 64) (start : BitVec 32) (minOff offK : BitVec 16)
    (hRegLen : regLen ≤ 0x100000000#64)
    (hReg : BitVec.zeroExtend 64 start + regLen ≤ 0x100000000#64)
    (hSpanLo : 1#64 ≤ span) (hSpanHi : span ≤ 4096#64)
    (hSzLo : 1#64 ≤ szK) (hSzHi : szK ≤ 8#64)
    (hOrder : BitVec.sle minOff offK = true)
    (hWithin : (BitVec.signExtend 64 offK - BitVec.signExtend 64 minOff) + szK ≤ span)
    (hHoisted : jitBoundsOk (base + BitVec.signExtend 64 minOff) start regLen span) :
    let vmaMin := base + BitVec.signExtend 64 minOff
    let vmaK   := base + BitVec.signExtend 64 offK
    let disp   := BitVec.signExtend 64 offK - BitVec.signExtend 64 minOff
    (vmaK >>> 32) = (vmaMin >>> 32) ∧
    jitBoundsOk vmaK start regLen szK ∧
    jitSubStart vmaMin start + disp = jitSubStart vmaK start := by
  unfold jitBoundsOk jitSubStart at *
  bv_decide

/-- Theorem 4 (`inMiss` helper recovery and `inCache` bounds check soundness). -/
theorem inmiss_recovery_and_bounds_sound
    (vma entryStart entryLen size k : BitVec 64) (reg4Start : BitVec 32)
    (hEntryStart : entryStart ≤ 0x100000000#64)
    (hEntryLen : entryLen ≤ 0x100000000#64)
    (hEntry : entryStart + entryLen ≤ 0x100000000#64)
    (hSizeLo : 1#64 ≤ size) (hSizeHi : size ≤ 4096#64)
    (hGe : entryStart ≤ BitVec.zeroExtend 64 ((vma.truncate 32 - reg4Start) + reg4Start))
    (hLe : (BitVec.zeroExtend 64 ((vma.truncate 32 - reg4Start) + reg4Start) - entryStart) + size ≤ entryLen)
    (hK : k < size) :
    let recovered := BitVec.zeroExtend 64 ((vma.truncate 32 - reg4Start) + reg4Start)
    recovered = BitVec.zeroExtend 64 (vma.truncate 32) ∧
    entryStart ≤ recovered + k ∧
    recovered + k < entryStart + entryLen := by
  bv_decide

/-- Theorem 5 (`sharedMemcpy` unsigned non-overlap check soundness). -/
theorem shared_memcpy_nonoverlap_sound
    (dst src n i j : BitVec 64)
    (hN : n < 2500#64)
    (h1 : n ≤ dst - src)
    (h2 : n ≤ src - dst)
    (hI : i < n)
    (hJ : j < n) :
    dst + i ≠ src + j := by
  bv_decide

/-- Theorem 6 (Dirty-page bitmask `3 << (off >> 12)` covers every touched page). -/
theorem dirty_page_mask_covers_all_bytes
    (off size k : BitVec 64)
    (hSizeLo : 1#64 ≤ size) (hSizeHi : size ≤ 4096#64)
    (hInRegion : off + size ≤ 262144#64)
    (hNoWrap : off ≤ 262144#64)
    (hK : k < size) :
    let page := (off + k) >>> 12
    let mask := 3#64 <<< (off >>> 12)
    page < 64#64 ∧ ((mask >>> page) &&& 1#64) = 1#64 := by
  bv_decide

/-- Theorem 7 (Trampoline stack-slot disjointness across 1-level & 2-level calls). -/
theorem trampoline_stack_slots_disjoint :
    let sRunEnd     : BitVec 16 := 16#16   -- [0, 16)
    let sMiss1Lo    : BitVec 16 := 24#16   -- [24, 40)
    let sMiss1Hi    : BitVec 16 := 40#16
    let sMiss2Lo    : BitVec 16 := 16#16   -- [16, 32)
    let sMiss2Hi    : BitVec 16 := 32#16
    let sSharedLo   : BitVec 16 := 40#16   -- [40, 88)
    let sSharedHi   : BitVec 16 := 88#16
    let frameSize   : BitVec 16 := 104#16
    sRunEnd ≤ sMiss1Lo ∧ sMiss1Hi ≤ sSharedLo ∧
    sRunEnd ≤ sMiss2Lo ∧ sMiss2Hi ≤ sSharedLo ∧
    sSharedHi ≤ frameSize := by
  bv_decide

end Mithril.SbpfJit
