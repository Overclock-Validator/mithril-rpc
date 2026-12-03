# Mithril SBF JIT Lean 4 Formal Verification Suite

Machine-checked bitvector proofs (`bv_decide`, zero `sorry`s) of the safety and
correctness invariants of `pkg/sbpf/jit_compile_amd64.go` and
`pkg/sbpf/jit_trampoline_amd64.s`.

## Running

```bash
cd verify/sbpf_jit
lake build
```

## Proved Theorems

### `SbpfJit/Bounds.lean` (Memory Safety & Trampoline ABI)
1. `single_access_no_wraparound`: Zero-extended `SUBL start, EAX` + `LEAQ span(RAX), RDX` + `CMPQ RDX, len` cannot underflow/overflow 32 or 64 bits and keeps every accessed byte inside the same 4 GiB window and region.
2. `one_byte_bounds_equiv`: Fast 1-byte `CMPQ RAX, len; JAE` is bit-exact equivalent to `off + 1 <= len`.
3. `coalesced_hoist_sound`: Hoisted `tryEmitCoalescedMem` check over `[base+minOff, +span)` implies every individual coalesced load/store stays in the same window, passes `jitBoundsOk`, and maps to the exact displaced host address.
4. `inmiss_recovery_and_bounds_sound`: `inMiss` helper `EAX + reg4Start` recovers `uint32(vma)` exactly and `inCache` hits stay strictly within `[entryStart, entryStart + entryLen)`.
5. `shared_memcpy_nonoverlap_sound`: Unsigned `(dst - src) >= n && (src - dst) >= n` implies pairwise non-overlap for `n < 2500`.
6. `dirty_page_mask_covers_all_bytes`: `3 << (off >> 12)` sets the dirty bit for every 4 KiB page touched by any write of size `1..4096` within a 64-page region.
7. `trampoline_stack_slots_disjoint`: 1-level (`JIT -> inMiss`) and 2-level (`JIT -> sharedMem* -> inMiss`) stack slots are strictly disjoint from `runJitLoop` (`[0, 16)`) and `sharedMem*` (`[40, 88)`) within the 104-byte frame.

### `SbpfJit/Semantics.lean` (CU Metering & Instruction Lowerings)
8. `cu_block_entry_and_bail_exact`: Macro-fused `SUBQ blockLen, R13; JB bail` + `ADDQ blockLen, R13` preserves exact CU budget.
9. `cu_midblock_refund_exact`: Mid-block bail with `refund = blockLen - idx` yields exact `executed = idx`.
10. `v0_unchecked_r10_in_bounds`: Unchecked v0 `r10` stack accesses (`-4096 <= off`, `off + sz <= 0`) stay strictly inside `[0, StackMax)` and on the active frame page `frame - 1`.
11. `be16_rol8_movzx_exact`: `OpBe 16` (`ROL16 r, 8; MOVZX16`) matches 16-bit byte swap + zero extension.
12. `le16_le32_mask_exact`: `OpLe 16/32` zero-extension lowerings match exact bitmasks.
13. `store32_sext_exact`: `MOVSXD` 32-bit sign-extension in `emitStore32Result` matches two-complement sign extension.
14. `active_frames_dirty_mask_sound`: Marking `dirty |= (if d >= 64 then ^0 else (1 << d) - 1)` before native JIT entry guarantees every active frame page `0..d-1` is marked dirty even across native `OpExit` pops back into frames pushed by `runFast`.
