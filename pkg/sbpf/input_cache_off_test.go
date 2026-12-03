package sbpf

import (
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/cu"
)

// Without native code the interpreter keeps the one cached input region it had
// before: nothing is primed, and a syscall drops the region.
func TestInputRegionsAreNotCachedWithoutNativeCode(t *testing.T) {
	defer func(on bool) { useJitLoop = on }(useJitLoop)
	useJitLoop = false
	input := make([]byte, 400)
	const hash = 0x5151
	var ip *Interpreter
	after := SyscallFunc0(func(VM) (uint64, error) {
		if ip.regions[VaddrInput>>32].rlen == 0 {
			t.Error("the region a load used was not cached before the syscall")
		}
		// CPI replaces a region's data while the program runs.
		if !ip.SetInputRegionData(VaddrInput+100, nil, 100, true, nil) {
			t.Error("SetInputRegionData failed")
		}
		return 0, nil
	})
	p := mkProgram([]Slot{
		slot(OpLddw, 1, 0, 0, 0), slot(0, 0, 0, 0, uint32(VaddrInput>>32)),
		slot(OpLdxdw, 2, 1, 0, 0), slot(OpLdxdw, 3, 1, 100, 0), slot(OpLdxdw, 4, 1, 200, 0),
		slot(OpCall, 0, 0, 0, hash),
		slot(OpLdxdw, 2, 1, 100, 0), slot(OpStxdw, 1, 2, 200, 0),
		slot(OpMov64Imm, 0, 0, 0, 0), slot(OpExit, 0, 0, 0, 0),
	}, 0)
	for _, asm := range []bool{false, true} {
		prev := useAsmLoop
		useAsmLoop = asm
		cm := cu.NewComputeMeter(1000)
		ip = NewInterpreter(p, &VMOpts{
			HeapMax: 4096, ComputeMeter: &cm, Input: input, DisableStackFrameGaps: true,
			Syscalls: func(h uint32) (Syscall, bool) { return after, h == hash },
			InputRegions: []InputRegion{
				{Offset: 0, HostOffset: 0, RegionSize: 100, AddressSpaceReserved: 100, Writable: true},
				{Offset: 100, HostOffset: 100, RegionSize: 100, AddressSpaceReserved: 100, Writable: true},
				{Offset: 200, HostOffset: 200, RegionSize: 200, AddressSpaceReserved: 200, Writable: true},
			},
		})
		_, _, err := ip.Run()
		useAsmLoop = prev
		if err != nil {
			t.Fatal(err)
		}
		if ip.cacheInputs || ip.inCacheUsed || ip.inCacheCount != 0 || ip.needReprime {
			t.Fatalf("asm=%t: input cache used without native code", asm)
		}
		ip.Finish()
	}
}
