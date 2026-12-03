//go:build !linux || !amd64 || purego

package sbpf

type jitCode struct{}

var useJitLoop = false

func JitLoopEnabled() bool { return false }

func (ip *Interpreter) jitProgram(fastFlags) *jitCode { return nil }

func (ip *Interpreter) runJit(*jitCode, *[16]uint64, int64, uint64, uint64) (int64, uint64, bool) {
	return 0, 0, false
}

func (p *Program) jitMemoryBytes() uint64 { return 0 }
