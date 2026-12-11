package main

import (
	"crypto/sha256"
	"fmt"
	"time"
)

// bench hashes 32 bytes repeatedly: a stand-in for CPU-bound runtime work.
func bench(n int) (string, time.Duration) {
	var h [32]byte
	start := time.Now()
	for i := 0; i < n; i++ {
		h = sha256.Sum256(h[:])
	}
	return fmt.Sprintf("%x", h[:6]), time.Since(start)
}

func main() {
	sum, d := bench(2_000_000)
	report(sum, d)
}
