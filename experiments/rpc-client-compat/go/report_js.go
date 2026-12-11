//go:build js

package main

import (
	"syscall/js"
	"time"
)

func report(sum string, d time.Duration) {
	js.Global().Call("goDone", sum, float64(d.Microseconds())/1000)
}
