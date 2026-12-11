//go:build !js

package main

import (
	"fmt"
	"time"
)

func report(sum string, d time.Duration) { fmt.Printf("native %s %.1f ms\n", sum, float64(d.Microseconds())/1000) }
