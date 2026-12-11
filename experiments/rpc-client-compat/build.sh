#!/bin/bash
# Builds the Go test program for the browser and writes index.html: one
# self-contained page with Go's loader and the WebAssembly binary inlined.
set -euo pipefail
cd "$(dirname "$0")"
( cd go && GOOS=js GOARCH=wasm go build -ldflags='-s -w' -o ../t.wasm . )
EXEC="$(go env GOROOT)/lib/wasm/wasm_exec.js"
[ -f "$EXEC" ] || EXEC="$(go env GOROOT)/misc/wasm/wasm_exec.js"   # Go before 1.24
python3 -I - "$EXEC" <<'PY'
import sys, base64
page = open("page.template.html").read()
page = page.replace("__EXEC__", open(sys.argv[1]).read())
page = page.replace("__WASM__", base64.b64encode(open("t.wasm", "rb").read()).decode())
open("index.html", "w").write(page)
print("index.html", len(page), "bytes")
PY
echo "native reference (pure Go, no hardware SHA):"; ( cd go && go run -tags purego . )
