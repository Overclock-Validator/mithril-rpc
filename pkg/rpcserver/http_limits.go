package rpcserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Limits on how long a connection may hold the RPC listener without progress.
// None of them bounds how long a method may run: a client that has sent its
// whole request waits for its answer.
var (
	rpcHeaderTimeout = 10 * time.Second  // to send a request's headers
	rpcBodyTimeout   = 60 * time.Second  // to send its body
	rpcIdleTimeout   = 120 * time.Second // between requests on one connection
)

const (
	rpcMaxHeaderBytes = 64 << 10

	// A subscriber that answers no ping for pubsubReadTimeout is gone.
	pubsubPingInterval = 30 * time.Second
	pubsubReadTimeout  = 90 * time.Second
)

func newRPCHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: rpcHeaderTimeout, IdleTimeout: rpcIdleTimeout, MaxHeaderBytes: rpcMaxHeaderBytes}
}

// limitBodyTime bounds how long r's body may take to arrive. The server's own
// ReadTimeout is no substitute: it also cancels a request whose method is
// still running when it expires.
func limitBodyTime(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(rpcBodyTimeout)) != nil {
		return // not a connection of this server's
	}
	r.Body = &timedBody{ReadCloser: r.Body, controller: controller}
}

// timedBody lifts the deadline when the body has been read.
type timedBody struct {
	io.ReadCloser
	controller *http.ResponseController
}

func (b *timedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		_ = b.controller.SetReadDeadline(time.Time{})
	}
	return n, err
}

// Defaults for the size of one HTTP request and the calls of one batch. The
// JSON-RPC library alone would take 100 MiB and any number of calls. Agave
// takes 50 KiB; this node's default is larger because accountOverrides and
// simulateTransactions carry account data and many transactions.
const (
	defaultMaxRequestMiB = 16
	defaultMaxBatchCalls = 100
)

// SetRequestLimits sets the largest HTTP request body, in MiB, and the most
// calls one batch may hold (rpc.max_request_mb, rpc.max_batch_calls). Zero
// keeps the default of each; a negative value removes that limit, for a node
// only its operator calls. Set before the HTTP server starts.
func (server *RpcServer) SetRequestLimits(requestMiB, batchCalls int) {
	server.maxRequestMiB, server.maxBatchCalls = requestMiB, batchCalls
}

func (server *RpcServer) requestLimits() (bytes int64, calls int) {
	bytes, calls = defaultMaxRequestMiB<<20, defaultMaxBatchCalls
	switch {
	case server.maxRequestMiB > 0:
		bytes = int64(server.maxRequestMiB) << 20
	case server.maxRequestMiB < 0:
		bytes = 0
	}
	switch {
	case server.maxBatchCalls > 0:
		calls = server.maxBatchCalls
	case server.maxBatchCalls < 0:
		calls = 0
	}
	return bytes, calls
}

// limitRequest refuses a request whose body is over the size limit or whose
// batch holds too many calls, and reports whether it did. Otherwise the body
// it read is put back for the JSON-RPC server.
func (server *RpcServer) limitRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return false
	}
	maxBytes, maxCalls := server.requestLimits()
	if maxBytes == 0 && maxCalls == 0 {
		return false
	}
	tooLarge := func() bool {
		writeRPCProbeError(w, nil, http.StatusRequestEntityTooLarge, -32600, fmt.Sprintf("request is larger than %d MiB, the most this node accepts (rpc.max_request_mb)", maxBytes>>20))
		return true
	}
	if maxBytes > 0 && r.ContentLength > maxBytes {
		return tooLarge()
	}
	source := io.Reader(r.Body)
	if maxBytes > 0 {
		source = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	body, err := io.ReadAll(source)
	if err != nil {
		var over *http.MaxBytesError
		if errors.As(err, &over) {
			return tooLarge()
		}
		writeRPCProbeError(w, nil, http.StatusBadRequest, -32700, "Parse error")
		return true
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if trimmed := bytes.TrimSpace(body); maxCalls > 0 && len(trimmed) > 0 && trimmed[0] == '[' {
		// Count the batch's calls without decoding them.
		var calls []json.RawMessage
		if json.Unmarshal(trimmed, &calls) == nil && len(calls) > maxCalls {
			writeRPCProbeError(w, nil, http.StatusBadRequest, -32600, fmt.Sprintf("batch of %d calls is over the limit of %d (rpc.max_batch_calls)", len(calls), maxCalls))
			return true
		}
	}
	return false
}
