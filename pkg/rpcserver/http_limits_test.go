package rpcserver

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func setLimits(t *testing.T, header, body time.Duration) {
	h, b := rpcHeaderTimeout, rpcBodyTimeout
	rpcHeaderTimeout, rpcBodyTimeout = header, body
	t.Cleanup(func() { rpcHeaderTimeout, rpcBodyTimeout = h, b })
}

func serveLimited(t *testing.T, handler http.Handler) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := newRPCHTTPServer(handler)
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(l) }()
	t.Cleanup(func() { srv.Close(); <-done })
	return l.Addr().String()
}

func TestRPCConnectionTimeouts(t *testing.T) {
	const limit = 300 * time.Millisecond
	setLimits(t, limit, limit)
	cancelled := make(chan bool, 4)
	addr := serveLimited(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitBodyTime(w, r)
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "body", http.StatusRequestTimeout)
			return
		}
		if r.Header.Get("Slow") != "" { // a method that outlives every limit
			select {
			case <-r.Context().Done():
				cancelled <- true
			case <-time.After(4 * limit):
				cancelled <- false
			}
		}
		fmt.Fprint(w, "answer")
	}))
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		t.Cleanup(func() { c.Close() })
		return c
	}
	// Headers that never end: closed.
	c := dial()
	start := time.Now()
	fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: x\r\n")
	_, err := io.ReadAll(c)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
	// A body that never ends, of either kind: refused.
	for _, head := range []string{"Content-Length: 100\r\n\r\npart", "Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n"} {
		c = dial()
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: x\r\n"+head)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
	}
	// A whole request is answered however long its method runs, and the
	// connection then takes another.
	c = dial()
	br := bufio.NewReader(c)
	for range 2 {
		fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: x\r\nSlow: 1\r\nContent-Length: 4\r\n\r\nbody")
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, "answer", string(body))
		require.False(t, <-cancelled)
	}
}

func TestPubSubDropsSilentSubscribers(t *testing.T) {
	ps := NewPubSub(&RpcServer{})
	ps.pingInterval, ps.readTimeout = 50*time.Millisecond, 400*time.Millisecond
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan struct{})
	go func() { defer close(served); ps.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); <-served })
	dial := func() *websocket.Conn {
		c, _, err := websocket.DefaultDialer.Dial("ws://"+l.Addr().String(), nil)
		require.NoError(t, err)
		t.Cleanup(func() { c.Close() })
		require.NoError(t, c.WriteMessage(websocket.TextMessage, []byte(`{"jsonrpc":"2.0","id":1,"method":"slotSubscribe"}`)))
		_, msg, err := c.ReadMessage()
		require.NoError(t, err)
		require.True(t, strings.Contains(string(msg), "result"), string(msg))
		return c
	}
	count := func() int {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		return len(ps.subs)
	}
	silent, live := dial(), dial()
	silent.SetPingHandler(func(string) error { return nil })
	closed := make(chan error, 1)
	go func() { _, _, err := silent.ReadMessage(); closed <- err }()
	liveClosed := make(chan error, 1)
	go func() { _, _, err := live.ReadMessage(); liveClosed <- err }() // answers pings while reading
	select {
	case err := <-closed:
		require.Error(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("a silent subscriber was kept")
	}
	require.Eventually(t, func() bool { return count() == 1 }, 5*time.Second, 10*time.Millisecond)
	select {
	case err := <-liveClosed:
		t.Fatalf("a live subscriber was dropped: %v", err)
	case <-time.After(1200 * time.Millisecond):
	}
	require.Equal(t, 1, count())
}
