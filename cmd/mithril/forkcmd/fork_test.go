package forkcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/features"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	bin "github.com/gagliardetto/binary"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

// TestMain doubles as the Surfpool the run tests start.
func TestMain(m *testing.M) {
	if os.Getenv("FORK_FAKE_SURFPOOL") != "" {
		fakeSurfpool(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

type rpcCall struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func answer(w http.ResponseWriter, result any, err error) {
	out := map[string]any{"jsonrpc": "2.0", "id": 1}
	if err != nil {
		out["error"] = map[string]any{"code": -32000, "message": err.Error()}
	} else {
		out["result"] = result
	}
	json.NewEncoder(w).Encode(out)
}

func acct(owner string, data []byte) *account {
	return &account{Owner: owner, Data: []string{base64.StdEncoding.EncodeToString(data), "base64"}}
}

func clockData(slot uint64, unix int64) []byte {
	data := make([]byte, 40)
	binary.LittleEndian.PutUint64(data, slot)
	binary.LittleEndian.PutUint64(data[32:], uint64(unix))
	return data
}

// fakeSurfpool has the parts of Surfpool the launcher relies on: it starts at
// the datasource's slot, closes a slot before a time travel, and keeps its own
// programs until they are reset.
func fakeSurfpool(args []string) {
	patched := os.Getenv("FORK_FAKE_SURFPOOL") == "patched"
	if len(args) > 1 && args[1] == "--help" {
		if patched {
			fmt.Println("      --bank-sysvars <PATH>")
		}
		return
	}
	flags := map[string]string{}
	for i := 0; i < len(args)-1; i++ {
		if strings.HasPrefix(args[i], "--") {
			flags[args[i]] = args[i+1]
		}
	}
	first := solana.PublicKey(features.AllFeatureGates[0].Address).String()
	for i, arg := range args {
		if strings.HasSuffix(arg, "feature") && args[i+1] != first {
			fmt.Fprintf(os.Stderr, "Available features:\n  %s (a feature)\n\nUnknown feature: '%s'.\n", first, args[i+1])
			os.Exit(2)
		}
	}
	remote := &client{url: flags["--rpc-url"]}
	ctx := context.Background()
	var info epochInfo
	if err := remote.call(ctx, "getEpochInfo", []any{}, &info); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	var mu sync.Mutex
	open, unix, reset := info.AbsoluteSlot+1, int64(1), map[string]bool{}
	keep := os.Getenv("FORK_FAKE_SURFPOOL") == "keeps"
	var opening map[string]string
	if path := flags["--bank-sysvars"]; path != "" {
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &opening) != nil || !patched {
			os.Exit(4)
		}
		unix = 2 // its clock is paused
	}
	go func() {
		for range time.Tick(20 * time.Millisecond) { // the clock runs until it is paused
			mu.Lock()
			if unix == 1 {
				open++
			}
			mu.Unlock()
		}
	}()
	go http.ListenAndServe("127.0.0.1:"+flags["--port"], http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c rpcCall
		json.NewDecoder(r.Body).Decode(&c)
		mu.Lock()
		defer mu.Unlock()
		switch c.Method {
		case "getEpochInfo":
			answer(w, epochInfo{AbsoluteSlot: open}, nil)
		case "surfnet_pauseClock":
			unix = 2
			answer(w, nil, nil)
		case "surfnet_resetAccount":
			var p []string
			json.Unmarshal(c.Params, &p)
			reset[p[0]] = true
			answer(w, nil, nil)
		case "surfnet_timeTravel":
			var p []map[string]struct {
				Slot      uint64
				Timestamp int64
			}
			json.Unmarshal(c.Params, &p)
			t := p[0]["absoluteSlotAt"]
			if t.Slot < open {
				answer(w, nil, fmt.Errorf("slot %d is behind %d", t.Slot, open))
				return
			}
			open, unix = max(t.Slot, open+1), t.Timestamp/1000
			answer(w, epochInfo{AbsoluteSlot: open}, nil)
		case "getMultipleAccounts":
			var p []json.RawMessage
			json.Unmarshal(c.Params, &p)
			var keys []string
			json.Unmarshal(p[0], &keys)
			got, err := remote.accounts(ctx, keys)
			if err != nil {
				answer(w, nil, err)
				return
			}
			for i, key := range keys {
				names := map[string]string{clockSysvar: "clock", slotHashesSysvar: "slotHashes", blockhashSysvar: "recentBlockhashes", stakeHistorySysvar: "stakeHistory"}
				if opening != nil && names[key] != "" {
					got[i].Data = []string{opening[names[key]], "base64"}
				} else if key == clockSysvar {
					got[i] = acct("Sysvar1111111111111111111111111111111111111", clockData(open, unix))
				} else if got[i] != nil && (!reset[key] || keep) {
					got[i].Data = []string{"b3du", "base64"}
				}
			}
			answer(w, map[string]any{"value": got}, nil)
		case "surfnet_resumeClock":
			answer(w, nil, nil)
		}
	}))
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
}

func slotHashesOf(slots ...uint64) []byte {
	var sh sealevel.SysvarSlotHashes
	for _, slot := range slots {
		sh = append(sh, sealevel.SlotHash{Slot: slot, Hash: solana.Hash{byte(slot)}})
	}
	return sh.MustMarshal()
}

// A Surfpool that takes the opening sysvars gets the cluster's, and is not
// started early.
func TestForkWithRecordedSysvars(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	t.Setenv("FORK_FAKE_SURFPOOL", "patched")
	node := fakeNode(t, 5000)
	for _, tc := range []struct {
		open     uint64
		unix     int64
		own      bool
		recorded bool
	}{{5001, 1700000000, false, true}, {5007, 1600000000, false, true}, {5001, 1700000000, true, false}} {
		ctx, cancel := context.WithCancel(t.Context())
		var log lockedLog
		opts := options{rpc: node.URL + "/node", slot: 5000, open: tc.open, port: freePort(t), surfpool: self, ownHashes: tc.own, pause: true,
			stdout: io.Discard, stderr: &log, startTimeout: 10 * time.Second}
		if tc.unix != 1700000000 {
			opts.unixTime = tc.unix
		}
		var got []*account
		opts.ready = func() {
			local := &client{url: fmt.Sprintf("http://127.0.0.1:%d", opts.port)}
			got, _ = local.accounts(ctx, recordedSysvars)
			cancel()
		}
		require.NoError(t, run(ctx, opts), log.String())
		require.Equal(t, tc.recorded, strings.Contains(log.String(), "the cluster's recent hashes"))
		require.Len(t, got, len(recordedSysvars))
		data, err := got[0].bytes()
		require.NoError(t, err)
		slot, unix, err := clockTime(data)
		require.NoError(t, err)
		require.Equal(t, tc.open, slot)
		require.Equal(t, tc.unix, unix)
		if tc.recorded {
			data, err = got[1].bytes()
			require.NoError(t, err)
			var sh sealevel.SysvarSlotHashes
			require.NoError(t, sh.UnmarshalWithDecoder(bin.NewBinDecoder(data)))
			require.Equal(t, uint64(5000), sh[0].Slot) // the forked block's own hash
			require.Equal(t, [32]byte(solana.Hash{77}), [32]byte(sh[0].Hash))
			require.Equal(t, uint64(4998), sh[1].Slot)
			data, err = got[5].bytes()
			require.NoError(t, err)
			require.Equal(t, "stake history", string(data))
			require.Nil(t, got[3])
		}
	}
}

// fakeNode is a Mithril node pinned at slot 5000.
func fakeNode(t *testing.T, slot uint64) *httptest.Server {
	programData := solana.PublicKey{42}
	tok := append([]byte{2, 0, 0, 0}, programData[:]...)
	first := solana.PublicKey(features.AllFeatureGates[0].Address).String()
	on := append([]byte{1}, binary.LittleEndian.AppendUint64(nil, 4000)...)
	second := solana.PublicKey(features.AllFeatureGates[1].Address).String()
	store := map[string]*account{
		clockSysvar:          acct("Sysvar1111111111111111111111111111111111111", clockData(slot, 1700000000)),
		slotHashesSysvar:     acct("Sysvar1111111111111111111111111111111111111", slotHashesOf(4998, 4995)),
		blockhashSysvar:      acct("Sysvar1111111111111111111111111111111111111", []byte("recent blockhashes")),
		stakeHistorySysvar:   acct("Sysvar1111111111111111111111111111111111111", []byte("stake history")),
		bundledPrograms[0]:   acct(upgradeableOwner, tok),
		programData.String(): acct(upgradeableOwner, []byte("cluster's token program")),
		bundledPrograms[3]:   acct("BPFLoader2111111111111111111111111111111111", []byte("memo")),
		first:                acct(featureProgram, on),
		second:               acct(featureProgram, on),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fmt.Sprintf("/node/at/%d", slot) {
			answer(w, nil, fmt.Errorf("no account history for %s", r.URL.Path))
			return
		}
		var c rpcCall
		json.NewDecoder(r.Body).Decode(&c)
		switch c.Method {
		case "getBankHash":
			answer(w, solana.Hash{77}.String(), nil)
		case "getEpochInfo":
			answer(w, epochInfo{AbsoluteSlot: slot, BlockHeight: 4500, SlotIndex: slot, SlotsInEpoch: 432000}, nil)
		case "getMultipleAccounts":
			var p []json.RawMessage
			json.Unmarshal(c.Params, &p)
			var keys []string
			json.Unmarshal(p[0], &keys)
			out := make([]*account, len(keys))
			for i, k := range keys {
				if a := store[k]; a != nil {
					copied := *a
					out[i] = &copied
				}
			}
			answer(w, map[string]any{"value": out}, nil)
		default:
			answer(w, nil, fmt.Errorf("method %s", c.Method))
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// lockedLog is written by the launcher and by the child's output copier.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func freePort(t *testing.T) uint16 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func TestFork(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	t.Setenv("FORK_FAKE_SURFPOOL", "1")
	node := fakeNode(t, 5000)
	for _, tc := range []struct {
		open, wantOpen uint64
		unix, wantUnix int64
	}{{0, 5001, 0, 1700000000}, {5007, 5007, 1600000000, 1600000000}} {
		ctx, cancel := context.WithCancel(t.Context())
		var log lockedLog
		opts := options{rpc: node.URL + "/node", slot: 5000, open: tc.open, unixTime: tc.unix, port: freePort(t), surfpool: self,
			stdout: io.Discard, stderr: &log, startTimeout: 10 * time.Second}
		ran := false
		opts.ready = func() {
			ran = true
			local := &client{url: fmt.Sprintf("http://127.0.0.1:%d", opts.port)}
			found, err := local.accounts(ctx, []string{clockSysvar})
			if err == nil {
				data, _ := found[0].bytes()
				slot, unix, _ := clockTime(data)
				fmt.Fprint(&log, "clock ", slot, " ", unix)
			}
			cancel()
		}
		require.NoError(t, run(ctx, opts), log.String())
		require.True(t, ran)
		require.Contains(t, log.String(), fmt.Sprint("clock ", tc.wantOpen, " ", tc.wantUnix))
		require.Contains(t, log.String(), ", 1 features active")
		require.Contains(t, log.String(), "does not know 1 features active at the slot")
	}
}

func TestForkRefuses(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	node := fakeNode(t, 5000)
	run1 := func(change func(*options)) error {
		opts := options{rpc: node.URL + "/node", slot: 5000, port: freePort(t), surfpool: self, stdout: io.Discard, stderr: io.Discard, startTimeout: 10 * time.Second}
		change(&opts)
		return run(t.Context(), opts)
	}
	require.ErrorContains(t, run1(func(o *options) { o.slot = 4999 }), "cannot serve slot 4999")
	require.ErrorContains(t, run1(func(o *options) { o.open = 5000 }), "must be after")
	require.ErrorContains(t, run1(func(o *options) { o.open = 432000 }), "next epoch")
	require.ErrorContains(t, run1(func(o *options) { o.rpc = "ftp://x" }), "http or https")
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	require.ErrorContains(t, run1(func(o *options) { o.port = uint16(taken.Addr().(*net.TCPAddr).Port) }), "in use")
	// A Surfpool that does not take the fork's programs is not a fork.
	t.Setenv("FORK_FAKE_SURFPOOL", "keeps")
	require.ErrorContains(t, run1(func(*options) {}), "its own copy")
	// An error names no URL: it may hold a key.
	err = run1(func(o *options) { o.rpc = "http://127.0.0.1:1/secret-key" })
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret-key")
}

func TestStartInfo(t *testing.T) {
	got := startInfo(epochInfo{AbsoluteSlot: 5000, BlockHeight: 4500, SlotIndex: 3000, Epoch: 7}, 256)
	require.Equal(t, epochInfo{AbsoluteSlot: 4744, BlockHeight: 4500, SlotIndex: 2744, Epoch: 7}, got)
	got = startInfo(epochInfo{AbsoluteSlot: 5000, BlockHeight: 4500, SlotIndex: 10, Epoch: 7}, 256)
	require.Equal(t, epochInfo{AbsoluteSlot: 4990, BlockHeight: 4500, Epoch: 7}, got)
}

func TestFeatureActive(t *testing.T) {
	at := func(b ...byte) *account { return acct(featureProgram, b) }
	for _, tc := range []struct {
		a    *account
		want bool
	}{
		{nil, false}, {at(0), false}, {at(1, 9, 0, 0, 0, 0, 0, 0, 0), true}, {at(1, 11, 0, 0, 0, 0, 0, 0, 0), false},
		{acct("11111111111111111111111111111111", []byte{1, 9, 0, 0, 0, 0, 0, 0, 0}), false},
	} {
		got, err := featureActive(tc.a, 10)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
}

// A read of more data than the node returns at once is answered in parts.
func TestDatasourceSplitsLargeReads(t *testing.T) {
	old := maxBody
	maxBody = 4096
	defer func() { maxBody = old }()
	var calls int
	var refusal error
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var c rpcCall
		json.NewDecoder(r.Body).Decode(&c)
		var p []json.RawMessage
		json.Unmarshal(c.Params, &p)
		var keys []string
		json.Unmarshal(p[0], &keys)
		if len(p) != 2 || len(keys) > 1 && refusal == nil {
			answer(w, nil, errors.New("no config"))
			return
		}
		if len(keys) > 1 && refusal.Error() == "" { // a node without a limit
			answer(w, map[string]any{"value": strings.Repeat("x", 2*maxBody)}, nil)
			return
		}
		if len(keys) > 1 || keys[0] == "bad" {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32602, "message": refusal.Error()}})
			return
		}
		var v any
		if keys[0] != "none" {
			v = "account " + keys[0]
		}
		answer(w, map[string]any{"context": map[string]any{"slot": 7}, "value": []any{v}}, nil)
	}))
	defer node.Close()
	front := httptest.NewServer(datasource(node.URL, func(i epochInfo) epochInfo { return i }))
	defer front.Close()
	post := func(keys string) string {
		calls = 0
		resp, err := http.Post(front.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":"x","method":"getMultipleAccounts","params":[[`+keys+`],{"encoding":"base64"}]}`))
		require.NoError(t, err)
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(out)
	}
	// The refusal's wording is not relied on; an answer past maxBody counts.
	for _, text := range []string{"exceeds 16 MiB account data budget", "hold more than 64 MiB of data", ""} {
		refusal = errors.New(text)
		require.JSONEq(t, `{"jsonrpc":"2.0","id":"x","result":{"context":{"slot":7},"value":["account a",null,"account b","account a"]}}`, post(`"a","none","b","a"`))
		require.Equal(t, 4, calls) // the first read, then each account once
	}
	// A call that is wrong in itself keeps the node's answer.
	refusal = errors.New("invalid account key")
	require.Contains(t, post(`"bad","a"`), "invalid account key")
}

func TestOldestBlockhash(t *testing.T) {
	data := binary.LittleEndian.AppendUint64(nil, 2)
	for _, b := range []byte{7, 8} {
		hash := solana.Hash{b}
		data = binary.LittleEndian.AppendUint64(append(data, hash[:]...), 5000)
	}
	got, ok := oldestBlockhash(data)
	require.True(t, ok)
	require.Equal(t, solana.Hash{8}, got)
	for _, bad := range [][]byte{nil, data[:8], binary.LittleEndian.AppendUint64(nil, 0), data[:len(data)-1]} {
		_, ok = oldestBlockhash(bad)
		require.False(t, ok)
	}
}
