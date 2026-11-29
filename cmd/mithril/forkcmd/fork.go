// Package forkcmd implements `mithril fork`: a local Surfpool test network that
// starts from a past slot of a Mithril node.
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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/features"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	bin "github.com/gagliardetto/binary"
	"github.com/gagliardetto/solana-go"
	"github.com/spf13/cobra"
)

const (
	clockSysvar        = "SysvarC1ock11111111111111111111111111111111"
	slotHashesSysvar   = "SysvarS1otHashes111111111111111111111111111"
	blockhashSysvar    = "SysvarRecentB1ockHashes11111111111111111111"
	epochRewardsSysvar = "SysvarEpochRewards1111111111111111111111111"
	slotHistorySysvar  = "SysvarS1otHistory11111111111111111111111111"
	stakeHistorySysvar = "SysvarStakeHistory1111111111111111111111111"
	featureProgram     = "Feature111111111111111111111111111111111111"
	upgradeableOwner   = "BPFLoaderUpgradeab1e11111111111111111111111"

	// startLead is how many slots before the pinned one Surfpool starts, so
	// that the slots it closes before the fork is ready stay behind it.
	startLead = 256
)

// maxBody bounds one answer held in memory.
var maxBody = 256 << 20

// bundledPrograms, and one mint, ship inside Surfpool, which does not read
// them from its datasource until they are reset.
var bundledPrograms = []string{
	"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
	"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
	"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
	"MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
	"Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
	"AddressLookupTab1e1111111111111111111111111",
	"Config1111111111111111111111111111111111111",
	"Stake11111111111111111111111111111111111111",
	"So11111111111111111111111111111111111111112", // the wrapped SOL mint
}

type options struct {
	rpc, surfpool       string
	slot, open          uint64
	unixTime            int64
	port                uint16
	pause, keepFeatures bool
	tui, ownHashes      bool
	extra               []string
	stdout, stderr      io.Writer
	ready               func()   // for tests
	recorded            []string // the opening sysvars, when Surfpool takes them
	startTimeout        time.Duration
}

// Command returns the fork command.
func Command() *cobra.Command {
	opts := options{startTimeout: 60 * time.Second}
	cmd := &cobra.Command{
		Use:   "fork --rpc URL --slot SLOT [-- surfpool start arguments]",
		Short: "Run a local Surfpool test network from a past slot of a Mithril node",
		Long: `Starts Surfpool (https://github.com/solana-foundation/surfpool) with its
accounts read from a Mithril node as they were at the end of a past slot. The
node must keep account history (rpc.account_history) that covers the slot.

The network opens at the slot after the pinned one, with the pinned slot's
time and its active features, and with the programs Surfpool bundles replaced
by the ones on the cluster at that slot. Stock Surfpool makes up its own
blockhashes and slot hashes and starts the epoch at the fork, so a program that
reads those can differ. With a Surfpool that takes --bank-sysvars the fork
opens with the cluster's.

Arguments after -- are passed to "surfpool start".`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.extra, opts.stdout, opts.stderr = args, cmd.OutOrStdout(), cmd.ErrOrStderr()
			return run(cmd.Context(), opts)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	f := cmd.Flags()
	f.StringVar(&opts.rpc, "rpc", "http://127.0.0.1:8899", "RPC URL of the Mithril node")
	f.Uint64Var(&opts.slot, "slot", 0, "Slot to fork after (a folded slot with a block)")
	f.Uint64Var(&opts.open, "open-slot", 0, "Slot the network opens at (0 = the slot after --slot)")
	f.Int64Var(&opts.unixTime, "time", 0, "Unix time the network opens at (0 = the Clock's as of --slot)")
	f.Uint16Var(&opts.port, "port", 8999, "Port of the local network's RPC (WebSocket on the next port)")
	f.BoolVar(&opts.pause, "pause", false, "Leave the network's clock stopped at the opening slot")
	f.BoolVar(&opts.keepFeatures, "surfpool-features", false, "Keep Surfpool's own feature set instead of the slot's")
	f.BoolVar(&opts.ownHashes, "surfpool-hashes", false, "Keep Surfpool's own hashes even if it can take the cluster's")
	f.BoolVar(&opts.tui, "tui", false, "Show Surfpool's terminal dashboard")
	f.StringVar(&opts.surfpool, "surfpool", "surfpool", "Surfpool program to run")
	_ = cmd.MarkFlagRequired("slot")
	return cmd
}

type epochInfo struct {
	AbsoluteSlot     uint64  `json:"absoluteSlot"`
	BlockHeight      uint64  `json:"blockHeight"`
	Epoch            uint64  `json:"epoch"`
	SlotIndex        uint64  `json:"slotIndex"`
	SlotsInEpoch     uint64  `json:"slotsInEpoch"`
	TransactionCount *uint64 `json:"transactionCount"`
}

// startInfo is the epoch info Surfpool starts from: lead slots before info,
// or the epoch's first slot when that is nearer. The block height stays: the
// slots Surfpool skips to the fork hold no blocks.
func startInfo(info epochInfo, lead uint64) epochInfo {
	lead = min(lead, info.SlotIndex)
	info.AbsoluteSlot -= lead
	info.SlotIndex -= lead
	return info
}

type account struct {
	Owner      string   `json:"owner"`
	Executable bool     `json:"executable"`
	Data       []string `json:"data"`
}

func (a *account) bytes() ([]byte, error) {
	if len(a.Data) != 2 || a.Data[1] != "base64" {
		return nil, errors.New("account data is not base64")
	}
	return base64.StdEncoding.DecodeString(a.Data[0])
}

type client struct {
	url  string
	http http.Client
}

func (c *client) call(ctx context.Context, method string, params any, into any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid RPC URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, withoutURL(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("%s: HTTP status %d, and the answer is not JSON-RPC", method, resp.StatusCode)
	}
	if out.Error != nil {
		return fmt.Errorf("%s: %s %s", method, out.Error.Message, out.Error.Data)
	}
	if into == nil {
		return nil
	}
	if err := json.Unmarshal(out.Result, into); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	return nil
}

// withoutURL drops the URL from an HTTP client error; it may hold a key.
func withoutURL(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

func (c *client) accounts(ctx context.Context, keys []string) ([]*account, error) {
	out := make([]*account, 0, len(keys))
	for len(keys) > 0 {
		n := min(100, len(keys))
		var r struct {
			Value []*account `json:"value"`
		}
		if err := c.call(ctx, "getMultipleAccounts", []any{keys[:n], map[string]string{"encoding": "base64", "commitment": "processed"}}, &r); err != nil {
			return nil, err
		}
		if len(r.Value) != n {
			return nil, fmt.Errorf("getMultipleAccounts: %d accounts for %d keys", len(r.Value), n)
		}
		out, keys = append(out, r.Value...), keys[n:]
	}
	return out, nil
}

// clockTime is the unix timestamp in Clock sysvar data.
func clockTime(data []byte) (slot uint64, unix int64, err error) {
	if len(data) < 40 {
		return 0, 0, errors.New("the Clock sysvar is too short")
	}
	return binary.LittleEndian.Uint64(data), int64(binary.LittleEndian.Uint64(data[32:])), nil
}

// featureActive reports whether a feature account was active at slot.
func featureActive(a *account, slot uint64) (bool, error) {
	if a == nil || a.Owner != featureProgram {
		return false, nil
	}
	data, err := a.bytes()
	if err != nil {
		return false, err
	}
	return len(data) >= 9 && data[0] == 1 && binary.LittleEndian.Uint64(data[1:]) <= slot, nil
}

// A feature key in the list Surfpool prints when it refuses one.
var knownFeature = regexp.MustCompile(`(?m)^\s+([1-9A-HJ-NP-Za-km-z]{32,44}) \(`)

// surfpoolFeatures are the features this Surfpool can set. It names them when
// it refuses an unknown one, before it starts anything.
func surfpoolFeatures(ctx context.Context, program string) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, "start", "--feature", "11111111111111111111111111111111").CombinedOutput()
	if err == nil {
		return nil, errors.New("Surfpool accepted an unknown feature; pass --surfpool-features to keep its own set")
	}
	known := map[string]bool{}
	for _, m := range knownFeature.FindAllSubmatch(out, -1) {
		known[string(m[1])] = true
	}
	if len(known) == 0 {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("Surfpool is not installed: %w", err)
		}
		return nil, errors.New("Surfpool did not list its features; pass --surfpool-features to keep its own set")
	}
	return known, nil
}

// featureArgs are the Surfpool arguments that give it the slot's features, and
// the features active at the slot that it does not know.
func featureArgs(ctx context.Context, node *client, slot uint64, known map[string]bool) (args []string, active int, missing []string, err error) {
	keys := make([]string, 0, len(known))
	for key := range known {
		keys = append(keys, key)
	}
	for _, gate := range features.AllFeatureGates {
		if key := solana.PublicKey(gate.Address).String(); !known[key] {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	accts, err := node.accounts(ctx, keys)
	if err != nil {
		return nil, 0, nil, err
	}
	for i, key := range keys {
		on, err := featureActive(accts[i], slot)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("feature %s: %w", key, err)
		}
		switch {
		case on && known[key]:
			active++
			args = append(args, "--feature", key)
		case on:
			missing = append(missing, key)
		case known[key]:
			args = append(args, "--disable-feature", key)
		}
	}
	return args, active, missing, nil
}

func forward(ctx context.Context, upstream *http.Client, target string, body []byte) (status int, answer []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := upstream.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err = io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
	if err == nil && len(answer) > maxBody {
		err = errTooLarge
	}
	return resp.StatusCode, answer, err
}

var errTooLarge = errors.New("the node's answer is too large")

// refused reports whether a JSON-RPC answer is an invalid-parameters error,
// which is how a node refuses more account data than it reads in one call.
func refused(answer []byte) bool {
	var out struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(answer, &out) == nil && out.Error != nil && out.Error.Code == -32602
}

// splitAccounts answers a getMultipleAccounts call one account at a time. The
// slot is fixed, so the parts are of one state.
func splitAccounts(ctx context.Context, upstream *http.Client, target string, body []byte) ([]byte, error) {
	var call struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &call); err != nil || len(call.Params) == 0 {
		return nil, errors.New("not a getMultipleAccounts call")
	}
	var keys []string
	if err := json.Unmarshal(call.Params[0], &keys); err != nil {
		return nil, err
	}
	var result struct {
		Context json.RawMessage   `json:"context"`
		Value   []json.RawMessage `json:"value"`
	}
	found := map[string]json.RawMessage{}
	for _, key := range keys {
		value, ok := found[key]
		if !ok {
			params := append([]any{[]string{key}}, anySlice(call.Params[1:])...)
			one, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": call.Method, "params": params})
			if err != nil {
				return nil, err
			}
			_, answer, err := forward(ctx, upstream, target, one)
			if err != nil {
				return nil, err
			}
			var part struct {
				Result *struct {
					Context json.RawMessage   `json:"context"`
					Value   []json.RawMessage `json:"value"`
				} `json:"result"`
			}
			if err := json.Unmarshal(answer, &part); err != nil || part.Result == nil || len(part.Result.Value) != 1 {
				return nil, fmt.Errorf("account %s could not be read", key)
			}
			value, result.Context = part.Result.Value[0], part.Result.Context
			found[key] = value
		}
		result.Value = append(result.Value, value)
	}
	return json.Marshal(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
}

func anySlice(raw []json.RawMessage) []any {
	out := make([]any, len(raw))
	for i, r := range raw {
		out[i] = r
	}
	return out
}

// datasource serves Surfpool's reads: the node's pinned endpoint, with the
// epoch info Surfpool starts from moved back.
func datasource(target string, move func(epochInfo) epochInfo) http.Handler {
	upstream := &http.Client{Timeout: 60 * time.Second}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		var call struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &call)
		status, answer, err := forward(r.Context(), upstream, target, body)
		if call.Method == "getMultipleAccounts" && (errors.Is(err, errTooLarge) || err == nil && refused(answer)) {
			if whole, splitErr := splitAccounts(r.Context(), upstream, target, body); splitErr == nil {
				status, answer, err = http.StatusOK, whole, nil
			}
		}
		if err != nil {
			http.Error(w, "node unreachable, or its answer too large", http.StatusBadGateway)
			return
		}
		if call.Method == "getEpochInfo" {
			var out map[string]json.RawMessage
			var info epochInfo
			if json.Unmarshal(answer, &out) == nil && out["result"] != nil && json.Unmarshal(out["result"], &info) == nil {
				if moved, err := json.Marshal(move(info)); err == nil {
					out["result"] = moved
					if b, err := json.Marshal(out); err == nil {
						answer = b
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(answer)
	})
}

func run(ctx context.Context, opts options) error {
	base, err := url.Parse(opts.rpc)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return errors.New("--rpc must be an http or https URL")
	}
	if opts.port == 0 || opts.port == 65535 {
		return errors.New("--port must be between 1 and 65534")
	}
	pinned := base.JoinPath("at", strconv.FormatUint(opts.slot, 10)).String()
	node := &client{url: pinned, http: http.Client{Timeout: 60 * time.Second}}

	var info epochInfo
	if err := node.call(ctx, "getEpochInfo", []any{}, &info); err != nil {
		return fmt.Errorf("the node cannot serve slot %d: %w", opts.slot, err)
	}
	if info.AbsoluteSlot != opts.slot {
		return fmt.Errorf("the node answered for slot %d, not %d: it has no pinned endpoint", info.AbsoluteSlot, opts.slot)
	}
	open := opts.open
	if open == 0 {
		open = opts.slot + 1
	}
	if open <= opts.slot {
		return errors.New("--open-slot must be after --slot")
	}
	if open-opts.slot >= info.SlotsInEpoch-info.SlotIndex {
		return fmt.Errorf("slot %d is in the next epoch; a fork does not run the epoch change", open)
	}
	if info.SlotIndex < 2 {
		return errors.New("a slot this early in its epoch cannot be forked")
	}
	found, err := node.accounts(ctx, []string{clockSysvar})
	if err != nil {
		return err
	}
	if found[0] == nil {
		return errors.New("the node has no Clock sysvar at the slot")
	}
	data, err := found[0].bytes()
	if err != nil {
		return err
	}
	clockSlot, unix, err := clockTime(data)
	if err != nil {
		return err
	}
	if clockSlot != opts.slot {
		return fmt.Errorf("the Clock sysvar names slot %d, not %d", clockSlot, opts.slot)
	}
	if opts.unixTime != 0 {
		unix = opts.unixTime
	}
	// Something already on the port would be mistaken for the new network.
	for _, port := range []uint16{opts.port, opts.port + 1} {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return fmt.Errorf("port %d is in use; choose another with --port", port)
		}
		l.Close()
	}
	args := []string{"start", "--port", fmt.Sprint(opts.port), "--ws-port", fmt.Sprint(opts.port + 1)}
	if !opts.tui {
		args = append(args, "--no-tui")
	}
	active := 0
	if !opts.keepFeatures {
		known, err := surfpoolFeatures(ctx, opts.surfpool)
		if err != nil {
			return err
		}
		fargs, n, missing, err := featureArgs(ctx, node, opts.slot, known)
		if err != nil {
			return err
		}
		active, args = n, append(args, fargs...)
		if len(missing) > 0 {
			fmt.Fprintf(opts.stderr, "Surfpool does not know %d features active at the slot: %s\n", len(missing), strings.Join(missing, ", "))
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	// With recorded sysvars the network opens at the fork; otherwise it starts
	// early and travels there.
	recorded := !opts.ownHashes && takesBankSysvars(ctx, opts.surfpool)
	move := func(info epochInfo) epochInfo { return startInfo(info, startLead) }
	if recorded {
		previous := &client{url: base.JoinPath("at", strconv.FormatUint(opts.slot-1, 10)).String(), http: node.http}
		file, want, err := bankSysvars(ctx, node, previous, opts.slot, open, unix, data)
		if err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "mithril-fork-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "bank-sysvars.json")
		if err := os.WriteFile(path, file, 0o600); err != nil {
			return err
		}
		opts.recorded = want
		args = append(args, "--bank-sysvars", path)
		move = func(info epochInfo) epochInfo {
			info.SlotIndex += open - 1 - info.AbsoluteSlot
			info.AbsoluteSlot = open - 1
			return info
		}
	}
	proxy := &http.Server{Handler: datasource(pinned, move), ReadHeaderTimeout: 10 * time.Second}
	go proxy.Serve(listener)
	defer proxy.Close()
	args = append(args, "--rpc-url", "http://"+listener.Addr().String())
	args = append(args, opts.extra...)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	child := exec.CommandContext(ctx, opts.surfpool, args...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, opts.stdout, opts.stderr
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 10 * time.Second
	if err := child.Start(); err != nil {
		return fmt.Errorf("start Surfpool: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()

	local := &client{url: fmt.Sprintf("http://127.0.0.1:%d", opts.port), http: http.Client{Timeout: 30 * time.Second}}
	prepared := make(chan error, 1)
	go func() { prepared <- prepare(ctx, local, node, opts, open, unix) }()
	select {
	case err := <-exited:
		return fmt.Errorf("Surfpool stopped before the fork was ready: %v", err)
	case err := <-prepared:
		if err != nil {
			cancel()
			<-exited
			return err
		}
	}
	fmt.Fprintf(opts.stderr, "\nForked after slot %d: open at slot %d, time %s, RPC %s", opts.slot, open, time.Unix(unix, 0).UTC().Format(time.RFC3339), local.url)
	if !opts.keepFeatures {
		fmt.Fprintf(opts.stderr, ", %d features active", active)
	}
	if recorded {
		fmt.Fprint(opts.stderr, ", the cluster's recent hashes")
	}
	if opts.pause {
		fmt.Fprint(opts.stderr, ", clock paused")
	}
	fmt.Fprintln(opts.stderr)
	if opts.ready != nil {
		opts.ready()
	}
	err = <-exited
	if ctx.Err() != nil {
		return nil // stopped by the user
	}
	return err
}

// recordedSysvars are the sysvars a Surfpool that takes --bank-sysvars opens
// with. A cluster may lack the last three.
var recordedSysvars = []string{clockSysvar, slotHashesSysvar, blockhashSysvar, epochRewardsSysvar, slotHistorySysvar, stakeHistorySysvar}

// sysvarFields are the names of recordedSysvars in the --bank-sysvars file.
var sysvarFields = []string{"clock", "slotHashes", "recentBlockhashes", "epochRewards", "slotHistory", "stakeHistory"}

// takesBankSysvars reports whether this Surfpool has --bank-sysvars.
func takesBankSysvars(ctx context.Context, program string) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, program, "start", "--help").CombinedOutput()
	return bytes.Contains(out, []byte("--bank-sysvars"))
}

// bankSysvars is the --bank-sysvars file for the block at slot open, over the
// bank of slot: what its transactions read. A block starts with its parent's
// clock at its own slot, its parent's hash in SlotHashes, and its parent's
// recent blockhashes. The second result is the data of recordedSysvars.
func bankSysvars(ctx context.Context, node, previous *client, slot, open uint64, unix int64, clock []byte) ([]byte, []string, error) {
	var encoded string
	if err := node.call(ctx, "getBankHash", []any{slot}, &encoded); err != nil {
		return nil, nil, err
	}
	bankHash, err := solana.HashFromBase58(encoded)
	if err != nil {
		return nil, nil, fmt.Errorf("the node's bank hash: %w", err)
	}
	accts, err := node.accounts(ctx, recordedSysvars[1:])
	if err != nil {
		return nil, nil, err
	}
	if accts[0] == nil || accts[1] == nil {
		return nil, nil, errors.New("the node has no SlotHashes or RecentBlockhashes sysvar at the slot")
	}
	data, err := accts[0].bytes()
	if err != nil {
		return nil, nil, err
	}
	var slotHashes sealevel.SysvarSlotHashes
	if err := slotHashes.UnmarshalWithDecoder(bin.NewBinDecoder(data)); err != nil {
		return nil, nil, fmt.Errorf("the SlotHashes sysvar: %w", err)
	}
	slotHashes.Update(open, slot, bankHash)
	listed, err := accts[1].bytes()
	if err != nil {
		return nil, nil, err
	}
	older := olderBlockhash(ctx, previous, listed)
	clock = slices.Clone(clock)
	binary.LittleEndian.PutUint64(clock, open)
	binary.LittleEndian.PutUint64(clock[32:], uint64(unix))
	want := []string{
		base64.StdEncoding.EncodeToString(clock),
		base64.StdEncoding.EncodeToString(slotHashes.MustMarshal()),
	}
	for _, acct := range accts[1:] {
		if acct == nil {
			want = append(want, "")
			continue
		}
		data, err := acct.bytes()
		if err != nil {
			return nil, nil, err
		}
		want = append(want, base64.StdEncoding.EncodeToString(data))
	}
	parts := map[string]string{}
	for i, field := range sysvarFields {
		if want[i] != "" {
			parts[field] = want[i]
		}
	}
	if older != "" {
		parts["olderBlockhash"] = older
	}
	file, err := json.Marshal(parts)
	return file, want, err
}

// oldestBlockhash is the last entry of RecentBlockhashes sysvar data.
func oldestBlockhash(data []byte) (solana.Hash, bool) {
	const entry = 40 // the hash and its fee
	if len(data) < 8 {
		return solana.Hash{}, false
	}
	n := binary.LittleEndian.Uint64(data)
	if n == 0 || n > uint64(len(data)-8)/entry {
		return solana.Hash{}, false
	}
	return solana.HashFromBytes(data[8+(n-1)*entry:][:32]), true
}

// olderBlockhash is the blockhash one older than the bank of slot lists, which
// a transaction of the next block may still name: the oldest in its parent's
// list. It is optional, and empty when history does not reach back for it.
func olderBlockhash(ctx context.Context, previous *client, listed []byte) string {
	accts, err := previous.accounts(ctx, []string{blockhashSysvar})
	if err != nil || accts[0] == nil {
		return ""
	}
	data, err := accts[0].bytes()
	if err != nil {
		return ""
	}
	older, ok := oldestBlockhash(data)
	if oldest, have := oldestBlockhash(listed); !ok || !have || oldest == older {
		return ""
	}
	return older.String()
}

// prepare turns a started Surfpool into the fork: its clock stopped, the
// bundled programs replaced, then the opening slot and time set.
func prepare(ctx context.Context, local, node *client, opts options, open uint64, unix int64) error {
	deadline := time.Now().Add(opts.startTimeout)
	var info epochInfo
	for {
		err := local.call(ctx, "getEpochInfo", []any{map[string]string{"commitment": "processed"}}, &info)
		if err == nil && info.AbsoluteSlot > 0 && info.AbsoluteSlot+startLead+8 >= opts.slot && (opts.recorded == nil || info.AbsoluteSlot == open) {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Surfpool was not ready in %s (%v)", opts.startTimeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := local.call(ctx, "surfnet_pauseClock", []any{}, nil); err != nil {
		return err
	}
	if err := resetPrograms(ctx, local, node); err != nil {
		return err
	}
	if opts.recorded != nil {
		got, err := local.accounts(ctx, recordedSysvars)
		if err != nil {
			return err
		}
		for i, key := range recordedSysvars {
			if opts.recorded[i] == "" {
				continue
			}
			var data []byte
			if got[i] != nil {
				if data, err = got[i].bytes(); err != nil {
					return err
				}
			}
			if base64.StdEncoding.EncodeToString(data) != opts.recorded[i] {
				return fmt.Errorf("Surfpool did not open with the cluster's %s", key)
			}
		}
	} else if err := local.call(ctx, "surfnet_timeTravel", []any{map[string]any{"absoluteSlotAt": map[string]any{"slot": open, "timestamp": unix * 1000}}}, &info); err != nil {
		return err
	}
	found, err := local.accounts(ctx, []string{clockSysvar})
	if err != nil {
		return err
	}
	if found[0] == nil {
		return errors.New("Surfpool has no Clock sysvar")
	}
	data, err := found[0].bytes()
	if err != nil {
		return err
	}
	slot, at, err := clockTime(data)
	if err != nil {
		return err
	}
	if slot != open || at != unix {
		return fmt.Errorf("Surfpool opened at slot %d, time %d, not slot %d, time %d", slot, at, open, unix)
	}
	if opts.pause {
		return nil
	}
	return local.call(ctx, "surfnet_resumeClock", []any{}, nil)
}

// resetPrograms makes Surfpool read the programs it bundles from the fork,
// and checks that it then holds the fork's bytes.
func resetPrograms(ctx context.Context, local, node *client) error {
	want, err := node.accounts(ctx, bundledPrograms)
	if err != nil {
		return err
	}
	keys, accts := []string{}, []*account{}
	for i, key := range bundledPrograms {
		if want[i] == nil {
			continue
		}
		if want[i].Owner == upgradeableOwner {
			data, err := want[i].bytes()
			if err != nil {
				return err
			}
			if len(data) >= 36 && binary.LittleEndian.Uint32(data) == 2 {
				dataKey := solana.PublicKeyFromBytes(data[4:36]).String()
				found, err := node.accounts(ctx, []string{dataKey})
				if err != nil {
					return err
				}
				keys, accts = append(keys, dataKey), append(accts, found[0])
			}
		}
		keys, accts = append(keys, key), append(accts, want[i])
	}
	for _, key := range keys {
		if err := local.call(ctx, "surfnet_resetAccount", []any{key}, nil); err != nil {
			return fmt.Errorf("reset %s: %w", key, err)
		}
	}
	got, err := local.accounts(ctx, keys)
	if err != nil {
		return err
	}
	for i, key := range keys {
		if !sameAccount(accts[i], got[i]) {
			return fmt.Errorf("Surfpool still has its own copy of %s", key)
		}
	}
	return nil
}

func sameAccount(a, b *account) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Owner == b.Owner && a.Executable == b.Executable && len(a.Data) > 0 && len(b.Data) > 0 && a.Data[0] == b.Data[0]
}
