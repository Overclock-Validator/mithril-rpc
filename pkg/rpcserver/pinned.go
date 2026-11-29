package rpcserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Overclock-Validator/mithril/pkg/bankview"
	"github.com/Overclock-Validator/mithril/pkg/history"
)

// The pinned endpoint, /at/<slot>, serves the node's state as it was at the
// end of one past slot, so a client that knows nothing of past slots (a local
// test network forking from this node) can be pointed at it. The slot is in
// the path, so the node keeps no state for a pinned client. Only methods that
// can answer as of the slot are served: past and current state never mix.
const (
	pinnedPathPrefix = "/at/"
	maxPinnedBody    = 64 << 10
)

// pinnedMethods answer as of the pinned slot, or do not depend on a slot.
var pinnedMethods = map[string]struct{}{
	"getAccountInfo":      {},
	"getBalance":          {},
	"getBankHash":         {},
	"getBlockHeight":      {},
	"getEpochInfo":        {},
	"getEpochSchedule":    {},
	"getGenesisHash":      {},
	"getHealth":           {},
	"getMultipleAccounts": {},
	"getSlot":             {},
	"getVersion":          {},
}

type pinnedSlotKey struct{}

// pinnedSlot is the slot the request's endpoint is pinned to.
func pinnedSlot(ctx context.Context) (uint64, bool) {
	slot, ok := ctx.Value(pinnedSlotKey{}).(uint64)
	return slot, ok
}

// pinRequest prepares a request to a pinned endpoint: it returns the request
// with its slot, or writes the answer itself and returns false. A request to
// any other path is returned unchanged.
func pinRequest(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	rest, pinned := strings.CutPrefix(r.URL.Path, pinnedPathPrefix)
	if !pinned {
		return r, true
	}
	slot, err := strconv.ParseUint(strings.TrimSuffix(rest, "/"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	if r.Method != http.MethodPost || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		http.Error(w, "a pinned endpoint takes HTTP POST requests only", http.StatusBadRequest)
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPinnedBody))
	if err != nil {
		http.Error(w, fmt.Sprintf("request body could not be read, or exceeds %d bytes", maxPinnedBody), http.StatusRequestEntityTooLarge)
		return nil, false
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	var calls []rpcMethodProbe
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		err = json.Unmarshal(body, &calls)
	} else {
		calls = make([]rpcMethodProbe, 1)
		err = json.Unmarshal(body, &calls[0])
	}
	if err != nil {
		writeRPCProbeError(w, nil, http.StatusOK, -32700, "Parse error")
		return nil, false
	}
	for _, call := range calls {
		if _, ok := pinnedMethods[call.Method]; !ok {
			// One refused call refuses its batch.
			writeRPCProbeError(w, call.ID, http.StatusOK, -32601, fmt.Sprintf("method '%s' is not served as of a past slot", call.Method))
			return nil, false
		}
	}
	return r.WithContext(context.WithValue(r.Context(), pinnedSlotKey{}, slot)), true
}

// pinAccountConfig makes an account read answer as of the pinned slot.
func pinAccountConfig(ctx context.Context, conf *GetAccountInfoConfig) error {
	slot, pinned := pinnedSlot(ctx)
	if !pinned {
		return nil
	}
	if conf.AtSlot != nil && *conf.AtSlot != slot {
		return &InvalidParamsError{Message: fmt.Sprintf("slot %d asked of an endpoint pinned to slot %d", *conf.AtSlot, slot)}
	}
	if conf.MinContextSlot > slot {
		return &MinContextSlotNotReachedError{ContextSlot: slot}
	}
	conf.AtSlot = &slot
	return nil
}

// pinnedBank is the record of the block at the pinned slot; nil when the
// request is not pinned.
func (rpcServer *RpcServer) pinnedBank(ctx context.Context, conf commitmentConfig) (*history.SlotBank, error) {
	slot, pinned := pinnedSlot(ctx)
	if !pinned {
		return nil, nil
	}
	if conf.minContextSlot > slot {
		return nil, &MinContextSlotNotReachedError{ContextSlot: slot}
	}
	var hs *history.Store
	if rpcServer.acctsDb != nil {
		hs = rpcServer.acctsDb.History()
	}
	if hs == nil {
		return nil, &InvalidParamsError{Message: "account history is not enabled on this node (rpc.account_history)"}
	}
	var bank *history.SlotBank
	err := rpcServer.readView(ctx, commitmentConfig{level: bankview.Finalized}, func(r *bankview.Read) error {
		bank = nil
		// History is written before its fold commits.
		if durable := r.DurableSlot(); slot > durable {
			return &InvalidParamsError{Message: fmt.Sprintf("slot %d is not folded yet (folded through slot %d)", slot, durable)}
		}
		found, err := hs.BankAt(slot)
		if errors.Is(err, history.ErrNoBank) {
			from, through, ok := hs.Range()
			if !ok || slot < from || slot > through {
				return &InvalidParamsError{Message: fmt.Sprintf("slot %d is outside recorded account history (%d to %d)", slot, from, through)}
			}
			skipped, err := hs.Skipped(slot)
			if err != nil {
				return err
			}
			if !skipped {
				return &InvalidParamsError{Message: fmt.Sprintf("slot %d has no bank record on this node; pin a slot that has one", slot)}
			}
			return &InvalidParamsError{Message: fmt.Sprintf("slot %d has no recorded block; pin a slot that has one", slot)}
		}
		if err != nil {
			return err
		}
		bank = &found
		return nil
	})
	return bank, err
}
