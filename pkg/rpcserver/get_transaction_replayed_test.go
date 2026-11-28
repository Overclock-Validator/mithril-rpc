package rpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/Overclock-Validator/mithril/pkg/txstatus"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

type fakeTransactionReplayer func(solana.Signature) (*replay.TransactionReplay, error)

func (f fakeTransactionReplayer) FindStatus(_ context.Context, signature solana.Signature) (*replay.TransactionStatus, error) {
	result, err := f(signature)
	if err != nil || result == nil {
		return nil, err
	}
	return &replay.TransactionStatus{Slot: result.Slot, Error: result.Error}, nil
}

func (f fakeTransactionReplayer) FindTransaction(_ context.Context, signature solana.Signature) (*replay.TransactionReplay, error) {
	return f(signature)
}

// Without a transaction history store, getTransaction answers from a replay
// of the transaction: the same response, null when no block holds it, and an
// error (never null) when the replayer cannot tell.
func TestGetTransactionAnswersByReplay(t *testing.T) {
	server, _, endpoint := getBlockHistoryHTTPFixture(t)
	record, _, _ := historyResponseFixture(t, solana.MessageVersionLegacy)
	known := solana.Signature(record.FirstSignature)
	unknown, broken := solana.Signature{1}, solana.Signature{2}
	blockTime := int64(1_700_000_123)
	server.transactionHistory = nil
	server.InitTransactionReplayer(fakeTransactionReplayer(func(signature solana.Signature) (*replay.TransactionReplay, error) {
		switch signature {
		case known:
			return &replay.TransactionReplay{Slot: 77, Signature: signature, Record: record, BlockTime: &blockTime}, nil
		case broken:
			return nil, replay.ErrSignatureIndexIncomplete
		}
		return nil, nil
	}))

	body := getBlockHistoryHTTPCall(t, endpoint, "getTransaction", fmt.Sprintf(`[%q]`, known))
	require.NotContains(t, body, "error")
	result := historyResponseObject(t, body["result"])
	require.JSONEq(t, "77", string(result["slot"]))
	require.JSONEq(t, "1700000123", string(result["blockTime"]))
	want, err := encodeHistoryTransaction(record, "json", nil)
	require.NoError(t, err)
	wantMeta, err := json.Marshal(want.Meta)
	require.NoError(t, err)
	require.JSONEq(t, string(wantMeta), string(result["meta"]))

	body = getBlockHistoryHTTPCall(t, endpoint, "getTransaction", fmt.Sprintf(`[%q]`, unknown))
	require.NotContains(t, body, "error")
	require.JSONEq(t, "null", string(body["result"]))

	body = getBlockHistoryHTTPCall(t, endpoint, "getTransaction", fmt.Sprintf(`[%q]`, broken))
	require.Contains(t, body, "error")
	require.NotContains(t, body, "result")

	// A record the capture could not produce is an error too.
	server.InitTransactionReplayer(fakeTransactionReplayer(func(signature solana.Signature) (*replay.TransactionReplay, error) {
		return &replay.TransactionReplay{Slot: 77, RecordErr: errors.New("no record")}, nil
	}))
	body = getBlockHistoryHTTPCall(t, endpoint, "getTransaction", fmt.Sprintf(`[%q]`, known))
	require.Contains(t, body, "error")
}

// Without a transaction history store, getSignatureStatuses with
// searchTransactionHistory resolves what the result cache does not hold
// through the signature index: finalized with the recorded error, null for a
// signature no folded block holds, and an error for the whole call when the
// index cannot rule a signature out.
func TestSignatureStatusesAnswerThroughTheSignatureIndex(t *testing.T) {
	server, _, endpoint, _ := signatureStatusFixture(t)
	recent, ok, failed, unknown, unsure, ahead := solana.Signature{1}, solana.Signature{2}, solana.Signature{3}, solana.Signature{4}, solana.Signature{5}, solana.Signature{6}
	statusPublish(t, server, 21, true, txstatus.SignatureResult{Signature: recent})
	failure := json.RawMessage(`{"InstructionError":[1,{"Custom":6001}]}`)
	asked := 0
	server.transactionHistory = nil
	server.InitTransactionReplayer(fakeTransactionReplayer(func(signature solana.Signature) (*replay.TransactionReplay, error) {
		asked++
		switch signature {
		case ok:
			return &replay.TransactionReplay{Slot: 15}, nil
		case failed:
			return &replay.TransactionReplay{Slot: 16, Error: failure}, nil
		case unsure:
			return nil, replay.ErrSignatureIndexIncomplete
		case ahead:
			return &replay.TransactionReplay{Slot: 1 << 40}, nil
		}
		return nil, nil
	}))
	search := `,{"searchTransactionHistory":true}`

	body := statusCall(t, endpoint, []solana.Signature{recent, ok, failed, unknown}, search)
	require.NotContains(t, body, "error")
	var response GetSignatureStatusesResp
	require.NoError(t, json.Unmarshal(body["result"], &response))
	require.Len(t, response.Value, 4)
	require.Equal(t, uint64(21), response.Value[0].Slot)
	require.Equal(t, uint64(15), response.Value[1].Slot)
	require.Equal(t, "finalized", response.Value[1].ConfirmationStatus)
	require.JSONEq(t, "null", string(response.Value[1].Err))
	require.Equal(t, uint64(16), response.Value[2].Slot)
	require.Equal(t, "finalized", response.Value[2].ConfirmationStatus)
	require.JSONEq(t, string(failure), string(response.Value[2].Err))
	require.JSONEq(t, string(failure), string(response.Value[2].Status["Err"]))
	require.Nil(t, response.Value[3])
	require.Equal(t, 3, asked, "the result cache answered the recent one")

	// Without the search flag the index is not consulted.
	asked = 0
	body = statusCall(t, endpoint, []solana.Signature{ok}, "")
	require.NotContains(t, body, "error")
	require.Zero(t, asked)

	for _, signature := range []solana.Signature{unsure, ahead} {
		requireGetBlockHistoryError(t, statusCall(t, endpoint, []solana.Signature{ok, signature}, search),
			-32000, "Signature status unavailable")
	}
}
