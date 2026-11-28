package rpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

type fakeTransactionReplayer func(solana.Signature) (*replay.TransactionReplay, error)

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
