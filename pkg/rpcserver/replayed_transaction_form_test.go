package rpcserver

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A transaction answered by replay is given in the form a ledger answer
// has: its logs, an empty rewards list, and a null uiAmount for a token
// balance of zero.
func TestReplayedTransactionForm(t *testing.T) {
	zero, some := 0.0, 1.5
	tx := historyTransactionResponse{}
	tx.Meta.LogMessages = []string{"from the record"}
	tx.Meta.PreTokenBalances = []TokenBalancePayload{
		{UiTokenAmount: UiTokenAmountPayload{Amount: "0", UiAmount: &zero, UiAmountString: "0"}},
		{UiTokenAmount: UiTokenAmountPayload{Amount: "1500000", Decimals: 6, UiAmount: &some, UiAmountString: "1.5"}},
	}
	tx.Meta.PostTokenBalances = []TokenBalancePayload{{UiTokenAmount: UiTokenAmountPayload{Amount: "0", UiAmount: &zero, UiAmountString: "0"}}}

	finishReplayedTransaction(&tx, []string{"Program log: replayed"})
	require.Equal(t, []string{"Program log: replayed"}, tx.Meta.LogMessages)
	require.Nil(t, tx.Meta.PreTokenBalances[0].UiTokenAmount.UiAmount)
	require.Equal(t, "0", tx.Meta.PreTokenBalances[0].UiTokenAmount.UiAmountString)
	require.Equal(t, 1.5, *tx.Meta.PreTokenBalances[1].UiTokenAmount.UiAmount)
	require.Nil(t, tx.Meta.PostTokenBalances[0].UiTokenAmount.UiAmount)
	encoded, err := json.Marshal(tx.Meta)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"rewards":[]`)

	// No logs from the replay: the record's stay.
	kept := historyTransactionResponse{}
	kept.Meta.LogMessages = []string{"from the record"}
	finishReplayedTransaction(&kept, nil)
	require.Equal(t, []string{"from the record"}, kept.Meta.LogMessages)
}
