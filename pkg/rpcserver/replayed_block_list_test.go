package rpcserver

import (
	"context"
	"encoding/json"
	"math"
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

// listingReplayer keeps blocks 3, 5, 7 and 10, recorded from slot 2 through 10.
type listingReplayer struct{ tailReplayer }

func (f *listingReplayer) FoldedBlocks(_ context.Context, from, to uint64) ([]uint64, error) {
	if from < 2 || to > 10 {
		return nil, replay.ErrSlotNotCheckpointed
	}
	out := []uint64{}
	for _, slot := range []uint64{3, 5, 7, 10} {
		if slot >= from && slot <= to {
			out = append(out, slot)
		}
	}
	return out, nil
}

func (f *listingReplayer) FoldedThrough() (uint64, bool) { return 10, true }

func (f *listingReplayer) FirstHeldBlock(context.Context) (uint64, bool, error) { return 5, true, nil }

// A node without stored block history lists the folded blocks and, after
// them, the finalized ones not folded yet; never the processed ones above.
func TestBlocksAreListedFromReplayAndTail(t *testing.T) {
	b, _ := newTailBank(t)
	lister := &listingReplayer{}
	b.server.transactionReplayer = lister
	require.NotNil(t, b.server.replayedBlockLister())
	list := func(start, last uint64) ([]uint64, error) {
		got, tip, err := b.server.replayedBlocks(context.Background(), lister, start, last, blocksConfig{})
		if err == nil {
			require.EqualValues(t, 14, tip)
		}
		return got, err
	}
	for _, tc := range []struct {
		start, last uint64
		want        []uint64
	}{
		{4, 14, []uint64{5, 7, 10, 12, 14}},
		{4, math.MaxUint64, []uint64{5, 7, 10, 12, 14}},
		{11, 13, []uint64{12}},
		{13, 13, []uint64{}},
		{8, 9, []uint64{}},
		{14, 3, []uint64{}},
		{15, 20, []uint64{}},
	} {
		got, err := list(tc.start, tc.last)
		require.NoError(t, err, "%v", tc)
		require.Equal(t, tc.want, got, "%v", tc)
	}
	// No finalized bank yet, as on a node just started: the folded blocks.
	fresh := &RpcServer{transactionReplayer: lister}
	folded, tip, err := fresh.replayedBlocks(context.Background(), lister, 4, 99, blocksConfig{})
	require.NoError(t, err)
	require.EqualValues(t, 10, tip)
	require.Equal(t, []uint64{5, 7, 10}, folded)
	// Older than the records: an error, not an empty list.
	_, err = list(1, 5)
	var unavailable *BlockNotAvailableError
	require.ErrorAs(t, err, &unavailable)

	first, err := b.server.GetFirstAvailableBlock(context.Background(), nil)
	require.NoError(t, err)
	require.EqualValues(t, 5, first)
	later := uint64(15)
	_, _, err = b.server.replayedBlocks(context.Background(), lister, 4, 14, blocksConfig{MinContextSlot: &later})
	var minContext *MinContextSlotNotReachedError
	require.ErrorAs(t, err, &minContext)
}

// transactionDetails "accounts" lists each account with whether it signs, can
// be written and came from a lookup table, and leaves out the rest.
func TestTransactionAccountsOnly(t *testing.T) {
	key := func(n byte) solana.PublicKey { return solana.PublicKey{n, 0xaa} }
	build := func(v0 bool) historyTransactionResponse {
		message := historyRawMessage{
			// payer, read-only signer, writable, sysvar asked writable, program
			AccountKeys:  solana.PublicKeySlice{key(1), key(2), key(3), solana.SysVarClockPubkey, key(5)},
			Header:       solana.MessageHeader{NumRequiredSignatures: 2, NumReadonlySignedAccounts: 1, NumReadonlyUnsignedAccounts: 1},
			Instructions: []InnerInstruction{{ProgramIdIndex: 4}, {ProgramIdIndex: 2}},
		}
		tx := historyTransactionResponse{Meta: historyTransactionMeta{Error: json.RawMessage("null"), LogMessages: []string{"x"}, Rewards: []json.RawMessage{}}}
		if v0 {
			message.AddressTableLookups = &solana.MessageAddressTableLookupSlice{}
			tx.Meta.LoadedAddresses = &LoadedAddressesPayload{Writable: []string{key(6).String()}, Readonly: []string{key(7).String()}}
		}
		tx.Transaction = historyRawTransaction{Signatures: []string{"s1", "s2"}, Message: message}
		return tx
	}
	for _, v0 := range []bool{false, true} {
		tx := build(v0)
		transactionAccountsOnly(&tx, true)
		got := tx.Transaction.(accountsListTransaction)
		require.Equal(t, []string{"s1", "s2"}, got.Signatures)
		want := []parsedAccountEntry{
			{key(1).String(), true, true, "transaction"},
			{key(2).String(), false, true, "transaction"},
			{key(3).String(), false, false, "transaction"}, // called as a program
			{solana.SysVarClockPubkey.String(), false, false, "transaction"},
			{key(5).String(), false, false, "transaction"},
		}
		if v0 {
			want = append(want, parsedAccountEntry{key(6).String(), true, false, "lookupTable"}, parsedAccountEntry{key(7).String(), false, false, "lookupTable"})
		}
		require.Equal(t, want, got.AccountKeys)
		encoded, err := json.Marshal(tx)
		require.NoError(t, err)
		require.Contains(t, string(encoded), `"rewards":[]`)
		for _, left := range []string{"logMessages", "innerInstructions", "loadedAddresses", "computeUnitsConsumed"} {
			require.NotContains(t, string(encoded), left)
		}
	}
	tx := build(false)
	transactionAccountsOnly(&tx, false)
	encoded, err := json.Marshal(tx.Meta)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "rewards")
	full, err := json.Marshal(build(true).Meta)
	require.NoError(t, err)
	require.Contains(t, string(full), "logMessages")
}
