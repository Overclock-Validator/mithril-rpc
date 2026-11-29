package rpcserver

import (
	"context"
	"math"
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/accounts"
	"github.com/Overclock-Validator/mithril/pkg/bankview"
	"github.com/Overclock-Validator/mithril/pkg/features"
	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

// unfoldedBank is simBank with a finalized tail the node has not folded:
// blocks at slots 10, 12 and 14 are finalized, 20 is only processed, and
// nothing is folded. The payer holds 10 SOL at slot 10, 8 at 12, 7 at 14 and
// 5 at 20.
func newUnfoldedBank(t *testing.T) (*simBank, *pastBankReplayer) {
	t.Helper()
	b := newSimBank(t)
	payer := func(lamports uint64) *accounts.Account {
		return &accounts.Account{Key: b.payer.PublicKey(), Lamports: lamports, Owner: [32]byte(solana.SystemProgramID), RentEpoch: math.MaxUint64}
	}
	b.accts.ws.Add(12, append(simBankSysvars(t, 12, b.older), payer(8_000_000_000)))
	b.accts.ws.Add(14, append(simBankSysvars(t, 14, b.older), payer(7_000_000_000)))
	feats := features.NewFeaturesDefault()
	feats.EnableFeature(features.FormalizeLoadedTransactionDataSize, 0)
	views := b.server.BankViews()
	views.Reset(b.accts)
	parent := uint64(9)
	for _, slot := range []uint64{10, 12, 14, 20} {
		v := testView(t, slot, slot)
		v.ParentSlot, parent = parent, slot
		v.Features = feats
		v.LamportsPerSignature = 5000
		v.FeeRateGovernor = sealevel.FeeRateGovernor{LamportsPerSignature: 5000, PrevLamportsPerSignature: 5000}
		v.LatestEvictedBlockhash = solana.Hash{0xee}
		v.EpochStakes, v.TotalEpochStake = map[solana.PublicKey]uint64{{1}: 9}, 9
		views.PublishProcessed(v)
	}
	views.MarkFinalized(14)
	// Account history holds nothing of these slots: asking it is a miss.
	replayer := &pastBankReplayer{bank: &replay.HistoryBank{Bank: &replay.ChainTipSnapshot{Slot: 1}}}
	b.server.InitTransactionReplayer(replayer)
	return b, replayer
}

// A simulation on a finalized slot the node has not folded yet runs on that
// slot's accounts, read from the working set, without asking account history.
func TestSimulationOnUnfoldedFinalizedSlot(t *testing.T) {
	b, replayer := newUnfoldedBank(t)
	tx := b.transfer(t, b.older)
	for _, tc := range []struct {
		slot  uint64
		payer uint64
	}{{12, 8_000_000_000}, {14, 7_000_000_000}} {
		for _, frozen := range []bool{true, false} {
			resp, err := b.simulate(t, tx, map[string]any{"slot": tc.slot, "frozenClock": frozen})
			require.NoError(t, err, "slot %d", tc.slot)
			require.Nil(t, resp.Value.Err, "slot %d", tc.slot)
			require.Equal(t, tc.payer, (*resp.Value.PreBalances)[0], "slot %d", tc.slot)
		}
	}
	require.Empty(t, replayer.asked)

	// An override applies there as on a folded slot.
	resp, err := b.simulate(t, tx, map[string]any{"slot": 12, "accountOverrides": map[string]any{
		b.payer.PublicKey().String(): map[string]any{"lamports": 3_000_000_000},
	}})
	require.NoError(t, err)
	require.Equal(t, uint64(3_000_000_000), (*resp.Value.PreBalances)[0])

	// A processed slot can still be replaced by another fork, and a skipped
	// slot has no bank: both go to account history, which refuses them.
	for _, slot := range []uint64{20, 13} {
		_, err = b.simulate(t, tx, map[string]any{"slot": slot})
		require.Error(t, err, "slot %d", slot)
	}
	require.Equal(t, []uint64{20, 13}, replayer.asked)
}

// The bank a past-slot simulation runs on: the slot's own with frozenClock,
// otherwise the one a transaction of the following block sees.
func TestUnfoldedExecutionBankSlot(t *testing.T) {
	b, _ := newUnfoldedBank(t)
	for _, tc := range []struct {
		slot   uint64
		frozen bool
		want   uint64
	}{
		{12, true, 12},
		{12, false, 14}, // the following finalized block
		{14, false, 15}, // slot 20 is not finalized: the next slot number
		{14, true, 14},
	} {
		err := b.server.readView(context.Background(), commitmentConfig{level: bankview.Finalized}, func(r *bankview.Read) error {
			at, next, ok := unfoldedSlot(r, tc.slot)
			require.True(t, ok)
			bank, err := unfoldedExecutionBank(context.Background(), r, at, next, tc.frozen)
			require.NoError(t, err)
			require.Equal(t, tc.want, bank.Slot)
			clock, ok := bank.BankSysvars.Clock()
			require.True(t, ok)
			require.Equal(t, tc.want, clock.Slot)
			return nil
		})
		require.NoError(t, err)
	}
}

// getBlockTime and a getBlock that asks for no transactions answer for an
// unfolded finalized block from the bank views.
func TestBlockHeaderOfUnfoldedFinalizedSlot(t *testing.T) {
	b, _ := newUnfoldedBank(t)
	blockTime, err := b.server.GetBlockTime(context.Background(), mustRawParams(t, []interface{}{12}))
	require.NoError(t, err)
	require.NotNil(t, blockTime)

	block, err := b.server.GetBlock(context.Background(), mustRawParams(t, []interface{}{14, map[string]any{"transactionDetails": "none", "rewards": false}}))
	require.NoError(t, err)
	require.Equal(t, solana.Hash{14}.String(), block.Blockhash)
	require.Equal(t, solana.Hash{12}.String(), block.PreviousBlockhash)
	require.Equal(t, uint64(12), block.ParentSlot)
	require.Equal(t, uint64(14), block.BlockHeight)

	// Not finalized: not served from the views.
	_, err = b.server.GetBlockTime(context.Background(), mustRawParams(t, []interface{}{20}))
	require.Error(t, err)
}

// A node that has published no finalized bank has no tail to answer from:
// a past-slot simulation and a header go to account history, not to an
// "unhealthy" error.
func TestUnfoldedPathYieldsWithoutAFinalizedBank(t *testing.T) {
	b, replayer := newUnfoldedBank(t)
	b.server.BankViews().Reset(b.accts)
	_, err := b.simulate(t, b.transfer(t, b.older), map[string]any{"slot": 12})
	require.Error(t, err)
	require.Equal(t, []uint64{12}, replayer.asked)
	var unhealthy *NodeUnhealthyError
	require.NotErrorAs(t, err, &unhealthy)
	_, err = b.server.GetBlockTime(context.Background(), mustRawParams(t, []interface{}{12}))
	require.Error(t, err)
	require.NotErrorAs(t, err, &unhealthy)
}
