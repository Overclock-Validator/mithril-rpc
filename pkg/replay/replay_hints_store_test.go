package replay

import (
	"testing"

	b "github.com/Overclock-Validator/mithril/pkg/block"
	"github.com/Overclock-Validator/mithril/pkg/history"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

// A fold's hints go into its history bank data and come back per block.
func TestReplayHintsRideWithTheFold(t *testing.T) {
	was := replayHintsEnabled
	replayHintsEnabled = true
	t.Cleanup(func() {
		replayHintsEnabled = was
		replayHints = replayHintStore{bySlot: make(map[uint64]*recordedHints)}
	})

	block, hints := hintTestBlock(hintTestErrors())
	encoded, err := encodeReplayHints(block, hints)
	require.NoError(t, err)
	recorded := &recordedHints{blockhash: block.Blockhash, hints: hints}
	recorded.encoded.Store(&encoded)
	replayHints.put(block.Slot, recorded)
	// A slot whose stored hints are for another block, and one with none.
	other := &recordedHints{blockhash: [32]byte{1}}
	other.encoded.Store(&encoded)
	replayHints.put(block.Slot+1, other)

	bank := &history.BankData{Slots: []history.SlotBank{
		{Slot: block.Slot, Blockhash: block.Blockhash},
		{Slot: block.Slot + 1, Blockhash: [32]byte{2}},
		{Slot: block.Slot + 2, Blockhash: [32]byte{3}},
	}}
	attachReplayHints(bank)
	sidecar := bank.Sidecars[replayHintsSidecarKind]
	require.NotEmpty(t, sidecar)

	blocks, err := decodeReplayHintsSidecar(sidecar)
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.Equal(t, encoded, blocks[block.Slot])

	for cut := 0; cut < len(sidecar); cut++ {
		_, err := decodeReplayHintsSidecar(sidecar[:cut])
		require.ErrorIs(t, err, errReplayHintsSidecar, "cut at %d", cut)
	}
	_, err = decodeReplayHintsSidecar(append(append([]byte(nil), sidecar...), 0))
	require.ErrorIs(t, err, errReplayHintsSidecar)

	// Nothing to store: no sidecar at all.
	empty := &history.BankData{Slots: []history.SlotBank{{Slot: 5, Blockhash: [32]byte{9}}}}
	attachReplayHints(empty)
	require.Nil(t, empty.Sidecars)
}

// Hints read back before the block's lookups are resolved are empty until
// completed, then equal the recorded ones.
func TestStoredReplayHintsCompleteAfterResolution(t *testing.T) {
	block, want := hintTestBlock(hintTestErrors())
	encoded, err := encodeReplayHints(block, want)
	require.NoError(t, err)
	blockhash, records, err := DecodeReplayHints(encoded)
	require.NoError(t, err)

	pending := &blockHints{blockhash: blockhash, bySig: map[solana.Signature]txHint{}, pending: records}
	require.Empty(t, pending.bySig)
	use := &hintUse{hints: pending}
	block.ReplayHints = use
	resolvePendingHints(block)
	require.Nil(t, pending.pending)
	require.Equal(t, want.bySig, pending.bySig)

	// Records that do not fit the block leave the hints empty: the block
	// then replays as declared.
	shorter := &b.Block{Slot: block.Slot, Blockhash: block.Blockhash, Transactions: block.Transactions[1:]}
	misfit := &blockHints{blockhash: blockhash, bySig: map[solana.Signature]txHint{}, pending: records}
	misfit.complete(shorter)
	require.Empty(t, misfit.bySig)
	require.Nil(t, misfit.pending)
}
