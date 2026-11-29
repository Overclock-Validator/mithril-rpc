package replay

import (
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/history"
	"github.com/stretchr/testify/require"
)

// A fold recorded without its signatures puts every fold before it outside
// what a lookup can vouch for, even when the newest folds are indexed: a
// signature with no candidate must then not be answered "no such
// transaction".
func TestSignatureIndexMustReachBackToTheStartOfHistory(t *testing.T) {
	store, err := history.Open(t.TempDir(), history.Options{SegmentChunks: 4, KeepSegments: 100})
	require.NoError(t, err)
	defer store.Close()
	indexed := func(from, to uint64) *history.BankData {
		return &history.BankData{Signatures: []history.SlotSignatures{{Slot: from, Prefixes: []uint64{from}}}}
	}
	var unknown [64]byte
	unknown[0] = 0xee
	reach := func() (bool, bool) {
		_, from, _, complete, err := store.TransactionsBySignature(unknown[:])
		require.NoError(t, err)
		return complete, signatureIndexReachesBack(store, from)
	}
	require.True(t, signatureIndexReachesBack(store, 0), "an empty history has no gap")

	require.NoError(t, store.AppendKeys(100, 109, nil, indexed(100, 109)))
	require.NoError(t, store.AppendKeys(110, 119, nil, indexed(110, 119)))
	complete, back := reach()
	require.True(t, complete)
	require.True(t, back)

	// A fold without signatures, then indexed folds again: the index is
	// unbroken from the newest fold back to slot 130 only.
	require.NoError(t, store.AppendKeys(120, 129, nil, nil))
	require.NoError(t, store.AppendKeys(130, 139, nil, indexed(130, 139)))
	complete, back = reach()
	require.True(t, complete, "the newest fold is indexed, which is all the store's flag says")
	require.False(t, back, "slots 100 to 129 are not covered")
}
