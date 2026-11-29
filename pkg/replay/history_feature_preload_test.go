package replay

import (
	"testing"

	"github.com/Overclock-Validator/mithril/pkg/accounts"
	"github.com/Overclock-Validator/mithril/pkg/addresses"
	"github.com/gagliardetto/solana-go"
	"github.com/stretchr/testify/require"
)

// The feature accounts read once per epoch stay preloaded only where they can
// no longer change: an activated feature. A pending or absent gate can change
// within the epoch, so a replay must read it as of its own slot.
func TestFeaturePreloadKeepsOnlyActivatedFeatures(t *testing.T) {
	active, pending, absent, foreign, other := solana.PublicKey{1}, solana.PublicKey{2}, solana.PublicKey{3}, solana.PublicKey{4}, solana.PublicKey{5}
	activated := append([]byte{1}, 9, 0, 0, 0, 0, 0, 0, 0) // Some(slot 9)
	keys := []solana.PublicKey{active, pending, absent, foreign}
	loaded := []*accounts.Account{
		{Key: active, Owner: addresses.FeatureAddr, Lamports: 1, Data: activated},
		{Key: pending, Owner: addresses.FeatureAddr, Lamports: 1, Data: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0}},
		nil,
		{Key: foreign, Owner: addresses.SystemProgramAddr, Lamports: 1, Data: activated},
	}
	tail := &checkpointTail{preloaded: map[solana.PublicKey]*accounts.Account{other: {Key: other, Lamports: 7}}}
	tail.preload(keys, loaded)
	require.Len(t, tail.preloaded, 5)

	tail.forgetUnsettledFeatures(keys, loaded)
	require.Contains(t, tail.preloaded, active)
	require.Contains(t, tail.preloaded, other, "accounts that are not feature gates are left alone")
	for _, key := range []solana.PublicKey{pending, absent, foreign} {
		require.NotContains(t, tail.preloaded, key)
	}
}
