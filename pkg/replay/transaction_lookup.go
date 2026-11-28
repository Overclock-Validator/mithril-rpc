package replay

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/Overclock-Validator/mithril/pkg/turbine"
	"github.com/gagliardetto/solana-go"
)

// ErrSignatureIndexIncomplete means the signature was not found, but the
// signature index does not cover the newest folded blocks, so it cannot be
// called absent.
var ErrSignatureIndexIncomplete = errors.New("the signature index does not cover every folded block")

// ErrNoSignatureIndex means this node keeps no account history, and with it
// no signature index.
var ErrNoSignatureIndex = errors.New("this node keeps no signature index")

// FindTransaction answers for a transaction known only by its signature. The
// signature index of account history names candidate blocks by the first
// eight bytes of the signature; each is confirmed against the block's own
// full signature before anything is replayed, since another signature can
// share those bytes. It returns nil, nil when no folded block the index
// covers holds the transaction.
func (q *CheckpointQuerier) FindTransaction(ctx context.Context, signature solana.Signature) (*TransactionReplay, error) {
	if q == nil || q.DB == nil || q.ShredDir == "" {
		return nil, ErrNoSignatureIndex
	}
	store := q.DB.History()
	if store == nil {
		return nil, ErrNoSignatureIndex
	}
	candidates, _, _, complete, err := store.TransactionsBySignature(signature[:])
	if err != nil {
		return nil, fmt.Errorf("signature index: %w", err)
	}
	var unread error
	// Newest first: a block's shreds are likelier to still be here.
	for i := len(candidates) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		at := candidates[i]
		packets, err := turbine.ReadSpoolFile(filepath.Join(q.ShredDir, turbine.SpoolFileName(at.Slot)))
		if err != nil {
			unread = fmt.Errorf("read spooled slot %d: %w", at.Slot, err)
			continue
		}
		block, err := turbine.BlockFromSpooledPackets(at.Slot, packets)
		if err != nil {
			unread = fmt.Errorf("decode spooled slot %d: %w", at.Slot, err)
			continue
		}
		if int(at.Position) >= len(block.Transactions) {
			continue
		}
		tx := block.Transactions[at.Position]
		if tx == nil || len(tx.Signatures) == 0 || tx.Signatures[0] != signature {
			continue
		}
		return q.ReplayTransaction(ctx, at.Slot, signature)
	}
	if unread != nil {
		// A candidate could not be checked: not a "not found".
		return nil, unread
	}
	if !complete {
		return nil, ErrSignatureIndexIncomplete
	}
	return nil, nil
}
