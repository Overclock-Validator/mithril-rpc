package rpcserver

import (
	"context"
	"errors"

	"github.com/Overclock-Validator/mithril/pkg/bankview"
	"github.com/Overclock-Validator/mithril/pkg/blockhistory"
	"github.com/Overclock-Validator/mithril/pkg/replay"
)

// blockLister lists the blocks a TransactionReplayer can answer for. A node
// that stores no block history answers getBlocks, getBlocksWithLimit,
// getFirstAvailableBlock and minimumLedgerSlot from it, so that they agree
// with what its getBlock serves.
type blockLister interface {
	FoldedBlocks(ctx context.Context, from, to uint64) ([]uint64, error)
	FirstHeldBlock(ctx context.Context) (uint64, bool, error)
	// FoldedThrough is the last slot account history covers.
	FoldedThrough() (uint64, bool)
}

func (server *RpcServer) replayedBlockLister() blockLister {
	if server.blockHistory != nil || server.transactionReplayer == nil {
		return nil
	}
	lister, _ := server.transactionReplayer.(blockLister)
	return lister
}

// unfoldedBlocks lists the finalized blocks that are not folded yet, oldest
// first. covered is the slot they start after: every block above it, up to
// the finalized tip, is listed.
//
// On a node that has published no finalized bank yet, folded blocks are all
// there is.
func (server *RpcServer) unfoldedBlocks(ctx context.Context, lister blockLister) (slots []uint64, covered, tip uint64, err error) {
	err = server.bankViews.Do(ctx, bankview.Finalized, 0, func(r *bankview.Read) error {
		slots, tip, covered = nil, r.View.Slot, r.DurableSlot()
		for at := r.View; at.Slot > covered; {
			slots = append(slots, at.Slot)
			parent, _, ok := r.ViewAtSlot(at.ParentSlot)
			if !ok {
				if at.ParentSlot > covered {
					// Blocks between it and the durable one are not retained.
					covered = at.Slot - 1
				}
				break
			}
			at = parent
		}
		return nil
	})
	if errors.Is(err, bankview.ErrNotReady) {
		if through, ok := lister.FoldedThrough(); ok {
			return nil, through, through, nil
		}
	}
	for i, j := 0, len(slots)-1; i < j; i, j = i+1, j-1 {
		slots[i], slots[j] = slots[j], slots[i]
	}
	return slots, covered, tip, err
}

// replayedBlocks lists the finalized blocks from start through last, with the
// finalized tip the answer was read at.
func (server *RpcServer) replayedBlocks(ctx context.Context, lister blockLister, start, last uint64, config blocksConfig) ([]uint64, uint64, error) {
	// The tail before account history: a block folded in between is then in
	// both, and is dropped from the tail's part by covered.
	tail, covered, tip, err := server.unfoldedBlocks(ctx, lister)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, &BlockNotAvailableError{Slot: start}
	}
	if config.MinContextSlot != nil && tip < *config.MinContextSlot {
		return nil, 0, &MinContextSlotNotReachedError{ContextSlot: tip}
	}
	last = min(last, tip)
	if start > last {
		return []uint64{}, tip, nil
	}
	if last-start > blockhistory.MaxBlocksRange {
		return nil, 0, &InvalidParamsError{Message: "slot range too large; max 500000"}
	}
	slots := []uint64{}
	if start <= covered {
		slots, err = lister.FoldedBlocks(ctx, start, min(last, covered))
		if errors.Is(err, replay.ErrSlotNotCheckpointed) {
			return nil, 0, &BlockNotAvailableError{Slot: start}
		}
		if err != nil {
			return nil, 0, err
		}
	}
	for _, slot := range tail {
		if slot > covered && slot >= start && slot <= last {
			slots = append(slots, slot)
		}
	}
	return slots, tip, nil
}

// firstReplayedBlock is the first block getBlock serves whole.
func (server *RpcServer) firstReplayedBlock(ctx context.Context, lister blockLister) (slot uint64, err error) {
	var ok bool
	err = server.outsideRecoveryGate(func() (err error) {
		slot, ok, err = lister.FirstHeldBlock(ctx)
		return err
	})
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errors.New("node has no retained block history")
	}
	return slot, nil
}
