package replay

import (
	"context"
	"os"
	"slices"

	"github.com/Overclock-Validator/mithril/pkg/turbine"
)

// FoldedBlocks lists the slots from through to that have a folded block,
// ascending. It returns ErrSlotNotCheckpointed when the records cannot tell
// for the whole range: a slot is left out only when it was skipped.
func (q *CheckpointQuerier) FoldedBlocks(ctx context.Context, from, to uint64) ([]uint64, error) {
	if q == nil || q.DB == nil || q.DB.History() == nil {
		return nil, ErrSlotNotCheckpointed
	}
	slots, complete, err := q.DB.History().BlockSlots(ctx, from, to)
	if err != nil {
		return nil, err
	}
	if !complete {
		return nil, ErrSlotNotCheckpointed
	}
	return slots, nil
}

// FirstHeldBlock returns the first folded block whose transactions this node
// still holds, and false when there is none.
func (q *CheckpointQuerier) FirstHeldBlock(ctx context.Context) (uint64, bool, error) {
	if q == nil || q.DB == nil || q.DB.History() == nil {
		return 0, false, nil
	}
	var held []uint64
	for _, dir := range []string{q.ShredDir, q.BlockDir, q.ArchiveDir} {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return 0, false, err
		}
		for _, entry := range entries {
			slot, ok := turbine.SpoolSlotFromName(entry.Name())
			if !ok {
				slot, ok = turbine.CompactSlotFromName(entry.Name())
			}
			if ok {
				held = append(held, slot)
			}
		}
	}
	slices.Sort(held)
	for _, slot := range held {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		// A spooled slot can be another fork's, not folded yet, or one whose
		// parent account history does not have: then it is not replayable.
		bank, err := q.DB.History().BankAt(slot)
		if err != nil || bank.Parent == 0 {
			continue
		}
		if _, err := q.DB.History().BankAt(bank.Parent); err == nil {
			return slot, true, nil
		}
	}
	return 0, false, nil
}
