package replay

import (
	"context"
	"os"
	"slices"
	"sync"
	"time"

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

// FoldedThrough returns the last slot account history covers.
func (q *CheckpointQuerier) FoldedThrough() (uint64, bool) {
	if q == nil || q.DB == nil || q.DB.History() == nil {
		return 0, false
	}
	return q.DB.History().Through()
}

// firstHeld is FirstHeldBlock's last answer. Finding it lists directories of
// thousands of files, and the block it names moves by a slot at a time.
type firstHeld struct {
	mu   sync.Mutex
	at   time.Time
	slot uint64
	ok   bool
}

const firstHeldFor = 5 * time.Second

// FirstHeldBlock returns the first folded block whose transactions this node
// still holds, and false when there is none. The answer can be a few seconds
// old.
func (q *CheckpointQuerier) FirstHeldBlock(ctx context.Context) (uint64, bool, error) {
	if q == nil || q.DB == nil || q.DB.History() == nil {
		return 0, false, nil
	}
	q.firstHeld.mu.Lock()
	defer q.firstHeld.mu.Unlock()
	if !q.firstHeld.at.IsZero() && time.Since(q.firstHeld.at) < firstHeldFor {
		return q.firstHeld.slot, q.firstHeld.ok, nil
	}
	slot, ok, err := q.findFirstHeldBlock(ctx)
	if err == nil {
		q.firstHeld.at, q.firstHeld.slot, q.firstHeld.ok = time.Now(), slot, ok
	}
	return slot, ok, err
}

func (q *CheckpointQuerier) findFirstHeldBlock(ctx context.Context) (uint64, bool, error) {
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
