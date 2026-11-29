package bankview

import (
	"context"
	"sync"
	"testing"
)

// A finalized read finds the banks of earlier slots it still retains, and
// the following bank only when that one is finalized too.
func TestViewAtSlotFindsRetainedBanks(t *testing.T) {
	ta := newTestAccounts()
	ta.through.Store(80)
	var p Publisher
	p.Reset(ta)
	for _, slot := range []uint64{80, 81, 83, 84, 85} { // 82 was skipped
		p.PublishProcessed(view(slot))
	}
	p.MarkDurable(80)
	p.MarkFinalized(84)
	err := p.Do(context.Background(), Finalized, 0, func(r *Read) error {
		if r.View.Slot != 84 {
			t.Fatalf("finalized view %d", r.View.Slot)
		}
		at, next, ok := r.ViewAtSlot(81)
		if !ok || at.Slot != 81 || next == nil || next.Slot != 83 {
			t.Fatalf("slot 81: %v %v %v", at, next, ok)
		}
		// The bank after the finalized one may still change: not offered.
		at, next, ok = r.ViewAtSlot(84)
		if !ok || at.Slot != 84 || next != nil {
			t.Fatalf("slot 84: %v %v %v", at, next, ok)
		}
		for _, slot := range []uint64{79, 82, 85, 86} {
			if _, _, ok := r.ViewAtSlot(slot); ok {
				t.Fatalf("slot %d has no finalized retained bank", slot)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A read keeps the banks it started with: a fork switch that replaces a slot
// afterwards must not change what the read finds there. (The read itself is
// then invalid and retried; it must still never see the other fork's bank.)
func TestViewAtSlotUnchangedByLaterForkSwitch(t *testing.T) {
	ta := newTestAccounts()
	var p Publisher
	p.Reset(ta)
	first := []*View{view(10), view(11), view(12)}
	for _, v := range first {
		p.PublishProcessed(v)
	}
	var held *Read
	if err := p.Do(context.Background(), Processed, 0, func(r *Read) error { held = r; return nil }); err != nil {
		t.Fatal(err)
	}
	p.Abandon(11)
	p.PublishProcessed(view(11))
	p.PublishProcessed(view(12))
	for i, slot := range []uint64{10, 11, 12} {
		at, _, ok := held.ViewAtSlot(slot)
		if !ok || at != first[i] {
			t.Fatalf("slot %d: the held read sees another bank", slot)
		}
	}
}

// Readers walk the retained banks while replay publishes, folds and switches
// forks. Run with -race.
func TestViewAtSlotConcurrentWithPublisher(t *testing.T) {
	ta := newTestAccounts()
	var p Publisher
	p.Reset(ta)
	p.PublishProcessed(view(1))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = p.Do(context.Background(), Processed, 0, func(r *Read) error {
					for slot := r.View.Slot; slot > 0 && slot+8 > r.View.Slot; slot-- {
						if at, _, ok := r.ViewAtSlot(slot); ok && at.Slot != slot {
							t.Errorf("slot %d: found bank %d", slot, at.Slot)
						}
					}
					return nil
				})
			}
		}()
	}
	for slot := uint64(2); slot < 3000; slot++ {
		p.PublishProcessed(view(slot))
		switch {
		case slot%97 == 0:
			p.Abandon(slot - 1)
			p.PublishProcessed(view(slot - 1))
			p.PublishProcessed(view(slot))
		case slot%64 == 0:
			p.MarkFinalized(slot - 8)
			p.MarkDurable(slot - 32)
		}
	}
	close(stop)
	wg.Wait()
}
