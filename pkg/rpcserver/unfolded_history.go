package rpcserver

import (
	"context"
	"errors"

	"github.com/Overclock-Validator/mithril/pkg/accounts"
	"github.com/Overclock-Validator/mithril/pkg/accountsdb"
	"github.com/Overclock-Validator/mithril/pkg/bankview"
	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	bin "github.com/gagliardetto/binary"
	"github.com/gagliardetto/solana-go"
)

// Past-slot answers for finalized slots the node has not folded yet.
//
// Account history describes a slot once its fold is written, which trails the
// finalized tip by up to a fold. Until then the slot's bank is still retained
// by the bank views and its accounts are in the working set, so the methods
// that need only a bank and accounts (simulation on a past slot, block time,
// a block's header) are answered from there. The answer is the one account
// history gives after the fold: the same accounts and the same bank.
//
// Only finalized slots are served: a slot above the finalized bank can still
// be replaced by another fork.

// unfoldedSlot finds the retained bank of slot in a finalized read, and the
// bank of the block after it when that is finalized too. ok is false when the
// slot is not an unfolded finalized one (already folded, not finalized yet,
// skipped, or no longer retained); the caller then asks account history,
// which names the reason.
func unfoldedSlot(r *bankview.Read, slot uint64) (view, next *bankview.View, ok bool) {
	if slot <= r.DurableSlot() || slot > r.View.Slot {
		return nil, nil, false
	}
	return r.ViewAtSlot(slot)
}

// viewAtSlotSimulationSource reads simulation accounts at an earlier slot of
// a bank view read.
type viewAtSlotSimulationSource struct {
	r    *bankview.Read
	slot uint64
}

func (source viewAtSlotSimulationSource) GetAccountWithDataLimit(_ uint64, key solana.PublicKey, limit uint64) (*accounts.Account, error) {
	found, err := source.r.AccountsAtSlot(context.Background(), []solana.PublicKey{key}, source.slot, limit)
	if err != nil {
		return nil, err
	}
	if found[0] == nil {
		return nil, accountsdb.ErrNoAccount
	}
	if uint64(len(found[0].Data)) > limit {
		return nil, accountsdb.ErrAccountDataLimit
	}
	out := found[0].Clone()
	out.Key = key
	return out, nil
}

// unfoldedExecutionBank is the bank a past-slot simulation runs on for an
// unfolded slot, with replay.HistoryBank's meaning: the slot's own bank when
// frozenClock is set, otherwise the bank as a transaction of the following
// block sees it (that block's slot and slot hashes when it is finalized, the
// next slot number when not), falling back to the slot's own bank where the
// following one cannot be built.
func unfoldedExecutionBank(ctx context.Context, r *bankview.Read, view, next *bankview.View, frozenClock bool) (*replay.ChainTipSnapshot, error) {
	bank, err := viewExecutionBankAt(ctx, r, view)
	if err != nil || frozenClock {
		return bank, err
	}
	schedule, ok := bank.BankSysvars.EpochSchedule()
	if !ok {
		return bank, nil
	}
	childSlot := view.Slot + 1
	var updates []*accounts.Account
	if next != nil && next.ParentSlot == view.Slot {
		// Slot hashes are written when a bank starts, so the following
		// block's are what its transactions saw.
		found, err := r.AccountsAtSlot(ctx, []solana.PublicKey{sealevel.SysvarSlotHashesAddr}, next.Slot, bankview.NoDataLimit)
		if err != nil {
			return nil, err
		}
		if found[0] != nil {
			owned := found[0].Clone()
			owned.Key = sealevel.SysvarSlotHashesAddr
			updates = append(updates, owned)
			childSlot = next.Slot
		}
	}
	if advanced := replay.NextBlockBank(bank, childSlot, &schedule, updates...); advanced != nil {
		return advanced, nil
	}
	return bank, nil
}

// unfoldedBlockHeader describes an unfolded finalized block without its
// signatures, for getBlockTime and a getBlock that asks for no transactions.
// It returns nil, nil when the slot is not one the bank views can describe.
func (server *RpcServer) unfoldedBlockHeader(ctx context.Context, slot uint64) (*replay.BlockReplay, error) {
	var result *replay.BlockReplay
	answered, err := server.readFinalizedTail(ctx, func(r *bankview.Read) error {
		result = nil
		view, _, ok := unfoldedSlot(r, slot)
		if !ok {
			return nil
		}
		// The parent is the durable bank or a later one, so it is retained.
		parent, _, ok := r.ViewAtSlot(view.ParentSlot)
		if !ok {
			return nil
		}
		found, err := r.AccountsAtSlot(ctx, []solana.PublicKey{sealevel.SysvarClockAddr}, slot, bankview.NoDataLimit)
		if err != nil {
			return err
		}
		result = &replay.BlockReplay{
			Slot: view.Slot, ParentSlot: view.ParentSlot, BlockHeight: view.BlockHeight,
			Blockhash: view.Blockhash, PreviousBlockhash: parent.Blockhash,
			BlockTime: clockTimeAtSlot(found[0], slot), SignaturesMissing: true, FromHistory: true,
		}
		return nil
	})
	if !answered {
		return nil, err
	}
	return result, nil
}

// readFinalizedTail runs fn in a read of the finalized bank, for answering
// from the unfolded tail. answered is false when the node has published no
// finalized bank or its state changed during every attempt: whatever fn left
// behind is then from a read that was not valid and must be dropped, and the
// caller asks account history instead.
func (server *RpcServer) readFinalizedTail(ctx context.Context, fn func(*bankview.Read) error) (answered bool, err error) {
	err = server.bankViews.Do(ctx, bankview.Finalized, 0, fn)
	if errors.Is(err, bankview.ErrNotReady) || errors.Is(err, bankview.ErrInconsistent) {
		return false, nil
	}
	return err == nil, err
}

// clockTimeAtSlot is the block time in a Clock account written at slot, nil
// when the account is not that slot's clock.
func clockTimeAtSlot(acct *accounts.Account, slot uint64) *int64 {
	if acct == nil {
		return nil
	}
	var clock sealevel.SysvarClock
	if clock.UnmarshalWithDecoder(bin.NewBinDecoder(acct.Data)) != nil || clock.Slot != slot {
		return nil
	}
	return &clock.UnixTimestamp
}
