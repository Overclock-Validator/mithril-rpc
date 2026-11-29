package replay

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"os"

	"github.com/Overclock-Validator/mithril/pkg/accounts"
	"github.com/Overclock-Validator/mithril/pkg/features"
	"github.com/Overclock-Validator/mithril/pkg/history"
	"github.com/Overclock-Validator/mithril/pkg/mlog"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	"github.com/Overclock-Validator/mithril/pkg/state"
	bin "github.com/gagliardetto/binary"
	"github.com/gagliardetto/solana-go"
	"github.com/mr-tron/base58"
)

// The bank of a folded slot was first rebuilt by writing history's records
// into a resume record (hashes as base58 text) and restoring the bank from
// that record with the code a restart uses. bankFromHistory now builds it
// directly, which is faster and is a second implementation of the same
// thing. The record path is kept here as the reference: with
// MITHRIL_HISTORY_BANK_CHECK=1 every bank built from history is built both
// ways and compared, and a query whose banks differ is not answered from
// history.
var historyBankCheck = os.Getenv("MITHRIL_HISTORY_BANK_CHECK") == "1"

// historyResumeRecord rebuilds the record a replay starts from at the folded
// block parent, from history's bank records and the sysvar accounts as of
// that block.
func historyResumeRecord(h *historyAccounts, parent history.SlotBank, epoch uint64, clock, slotHashesAccount *accounts.Account) (*state.ResumeContext, error) {
	chunk, err := h.store.ChunkBankAtOrBefore(parent.Slot)
	if err != nil {
		return nil, fmt.Errorf("%w: no chunk bank record at or before slot %d: %v", errHistoryCannotAnswer, parent.Slot, err)
	}
	// The blockhash queue as of the chunk's last block, then one entry for
	// every folded block after it up to parent, found through Parent links.
	var later []history.SlotBank
	for at := parent; at.Slot > chunk.Slot; {
		later = append(later, at)
		if at.Parent == 0 || at.Parent >= at.Slot {
			return nil, fmt.Errorf("%w: bank record of slot %d names no parent", errHistoryCannotAnswer, at.Slot)
		}
		if at.Parent <= chunk.Slot {
			if at.Parent != chunk.Slot {
				return nil, fmt.Errorf("%w: bank records skip the chunk boundary %d", errHistoryCannotAnswer, chunk.Slot)
			}
			break
		}
		if at, err = h.store.BankAt(at.Parent); err != nil {
			return nil, fmt.Errorf("%w: bank record before slot %d: %v", errHistoryCannotAnswer, later[len(later)-1].Slot, err)
		}
	}
	queue, evicted := blockhashQueueAfter(chunk, later)
	if len(queue) == 0 {
		return nil, fmt.Errorf("%w: no recent blockhashes at slot %d", errHistoryCannotAnswer, parent.Slot)
	}

	if clock == nil || slotHashesAccount == nil {
		return nil, fmt.Errorf("%w: clock or slot hashes sysvar absent at slot %d", errHistoryCannotAnswer, parent.Slot)
	}
	var slotHashes sealevel.SysvarSlotHashes
	if err := slotHashes.UnmarshalWithDecoder(bin.NewBinDecoder(slotHashesAccount.Data)); err != nil {
		return nil, fmt.Errorf("decode slot hashes at slot %d: %w", parent.Slot, err)
	}

	record := &state.ResumeContext{
		Slot:        parent.Slot,
		Bankhash:    base58.Encode(parent.Bankhash[:]),
		BlockHeight: parent.BlockHeight,
		Epoch:       epoch,
		// A cone replay computes no bank hash, so the running account hash,
		// which history keeps only per chunk, is left empty.
		AcctsLtHash:          base64.StdEncoding.EncodeToString(make([]byte, 2048)),
		LamportsPerSignature: parent.LamportsPerSignature,
		PrevLamportsPerSig:   parent.PrevLamportsPerSignature,
		NumSignatures:        parent.NumSignatures,
		EvictedBlockhash:     base58.Encode(evicted[:]),
		Blockhash:            base58.Encode(parent.Blockhash[:]),
		Clock:                base64.StdEncoding.EncodeToString(clock.Data),
	}
	for _, entry := range queue {
		record.RecentBlockhashes = append(record.RecentBlockhashes, state.BlockhashEntry{Blockhash: base58.Encode(entry.Blockhash[:]), LamportsPerSignature: entry.LamportsPerSignature})
	}
	for _, entry := range slotHashes {
		record.SlotHashes = append(record.SlotHashes, state.SlotHashEntry{Slot: entry.Slot, Hash: base58.Encode(entry.Hash[:])})
	}
	return record, nil
}

// bankFromHistoryByRecord is the reference for bankFromHistory: the same
// bank, restored from a resume record. bankKeys and bankAccounts are the
// sysvar accounts as of at, already read.
func (q *CheckpointQuerier) bankFromHistoryByRecord(ctx context.Context, source *historyAccounts, at history.SlotBank, schedule *sealevel.SysvarEpochSchedule, bankKeys []solana.PublicKey, bankAccounts []*accounts.Account) (*CheckpointReplay, error) {
	tail := &checkpointTail{overlay: accounts.NewWorkingSet(), preloaded: map[solana.PublicKey]*accounts.Account{},
		load: func(ctx context.Context, keys []solana.PublicKey) ([]*accounts.Account, error) {
			return source.at(ctx, at.Slot, keys)
		}}
	tail.preload(bankKeys, bankAccounts)
	var clockAccount, slotHashesAccount *accounts.Account
	for i, key := range bankKeys {
		switch key {
		case sealevel.SysvarClockAddr:
			clockAccount = bankAccounts[i]
		case sealevel.SysvarSlotHashesAddr:
			slotHashesAccount = bankAccounts[i]
		}
	}
	record, err := historyResumeRecord(source, at, schedule.GetEpoch(at.Slot), clockAccount, slotHashesAccount)
	if err != nil {
		return nil, err
	}
	// Every feature account as of the slot itself, not the epoch's shared
	// copy: the reference does not lean on the cache it checks.
	featureKeys := make([]solana.PublicKey, 0, len(features.AllFeatureGates))
	for _, gate := range features.AllFeatureGates {
		featureKeys = append(featureKeys, gate.Address)
	}
	featureAccounts, err := source.at(ctx, at.Slot, featureKeys)
	if err != nil {
		return nil, err
	}
	tail.preload(featureKeys, featureAccounts)
	return newCheckpointReplayFrom(ctx, q.DB, tail, q.Persisted, record, 1)
}

// checkHistoryBank compares a bank built directly with the reference. It
// returns what differs, or an empty string.
func (q *CheckpointQuerier) checkHistoryBank(ctx context.Context, direct *CheckpointReplay, source *historyAccounts, at history.SlotBank, schedule *sealevel.SysvarEpochSchedule, bankKeys []solana.PublicKey, bankAccounts []*accounts.Account) string {
	reference, err := q.bankFromHistoryByRecord(ctx, source, at, schedule, bankKeys, bankAccounts)
	difference := ""
	if err != nil {
		difference = "the record path failed: " + err.Error()
	} else {
		difference = bankDifference(direct, reference)
	}
	checked := q.bankChecks.Add(1)
	differed := q.bankCheckDiffered.Load()
	if difference != "" {
		differed = q.bankCheckDiffered.Add(1)
		mlog.Log.Errorf("history bank check: slot %d: %s", at.Slot, difference)
	}
	if checked%500 == 0 || difference != "" {
		mlog.Log.Infof("history bank check: %d banks compared, %d differ", checked, differed)
	}
	return difference
}

// bankDifference names the first thing in which two rebuilt banks differ.
func bankDifference(a, b *CheckpointReplay) string {
	x, y := a.bank, b.bank
	switch {
	case x.Slot != y.Slot:
		return fmt.Sprintf("slot %d and %d", x.Slot, y.Slot)
	case x.Bankhash != y.Bankhash:
		return "bank hash"
	case x.LastBlockhash != y.LastBlockhash:
		return "last blockhash"
	case x.BlockHeight != y.BlockHeight:
		return fmt.Sprintf("block height %d and %d", x.BlockHeight, y.BlockHeight)
	case x.LatestEvictedBlockhash != y.LatestEvictedBlockhash:
		return "latest evicted blockhash"
	case x.TotalEpochStake != y.TotalEpochStake:
		return fmt.Sprintf("total epoch stake %d and %d", x.TotalEpochStake, y.TotalEpochStake)
	case !maps.Equal(x.EpochStakes, y.EpochStakes):
		return fmt.Sprintf("epoch stakes (%d and %d vote accounts)", len(x.EpochStakes), len(y.EpochStakes))
	case (x.PrevFeeGovernor == nil) != (y.PrevFeeGovernor == nil) || (x.PrevFeeGovernor != nil && *x.PrevFeeGovernor != *y.PrevFeeGovernor):
		return fmt.Sprintf("fee governor %+v and %+v", x.PrevFeeGovernor, y.PrevFeeGovernor)
	case !x.Features.Equal(y.Features):
		return fmt.Sprintf("feature set (%d and %d active)", x.Features.Len(), y.Features.Len())
	}
	var differs string
	_ = sealevel.RangeBankSysvarAddresses(func(key solana.PublicKey) error {
		left, haveLeft := x.BankSysvars.CloneAccount(key)
		right, haveRight := y.BankSysvars.CloneAccount(key)
		if differs == "" && (haveLeft != haveRight || (haveLeft && (left.Lamports != right.Lamports || left.Owner != right.Owner || !bytes.Equal(left.Data, right.Data)))) {
			differs = "sysvar " + key.String()
		}
		return nil
	})
	switch {
	case differs != "":
		return differs
	case a.epoch != b.epoch || a.parent.Epoch != b.parent.Epoch:
		return fmt.Sprintf("epoch %d and %d", a.epoch, b.epoch)
	case a.blockHeight != b.blockHeight:
		return "replay block height"
	case a.parent.NumSignatures != b.parent.NumSignatures:
		return fmt.Sprintf("signature count %d and %d", a.parent.NumSignatures, b.parent.NumSignatures)
	case a.parent.Blockhash != b.parent.Blockhash || !bytes.Equal(a.parent.FinalBankhash, b.parent.FinalBankhash):
		return "parent hashes"
	}
	return ""
}
