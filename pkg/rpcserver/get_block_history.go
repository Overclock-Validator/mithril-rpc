package rpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"github.com/Overclock-Validator/mithril/pkg/blockhistory"
	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/Overclock-Validator/mithril/pkg/transactionhistory"
	"github.com/filecoin-project/go-jsonrpc"
	"github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
)

type GetBlockResp struct {
	BlockHeight       uint64                       `json:"blockHeight"`
	BlockTime         *int64                       `json:"blockTime"`
	Blockhash         string                       `json:"blockhash"`
	PreviousBlockhash string                       `json:"previousBlockhash"`
	ParentSlot        uint64                       `json:"parentSlot"`
	Rewards           []blockRewardResponse        `json:"rewards,omitzero"`
	Transactions      []historyTransactionResponse `json:"transactions,omitzero"`
	Signatures        []string                     `json:"signatures,omitzero"`
}

type blockRewardResponse struct {
	rpc.BlockReward
	Commission *uint8 `json:"commission"`
}

func (rpcServer *RpcServer) MinimumLedgerSlot(ctx context.Context, p jsonrpc.RawParams) (uint64, error) {
	rpcServer.historyRecoveryMu.RLock()
	defer rpcServer.historyRecoveryMu.RUnlock()
	if rpcServer.historyRecoveryPending {
		return 0, errors.New("RPC history is unavailable during account recovery")
	}
	if err := requireNoParams(p, "minimumLedgerSlot"); err != nil {
		return 0, err
	}
	if lister := rpcServer.replayedBlockLister(); lister != nil {
		return firstReplayedBlock(ctx, lister)
	}
	if rpcServer.blockHistory == nil {
		return 0, errors.New("node has no retained block history")
	}
	return rpcServer.blockHistory.MinimumLedgerSlot()
}

func (rpcServer *RpcServer) GetFirstAvailableBlock(ctx context.Context, p jsonrpc.RawParams) (uint64, error) {
	rpcServer.historyRecoveryMu.RLock()
	defer rpcServer.historyRecoveryMu.RUnlock()
	if rpcServer.historyRecoveryPending {
		return 0, errors.New("RPC history is unavailable during account recovery")
	}
	if err := requireNoParams(p, "getFirstAvailableBlock"); err != nil {
		return 0, err
	}
	if lister := rpcServer.replayedBlockLister(); lister != nil {
		return firstReplayedBlock(ctx, lister)
	}
	if rpcServer.blockHistory == nil {
		return 0, errors.New("node has no retained block history")
	}
	return rpcServer.blockHistory.FirstAvailableBlock()
}

func (rpcServer *RpcServer) GetBlock(ctx context.Context, p jsonrpc.RawParams) (GetBlockResp, error) {
	params, err := jsonrpc.DecodeParams[[]json.RawMessage](p)
	if err != nil {
		return GetBlockResp{}, &InvalidParamsError{Message: fmt.Sprintf("decoding params: %v", err)}
	}
	if len(params) < 1 || len(params) > 2 {
		return GetBlockResp{}, &InvalidParamsError{Message: "getBlock requires a slot and optional config"}
	}
	var slot *uint64
	if err := json.Unmarshal(params[0], &slot); err != nil || slot == nil {
		return GetBlockResp{}, &InvalidParamsError{Message: "invalid slot"}
	}
	config, err := validateBlockConfig(params)
	if err != nil {
		return GetBlockResp{}, err
	}
	if rpcServer.transactionReplayer != nil && rpcServer.transactionHistory == nil && (config.details != "none" || rpcServer.blockHistory == nil) {
		return rpcServer.replayedBlock(ctx, *slot, config)
	}
	if config.details != "none" {
		if rpcServer.transactionHistory == nil {
			return GetBlockResp{}, &InvalidParamsError{Message: fmt.Sprintf("getBlock transactionDetails: %s is not supported because transactions are not retained", config.details)}
		}
		if config.details != "full" {
			return GetBlockResp{}, &InvalidParamsError{Message: "transaction history supports full and none transactionDetails"}
		}
		// Recorded blocks then hold only watched transactions, and must not
		// be presented as whole blocks.
		if rpcServer.historyWatched.Load() != 0 {
			return GetBlockResp{}, &InvalidParamsError{Message: "getBlock transactionDetails: full is not supported because this node records only transactions naming a watched address; use transactionDetails none or getTransaction"}
		}
		if config.encoding != "json" && config.encoding != "base64" {
			return GetBlockResp{}, &InvalidParamsError{Message: "transaction history supports json and base64 encoding"}
		}
		if err := acquireHistoryResponse(ctx); err != nil {
			return GetBlockResp{}, err
		}
		record, block, err := rpcServer.readTransactionHistoryBlock(ctx, *slot)
		if err != nil {
			return GetBlockResp{}, blockHistoryRPCError(*slot, err)
		}
		response := blockHistoryResponse(record, config.rewards)
		response.Transactions = make([]historyTransactionResponse, len(block.Records))
		for i, record := range block.Records {
			if err := ctx.Err(); err != nil {
				return GetBlockResp{}, err
			}
			response.Transactions[i], err = encodeHistoryTransaction(record, config.encoding, config.maxVersion)
			if err != nil {
				return GetBlockResp{}, blockHistoryRPCError(*slot, err)
			}
		}
		return response, nil
	}
	rpcServer.historyRecoveryMu.RLock()
	defer rpcServer.historyRecoveryMu.RUnlock()
	if rpcServer.historyRecoveryPending {
		return GetBlockResp{}, errors.New("RPC history is unavailable during account recovery")
	}
	if rpcServer.blockHistory == nil {
		return GetBlockResp{}, errors.New("node has no retained block history")
	}
	record, err := rpcServer.blockHistory.Get(*slot)
	if err != nil {
		return GetBlockResp{}, blockHistoryRPCError(*slot, err)
	}
	return blockHistoryResponse(record, config.rewards), nil
}

func blockHistoryRPCError(slot uint64, err error) error {
	if errors.Is(err, blockhistory.ErrSlotSkipped) {
		return &SlotSkippedError{Slot: slot}
	}
	if errors.Is(err, blockhistory.ErrNotAvailable) || errors.Is(err, transactionhistory.ErrUnavailable) {
		return &BlockNotAvailableError{Slot: slot}
	}
	return err
}

func blockHistoryResponse(record blockhistory.Record, showRewards bool) GetBlockResp {
	response := GetBlockResp{
		BlockHeight:       record.BlockHeight,
		BlockTime:         record.BlockTime,
		Blockhash:         record.Blockhash,
		PreviousBlockhash: record.PreviousBlockhash,
		ParentSlot:        record.ParentSlot,
	}
	if showRewards {
		response.Rewards = make([]blockRewardResponse, len(record.Rewards))
		for i, reward := range record.Rewards {
			response.Rewards[i] = blockRewardResponse{BlockReward: reward, Commission: reward.Commission}
		}
	}
	return response
}

func requireNoParams(p jsonrpc.RawParams, method string) error {
	if len(p) == 0 {
		return nil
	}
	params, err := jsonrpc.DecodeParams[[]interface{}](p)
	if err != nil {
		return &InvalidParamsError{Message: fmt.Sprintf("decoding params: %v", err)}
	}
	if len(params) != 0 {
		return &InvalidParamsError{Message: method + " does not accept parameters"}
	}
	return nil
}

type blockHistoryConfig struct {
	encoding   string
	details    string
	rewards    bool
	maxVersion *uint8
}

func validateBlockConfig(params []json.RawMessage) (blockHistoryConfig, error) {
	var config struct {
		Encoding                       *string `json:"encoding"`
		TransactionDetails             *string `json:"transactionDetails"`
		Rewards                        *bool   `json:"rewards"`
		Commitment                     *string `json:"commitment"`
		MaxSupportedTransactionVersion *uint8  `json:"maxSupportedTransactionVersion"`
	}
	if len(params) == 2 {
		if err := json.Unmarshal(params[1], &config); err != nil {
			var fieldError *json.UnmarshalTypeError
			if errors.As(err, &fieldError) && fieldError.Field != "" {
				return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid " + fieldError.Field}
			}
			// The legacy config form is an encoding string.
			var encoding string
			if err := json.Unmarshal(params[1], &encoding); err != nil {
				return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid getBlock config"}
			}
			config.Encoding = &encoding
		}
	}
	if config.Commitment != nil {
		if value := *config.Commitment; value != "confirmed" && value != "finalized" {
			return blockHistoryConfig{}, &InvalidParamsError{Message: "getBlock requires confirmed or finalized commitment"}
		}
	}
	encoding := "json"
	if config.Encoding != nil {
		encoding = *config.Encoding
	}
	switch encoding {
	case "binary", "base58", "base64", "json", "jsonParsed":
	default:
		return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid encoding"}
	}
	if (encoding == "binary" || encoding == "base58") && config.MaxSupportedTransactionVersion != nil && *config.MaxSupportedTransactionVersion >= 1 {
		return blockHistoryConfig{}, &InvalidParamsError{Message: "base58 encoding is not supported with maxSupportedTransactionVersion >= 1"}
	}
	details := "full"
	if config.TransactionDetails != nil {
		details = *config.TransactionDetails
	}
	switch details {
	case "full", "none", "signatures", "accounts":
	default:
		return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid transactionDetails"}
	}
	showRewards := true
	if config.Rewards != nil {
		showRewards = *config.Rewards
	}
	return blockHistoryConfig{encoding: encoding, details: details, rewards: showRewards, maxVersion: config.MaxSupportedTransactionVersion}, nil
}

// replayedBlock answers getBlock for a folded block by reading it from the
// node's spooled shreds and, when results or rewards are asked for,
// executing it again (replay.CheckpointQuerier).
func (rpcServer *RpcServer) replayedBlock(ctx context.Context, slot uint64, config blockHistoryConfig) (GetBlockResp, error) {
	switch config.details {
	case "full":
		if config.encoding != "json" && config.encoding != "base64" {
			return GetBlockResp{}, &InvalidParamsError{Message: "replayed blocks support json and base64 encoding"}
		}
	case "none", "signatures", "accounts":
	default:
		return GetBlockResp{}, &InvalidParamsError{Message: "replayed blocks support full, accounts, signatures and none transactionDetails"}
	}
	// A header alone is a few hundred bytes read from account history: it
	// takes no response permit, which bounds the large answers.
	headerOnly := config.details == "none" && !config.rewards
	execute := config.details == "full" || config.details == "accounts" || config.rewards
	var block *replay.BlockReplay
	var err error
	if headerOnly {
		// A finalized block not folded yet is still held by the bank views.
		if block, err = rpcServer.unfoldedBlockHeader(ctx, slot); err != nil {
			return GetBlockResp{}, err
		}
	} else {
		if err := acquireHistoryResponse(ctx); err != nil {
			return GetBlockResp{}, err
		}
		// A finalized block not folded yet: its signatures from the shreds
		// the node still holds, or the whole block executed again on the
		// bank the views retain.
		if block, err = rpcServer.tailReplayedBlock(ctx, slot, execute); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return GetBlockResp{}, ctxErr
			}
			return GetBlockResp{}, replayUnavailable(err)
		}
	}
	if block == nil {
		// Rewards and results come only from executing the block.
		read := rpcServer.transactionReplayer.BlockHeader
		switch {
		case execute:
			read = rpcServer.transactionReplayer.ReplayBlock
		case headerOnly:
			read = rpcServer.transactionReplayer.BlockHeaderOnly
		}
		if block, err = read(ctx, slot); err != nil {
			return GetBlockResp{}, replayedBlockRPCError(ctx, slot, err)
		}
	}
	response := GetBlockResp{
		BlockHeight:       block.BlockHeight,
		BlockTime:         block.BlockTime,
		Blockhash:         solana.Hash(block.Blockhash).String(),
		PreviousBlockhash: solana.Hash(block.PreviousBlockhash).String(),
		ParentSlot:        block.ParentSlot,
	}
	if config.rewards {
		response.Rewards = make([]blockRewardResponse, len(block.Rewards))
		for i, reward := range block.Rewards {
			response.Rewards[i] = blockRewardResponse{BlockReward: reward, Commission: reward.Commission}
		}
	}
	switch config.details {
	case "signatures":
		if block.SignaturesMissing {
			// The header is in account history; the signatures were in
			// shreds this node no longer holds.
			return GetBlockResp{}, &BlockNotAvailableError{Slot: slot}
		}
		response.Signatures = make([]string, len(block.Signatures))
		for i, signature := range block.Signatures {
			response.Signatures[i] = signature.String()
		}
	case "full", "accounts":
		response.Transactions = make([]historyTransactionResponse, len(block.Records))
		for i, record := range block.Records {
			if err := ctx.Err(); err != nil {
				return GetBlockResp{}, err
			}
			encoding := config.encoding
			if config.details == "accounts" {
				encoding = "json"
			}
			response.Transactions[i], err = encodeHistoryTransaction(record, encoding, config.maxVersion)
			if err != nil {
				return GetBlockResp{}, err
			}
			var logs []string
			if i < len(block.Logs) {
				logs = block.Logs[i]
			}
			finishReplayedTransaction(&response.Transactions[i], logs)
			if config.details == "accounts" {
				transactionAccountsOnly(&response.Transactions[i], config.rewards)
			}
		}
	}
	return response, nil
}

// replayedBlockRPCError names a skipped slot and a block the node cannot
// replay (not folded yet, older than its folds, or its shreds gone) as the
// standard errors; anything else stays an error of its own.
func replayedBlockRPCError(ctx context.Context, slot uint64, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	switch {
	case errors.Is(err, replay.ErrNoBlockAtSlot):
		return &SlotSkippedError{Slot: slot}
	case errors.Is(err, replay.ErrSlotNotCheckpointed), errors.Is(err, fs.ErrNotExist):
		return &BlockNotAvailableError{Slot: slot}
	}
	return fmt.Errorf("replay block %d: %w", slot, err)
}
