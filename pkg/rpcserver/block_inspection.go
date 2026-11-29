package rpcserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/Overclock-Validator/mithril/pkg/transactionhistory"
	"github.com/filecoin-project/go-jsonrpc"
	"github.com/gagliardetto/solana-go"
)

// Two methods of this node's own, for looking inside a past block.
//
// getBlockDependencies [slot] lists the block's transactions with the
// accounts each declared and the accounts each really changed, from the
// node's stored record of the block. Nothing is executed.
//
// replayBlockTransaction [slot, index, config?] executes one transaction of
// the block, with the earlier ones it depends on, on the state before the
// block, and returns its result and the accounts it changed.
//
// Both need account history and answer for folded slots only.

// maxInspectedAccountData bounds the account data replayBlockTransaction
// returns per account.
const maxInspectedAccountData = 64 << 10

type BlockDependencyTxPayload struct {
	Signature    string          `json:"signature"`
	Recorded     bool            `json:"recorded"`
	Failed       bool            `json:"failed"`
	Err          json.RawMessage `json:"err"`
	ComputeUnits uint64          `json:"computeUnits"`
	Payer        int             `json:"payer"`
	Programs     []int           `json:"programs"`
	Writable     []int           `json:"writable"`
	Readonly     []int           `json:"readonly"`
	Changed      []int           `json:"changed"`
}

type BlockDependenciesResp struct {
	Slot         uint64                     `json:"slot"`
	ParentSlot   uint64                     `json:"parentSlot"`
	BlockHeight  uint64                     `json:"blockHeight"`
	Blockhash    string                     `json:"blockhash"`
	Keys         []string                   `json:"keys"`
	Transactions []BlockDependencyTxPayload `json:"transactions"`
}

type ReplayedAccountPayload struct {
	Pubkey     string    `json:"pubkey"`
	Lamports   uint64    `json:"lamports"`
	Owner      string    `json:"owner"`
	Executable bool      `json:"executable"`
	Space      int       `json:"space"`
	Data       *[]string `json:"data,omitempty"`
}

type ReplayBlockTransactionResp struct {
	historyTransactionResponse
	Slot      uint64 `json:"slot"`
	Index     int    `json:"index"`
	BlockTime *int64 `json:"blockTime"`
	// Cone lists the positions of the block's transactions that ran to
	// produce this answer, the target last.
	Cone              []int                    `json:"cone"`
	BlockTransactions int                      `json:"blockTransactions"`
	Accounts          []ReplayedAccountPayload `json:"accounts"`
}

func orEmpty(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

func inspectedSlot(raw json.RawMessage, method string) (uint64, error) {
	var slot uint64
	if err := json.Unmarshal(raw, &slot); err != nil {
		return 0, &InvalidParamsError{Message: method + " requires a slot"}
	}
	return slot, nil
}

func (server *RpcServer) GetBlockDependencies(ctx context.Context, p jsonrpc.RawParams) (*BlockDependenciesResp, error) {
	params, err := jsonrpc.DecodeParams[[]json.RawMessage](p)
	if err != nil || len(params) != 1 {
		return nil, &InvalidParamsError{Message: "getBlockDependencies requires a slot"}
	}
	slot, err := inspectedSlot(params[0], "getBlockDependencies")
	if err != nil {
		return nil, err
	}
	if server.transactionReplayer == nil {
		return nil, &transactionHistoryNotAvailableError{}
	}
	if err := acquireHistoryResponse(ctx); err != nil {
		return nil, err
	}
	block, err := server.transactionReplayer.BlockDependencies(ctx, slot)
	if err != nil {
		return nil, replayedBlockRPCError(ctx, slot, err)
	}
	resp := &BlockDependenciesResp{Slot: block.Slot, ParentSlot: block.ParentSlot, BlockHeight: block.BlockHeight,
		Blockhash: solana.Hash(block.Blockhash).String(), Keys: make([]string, len(block.Keys)),
		Transactions: make([]BlockDependencyTxPayload, len(block.Transactions))}
	for i, key := range block.Keys {
		resp.Keys[i] = key.String()
	}
	for i, tx := range block.Transactions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		payload := BlockDependencyTxPayload{Signature: tx.Signature.String(), Recorded: tx.Recorded, Failed: tx.Failed, Err: json.RawMessage("null"),
			ComputeUnits: tx.ComputeUnits, Payer: tx.Payer, Programs: orEmpty(tx.Programs), Writable: orEmpty(tx.Writable), Readonly: orEmpty(tx.Readonly), Changed: orEmpty(tx.Changed)}
		if tx.Error != nil {
			if encoded, err := json.Marshal(tx.Error); err == nil {
				payload.Err = encoded
			}
		}
		resp.Transactions[i] = payload
	}
	return resp, nil
}

func (server *RpcServer) ReplayBlockTransaction(ctx context.Context, p jsonrpc.RawParams) (*ReplayBlockTransactionResp, error) {
	params, err := jsonrpc.DecodeParams[[]json.RawMessage](p)
	if err != nil || len(params) < 2 || len(params) > 3 {
		return nil, &InvalidParamsError{Message: "replayBlockTransaction requires a slot, a transaction index and optional config"}
	}
	slot, err := inspectedSlot(params[0], "replayBlockTransaction")
	if err != nil {
		return nil, err
	}
	var index int
	if err := json.Unmarshal(params[1], &index); err != nil || index < 0 {
		return nil, &InvalidParamsError{Message: "replayBlockTransaction requires a transaction index of zero or more"}
	}
	var options struct {
		Encoding                       *string `json:"encoding"`
		MaxSupportedTransactionVersion *uint8  `json:"maxSupportedTransactionVersion"`
		AccountData                    bool    `json:"accountData"`
	}
	if len(params) == 3 {
		if err := json.Unmarshal(params[2], &options); err != nil {
			return nil, &InvalidParamsError{Message: "invalid replayBlockTransaction config"}
		}
	}
	encoding := "json"
	if options.Encoding != nil {
		encoding = *options.Encoding
	}
	if server.transactionReplayer == nil {
		return nil, &transactionHistoryNotAvailableError{}
	}
	if err := acquireHistoryResponse(ctx); err != nil {
		return nil, err
	}
	maxData := 0
	if options.AccountData {
		maxData = maxInspectedAccountData
	}
	result, err := server.transactionReplayer.ReplayBlockTransaction(ctx, slot, index, maxData)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if rpcErr := replayedBlockRPCError(ctx, slot, err); isBlockAvailabilityError(rpcErr) {
			return nil, rpcErr
		}
		return nil, fmt.Errorf("%w: %v", transactionhistory.ErrUnavailable, err)
	}
	if result.RecordErr != nil {
		return nil, fmt.Errorf("%w: %v", transactionhistory.ErrUnavailable, result.RecordErr)
	}
	transaction, err := encodeHistoryTransaction(result.Record, encoding, options.MaxSupportedTransactionVersion)
	if err != nil {
		return nil, err
	}
	if result.LogMessages != nil {
		transaction.Meta.LogMessages = result.LogMessages
	}
	resp := &ReplayBlockTransactionResp{historyTransactionResponse: transaction, Slot: result.Slot, Index: result.Index, BlockTime: result.BlockTime,
		Cone: orEmpty(result.Cone), BlockTransactions: result.BlockTransactions, Accounts: make([]ReplayedAccountPayload, len(result.PostAccounts))}
	for i, acct := range result.PostAccounts {
		payload := ReplayedAccountPayload{Pubkey: acct.Key.String(), Lamports: acct.Lamports, Owner: acct.Owner.String(), Executable: acct.Executable, Space: acct.Space}
		if acct.Data != nil {
			payload.Data = &[]string{base64.StdEncoding.EncodeToString(acct.Data), "base64"}
		}
		resp.Accounts[i] = payload
	}
	return resp, nil
}

func isBlockAvailabilityError(err error) bool {
	switch err.(type) {
	case *SlotSkippedError, *BlockNotAvailableError:
		return true
	}
	return false
}
