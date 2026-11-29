package rpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/blockhistory"
	"github.com/Overclock-Validator/mithril/pkg/mlog"
	"github.com/Overclock-Validator/mithril/pkg/replay"
	"github.com/Overclock-Validator/mithril/pkg/transactionhistory"
	"github.com/filecoin-project/go-jsonrpc"
	"github.com/gagliardetto/solana-go"
)

// GetTransactionResp uses the same retained transaction and metadata as GetBlock.
type GetTransactionResp struct {
	historyTransactionResponse
	Slot      uint64 `json:"slot"`
	BlockTime *int64 `json:"blockTime"`
}

func (server *RpcServer) GetTransaction(ctx context.Context, p jsonrpc.RawParams) (*GetTransactionResp, error) {
	params, err := jsonrpc.DecodeParams[[]json.RawMessage](p)
	if err != nil || len(params) < 1 || len(params) > 2 {
		return nil, &InvalidParamsError{Message: "getTransaction requires a signature and optional config"}
	}
	var encodedSignature string
	if err := json.Unmarshal(params[0], &encodedSignature); err != nil || len(encodedSignature) > 88 {
		return nil, &InvalidParamsError{Message: "invalid transaction signature"}
	}
	signature, err := solana.SignatureFromBase58(encodedSignature)
	if err != nil {
		return nil, &InvalidParamsError{Message: "invalid transaction signature"}
	}
	config, err := decodeTransactionHistoryConfig(params)
	if err != nil {
		return nil, err
	}
	if server.transactionHistory == nil && server.transactionReplayer == nil {
		return nil, &transactionHistoryNotAvailableError{}
	}
	if err := acquireHistoryResponse(ctx); err != nil {
		return nil, err
	}
	if server.transactionHistory == nil {
		return server.replayedTransaction(ctx, signature, config)
	}
	summary, record, found, err := server.readTransactionHistoryTransaction(ctx, signature)
	if err != nil || !found {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	transaction, err := encodeHistoryTransaction(record, config.encoding, config.maxVersion)
	if err != nil {
		return nil, err
	}
	return &GetTransactionResp{historyTransactionResponse: transaction, Slot: summary.Slot, BlockTime: summary.BlockTime}, nil
}

// TransactionReplayer answers for a past transaction by executing it again
// on the state before its block (replay.CheckpointQuerier). A nil result with
// a nil error means no folded block holds the transaction.
type TransactionReplayer interface {
	FindTransaction(ctx context.Context, signature solana.Signature) (*replay.TransactionReplay, error)
	// FindStatus is the same lookup for the outcome alone.
	FindStatus(ctx context.Context, signature solana.Signature) (*replay.TransactionStatus, error)
	// ReplayBlock executes the folded block at a slot again; BlockHeader
	// describes it without executing it where it can.
	ReplayBlock(ctx context.Context, slot uint64) (*replay.BlockReplay, error)
	BlockHeader(ctx context.Context, slot uint64) (*replay.BlockReplay, error)
	// BlockHeaderOnly is BlockHeader without the signatures, which are all
	// that needs the block's shreds.
	BlockHeaderOnly(ctx context.Context, slot uint64) (*replay.BlockReplay, error)
	// BankAt rebuilds the bank after the folded block at a slot, for
	// simulating on past state.
	BankAt(ctx context.Context, slot uint64) (*replay.HistoryBank, error)
	// BlockDependencies lists a folded block's transactions and what each
	// changed, without executing; ReplayBlockTransaction executes one of them
	// with the earlier ones it depends on.
	// The same answers for a finalized block that is not folded yet, which
	// the bank views describe (unfolded_history.go).
	// AcquireTurn waits for an execution turn; ReplayTailBlock and
	// ReplayTailTransaction are called with one held.
	AcquireTurn(ctx context.Context) (release func(), err error)
	ReplayTailBlock(ctx context.Context, block *replay.TailBlock) (*replay.BlockReplay, error)
	TailBlockSignatures(block *replay.TailBlock) ([]solana.Signature, error)
	ReplayTailTransaction(ctx context.Context, block *replay.TailBlock, signature solana.Signature) (*replay.TransactionReplay, error)
	TailStatus(ctx context.Context, block *replay.TailBlock, signature solana.Signature) (*replay.TransactionStatus, error)
	BlockDependencies(ctx context.Context, slot uint64) (*replay.BlockDependencies, error)
	ReplayBlockTransaction(ctx context.Context, slot uint64, index int, maxData int) (*replay.TransactionReplay, error)
}

// InitTransactionReplayer makes getTransaction answer by replay when the node
// stores no transaction history. Set before the HTTP server starts. It covers
// folded blocks whose shreds the node still holds.
func (server *RpcServer) InitTransactionReplayer(replayer TransactionReplayer) {
	server.transactionReplayer = replayer
	if replayer != nil && server.transactionHistoryResponses == nil {
		server.transactionHistoryResponses = make(chan struct{}, replayedResponsePermits)
		server.historyResponseWait = replayedResponseWait
	}
}

// Answers made by replay hold a response permit from before the replay until
// the answer is written. Replays run one at a time, so a permit is mostly
// spent waiting for that turn: with two permits and no queue, a third caller
// was refused while the first block was still being replayed. The permits
// bound the answers held in memory at once (a whole block is a few MiB of
// JSON), not the work, so there are more of them, and a call that finds them
// all taken waits briefly before it is refused.
const (
	replayedResponsePermits = 16
	replayedResponseWait    = 250 * time.Millisecond
)

func (server *RpcServer) replayedTransaction(ctx context.Context, signature solana.Signature, config blockHistoryConfig) (*GetTransactionResp, error) {
	// The unfolded tail first, then account history: a block that is folded
	// between the two lookups is then found by the second. The other order
	// could miss it in both.
	result, err := server.tailTransaction(ctx, signature)
	if err == nil && result == nil {
		result, err = server.transactionReplayer.FindTransaction(ctx, signature)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		// Not a "not found": the index is incomplete, a candidate block
		// could not be read, or the replay could not start.
		return nil, replayUnavailable(err)
	}
	if result == nil {
		return nil, nil
	}
	if result.RecordErr != nil {
		return nil, replayUnavailable(result.RecordErr)
	}
	transaction, err := encodeHistoryTransaction(result.Record, config.encoding, config.maxVersion)
	if err != nil {
		return nil, err
	}
	finishReplayedTransaction(&transaction, result.LogMessages)
	return &GetTransactionResp{historyTransactionResponse: transaction, Slot: result.Slot, BlockTime: result.BlockTime}, nil
}

func decodeTransactionHistoryConfig(params []json.RawMessage) (blockHistoryConfig, error) {
	var config struct {
		Encoding                       *string `json:"encoding"`
		Commitment                     *string `json:"commitment"`
		MaxSupportedTransactionVersion *uint8  `json:"maxSupportedTransactionVersion"`
	}
	if len(params) == 2 {
		if err := json.Unmarshal(params[1], &config); err != nil {
			var fieldError *json.UnmarshalTypeError
			if errors.As(err, &fieldError) && fieldError.Field != "" {
				return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid " + fieldError.Field}
			}
			var encoding string
			if err := json.Unmarshal(params[1], &encoding); err != nil {
				return blockHistoryConfig{}, &InvalidParamsError{Message: "invalid getTransaction config"}
			}
			config.Encoding = &encoding
		}
	}
	if config.Commitment != nil && *config.Commitment != "confirmed" && *config.Commitment != "finalized" {
		return blockHistoryConfig{}, &InvalidParamsError{Message: "getTransaction requires confirmed or finalized commitment"}
	}
	encoding := "json"
	if config.Encoding != nil {
		encoding = *config.Encoding
	}
	if encoding != "json" && encoding != "base64" {
		return blockHistoryConfig{}, &InvalidParamsError{Message: "transaction history supports json and base64 encoding"}
	}
	return blockHistoryConfig{encoding: encoding, maxVersion: config.MaxSupportedTransactionVersion}, nil
}

// readTransactionHistoryTransaction selects a unique canonical candidate. An
// orphan is not a match. SignatureRefs checks every indexed receipt, so damage
// to any candidate fails the query instead of returning a partial lookup.
func (server *RpcServer) readTransactionHistoryTransaction(ctx context.Context, signature solana.Signature) (summary blockhistory.Record, record transactionhistory.Record, found bool, err error) {
	for attempt := 0; ; attempt++ {
		summary, record, found, err = server.readTransactionHistoryTransactionOnce(ctx, signature)
		if err != errHistoryViewChanged {
			return summary, record, found, err
		}
		if attempt == 1 {
			return blockhistory.Record{}, transactionhistory.Record{}, false, transactionhistory.ErrUnavailable
		}
		if err = waitForRootedPublication(ctx); err != nil {
			return blockhistory.Record{}, transactionhistory.Record{}, false, err
		}
	}
}

func (server *RpcServer) readTransactionHistoryTransactionOnce(ctx context.Context, signature solana.Signature) (summary blockhistory.Record, record transactionhistory.Record, found bool, err error) {
	snapshot, release, err := server.acquireTransactionHistory(ctx)
	if err != nil {
		return summary, record, false, err
	}
	defer func() {
		if releaseErr := release(); releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}()
	refs, err := snapshot.SignatureRefs(signature)
	if err != nil {
		return summary, record, false, err
	}
	var selected *transactionhistory.Ref
	server.historyRecoveryMu.RLock()
	if server.acctsDb == nil {
		server.historyRecoveryMu.RUnlock()
		return summary, record, false, transactionhistory.ErrUnavailable
	}
	version, _ := server.acctsDb.CommittedAccountVersion()
	stamp := historyReadStamp{bank: server.rootedBank.Load(), version: version, durable: server.acctsDb.DurableThrough()}
	if stamp.bank == nil || !server.historyStampValid(stamp) {
		server.historyRecoveryMu.RUnlock()
		return summary, record, false, transactionhistory.ErrUnavailable
	}
	summary, selected, err = server.selectTransactionHistoryRef(refs)
	if err == nil && !server.historyStampValid(stamp) {
		err = server.historyReadChange(stamp)
	}
	server.historyRecoveryMu.RUnlock()
	if err != nil {
		return summary, record, false, err
	}
	if selected == nil {
		return summary, record, false, nil
	}
	verified, err := server.selectTransactionHistoryBlock(snapshot, selected.Block)
	if err != nil {
		return summary, record, false, err
	}
	server.historyRecoveryMu.RLock()
	var latest *transactionhistory.Ref
	summary, latest, err = server.selectTransactionHistoryRef(refs)
	if err == nil {
		if latest == nil || *latest != *selected || summary.ParentSlot != verified.ParentSlot || summary.PreviousBlockhash != verified.PreviousBlockhash {
			err = transactionhistory.ErrUnavailable
		} else if !server.historyStampValid(stamp) {
			err = server.historyReadChange(stamp)
		}
	}
	server.historyRecoveryMu.RUnlock()
	if err != nil {
		return summary, record, false, err
	}
	record, err = snapshot.Transaction(*selected)
	return summary, record, err == nil, err
}

// The caller holds the recovery gate. Selection reads only in-memory summaries;
// completion, bankhash and payload reads happen outside the gate.
func (server *RpcServer) selectTransactionHistoryRef(refs []transactionhistory.Ref) (blockhistory.Record, *transactionhistory.Ref, error) {
	if server.historyRecoveryPending || server.blockHistory == nil || server.acctsDb == nil {
		return blockhistory.Record{}, nil, transactionhistory.ErrUnavailable
	}
	bank := server.rootedBank.Load()
	version, stable := server.acctsDb.CommittedAccountVersion()
	stamp := historyReadStamp{bank: bank, version: version, durable: server.acctsDb.DurableThrough()}
	if bank == nil || !stable || !server.historyStampValid(stamp) {
		return blockhistory.Record{}, nil, transactionhistory.ErrUnavailable
	}
	var result blockhistory.Record
	var selected *transactionhistory.Ref
	for _, ref := range refs {
		if ref.Block.Slot > bank.Slot || ref.Block.Slot > server.acctsDb.DurableThrough() {
			continue
		}
		summary, err := server.blockHistory.Get(ref.Block.Slot)
		if errors.Is(err, blockhistory.ErrNotAvailable) || errors.Is(err, blockhistory.ErrSlotSkipped) {
			continue
		}
		if err != nil {
			return blockhistory.Record{}, nil, err
		}
		hash, err := solana.HashFromBase58(summary.Blockhash)
		if err != nil {
			return blockhistory.Record{}, nil, transactionhistory.ErrUnavailable
		}
		if [32]byte(hash) != ref.Block.Blockhash {
			continue
		}
		if selected != nil {
			return blockhistory.Record{}, nil, fmt.Errorf("multiple canonical transaction records: %w", transactionhistory.ErrUnavailable)
		}
		result, selected = summary, &ref
	}
	if !server.historyStampValid(stamp) {
		return blockhistory.Record{}, nil, server.historyReadChange(stamp)
	}
	return result, selected, nil
}

// replayUnavailable is the answer to a caller when a replayed lookup could
// not be served: the standard "history not available" error. The cause, which
// can name files on this node, goes to the log only.
func replayUnavailable(cause error) error {
	mlog.Log.FileOnlyf("rpc: replayed lookup unavailable: %v", cause)
	return &transactionHistoryNotAvailableError{}
}

type transactionHistoryNotAvailableError struct{}

func (*transactionHistoryNotAvailableError) Error() string {
	return "Transaction history is not available from this node"
}

func (e *transactionHistoryNotAvailableError) ToJSONRPCError() (jsonrpc.JSONRPCError, error) {
	return jsonrpc.JSONRPCError{Code: -32011, Message: e.Error()}, nil
}

func (*transactionHistoryNotAvailableError) FromJSONRPCError(rpcErr jsonrpc.JSONRPCError) error {
	if rpcErr.Code != -32011 {
		return fmt.Errorf("unexpected code %d for unavailable transaction history", rpcErr.Code)
	}
	return nil
}

// finishReplayedTransaction completes the response form of a transaction
// that was executed again, where it differs from a stored record's: the
// replay has the logs the record leaves out; a transaction carries no
// rewards of its own, which ledger answers give as an empty list; and a
// token balance of zero has a null uiAmount there, since the ledger's stored
// form does not tell a zero from an absent one.
func finishReplayedTransaction(transaction *historyTransactionResponse, logs []string) {
	if logs != nil {
		transaction.Meta.LogMessages = logs
	}
	if transaction.Meta.Rewards == nil {
		transaction.Meta.Rewards = []json.RawMessage{}
	}
	for _, balances := range [][]TokenBalancePayload{transaction.Meta.PreTokenBalances, transaction.Meta.PostTokenBalances} {
		for i := range balances {
			if amount := balances[i].UiTokenAmount.UiAmount; amount != nil && *amount == 0 {
				balances[i].UiTokenAmount.UiAmount = nil
			}
		}
	}
}
