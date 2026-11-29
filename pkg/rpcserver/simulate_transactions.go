package rpcserver

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/metrics"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	"github.com/filecoin-project/go-jsonrpc"
	"github.com/gagliardetto/solana-go"
)

// simulateTransactions is this node's own method: simulateTransaction for a
// sequence. The transactions run in order on one starting state, each on the
// accounts the earlier ones left, and nothing is kept afterwards.
//
//	params: [ [<transaction>, ...], <config> ]
//
// The config is simulateTransaction's, slot, accountOverrides and frozenClock
// included, and applies to every transaction. The sequence stops at the first
// transaction that fails: its result is the last one, and failedIndex names
// it. With continueOnError the rest still run, as they would in a block: a
// failed transaction leaves only its fee charged (a nonce it advanced is not
// carried), and failedIndex names the first failure. There is no limit on the number of transactions; a request is bounded
// by its size, by simulateTransactionsTimeLimit, and by the account data one
// simulation may hold.
//
// Without slot, each transaction runs on the newest bank of the commitment at
// its turn, so the chain can advance under a long sequence; the earlier
// transactions' accounts still replace the bank's. With slot the starting
// state is fixed.
type SimulateTransactionsResp struct {
	Context SimulateTransactionRespContext `json:"context"`
	Value   SimulateTransactionsRespValue  `json:"value"`
}

type SimulateTransactionsRespValue struct {
	// Results holds one simulateTransaction result per transaction that ran.
	Results []SimulateTransactionRespValue `json:"results"`
	// FailedIndex is the position of the first transaction that failed, or
	// null.
	FailedIndex *int `json:"failedIndex"`
	// Stopped says why the sequence ended before its last transaction
	// without a failure, or null.
	Stopped *string `json:"stopped"`
}

// simulateTransactionsTimeLimit bounds one sequence. It holds one of the
// node's few simulation slots while it runs.
const simulateTransactionsTimeLimit = 10 * time.Second

func (rpcServer *RpcServer) SimulateTransactions(ctx context.Context, p jsonrpc.RawParams) (SimulateTransactionsResp, error) {
	metrics.GlobalSimulate.TotalCalls.Inc()
	params, err := jsonrpc.DecodeParams[[]json.RawMessage](p)
	if err != nil {
		return SimulateTransactionsResp{}, &InvalidParamsError{Message: fmt.Sprintf("decoding params: %v", err)}
	}
	var encoded []string
	if len(params) < 1 || len(params) > 2 || json.Unmarshal(params[0], &encoded) != nil || len(encoded) == 0 {
		return SimulateTransactionsResp{}, &InvalidParamsError{Message: "simulateTransactions requires a non-empty array of transaction strings as first parameter"}
	}
	conf, err := parseSimulateConfig(params)
	if err != nil {
		return SimulateTransactionsResp{}, err
	}
	if err := checkSimulateConfig(conf); err != nil {
		return SimulateTransactionsResp{}, err
	}
	// Every transaction is decoded before any runs: a malformed one late in
	// the list is a bad request, not a partial result.
	txs := make([]*solana.Transaction, len(encoded))
	for i, txStr := range encoded {
		tx, err := decodeSimulationTransaction(txStr, conf)
		if err != nil {
			if invalid, ok := err.(*InvalidParamsError); ok {
				return SimulateTransactionsResp{}, &InvalidParamsError{Message: fmt.Sprintf("transaction %d: %s", i, invalid.Message)}
			}
			return SimulateTransactionsResp{}, err
		}
		txs[i] = tx
	}
	release, err := rpcServer.acquireSimulation(ctx)
	if err != nil {
		return SimulateTransactionsResp{}, err
	}
	defer release()

	if conf.past != nil {
		// Every transaction runs on the same past slot: its bank is rebuilt
		// from account history once, not once per transaction.
		conf.past.keepBank = true
	}
	deadline := time.Now().Add(simulateTransactionsTimeLimit)
	carried := make(map[solana.PublicKey]accountOverride)
	out := SimulateTransactionsResp{Value: SimulateTransactionsRespValue{Results: make([]SimulateTransactionRespValue, 0, len(txs))}}
	for i, tx := range txs {
		if err := ctx.Err(); err != nil {
			return SimulateTransactionsResp{}, err
		}
		if i > 0 && time.Now().After(deadline) {
			reason := fmt.Sprintf("time limit of %s reached before transaction %d", simulateTransactionsTimeLimit, i)
			out.Value.Stopped = &reason
			break
		}
		one, left, err := rpcServer.simulateDecoded(ctx, tx, conf, carried)
		if err != nil {
			if invalid, ok := err.(*InvalidParamsError); ok {
				return SimulateTransactionsResp{}, &InvalidParamsError{Message: fmt.Sprintf("transaction %d: %s", i, invalid.Message)}
			}
			return SimulateTransactionsResp{}, err
		}
		out.Context = one.Context
		out.Value.Results = append(out.Value.Results, one.Value)
		if one.Value.Err != nil {
			if out.Value.FailedIndex == nil {
				failed := i
				out.Value.FailedIndex = &failed
			}
			if !conf.continueOnError {
				break
			}
		}
		for _, acct := range left {
			key := solana.PublicKey(acct.Key)
			if sealevel.IsBankSysvarAccount(key) {
				continue
			}
			lamports, owner, executable := acct.Lamports, solana.PublicKey(acct.Owner), acct.Executable
			carried[key] = accountOverride{lamports: &lamports, data: acct.Data, hasData: true, owner: &owner, executable: &executable, whole: true}
		}
	}
	return out, nil
}
