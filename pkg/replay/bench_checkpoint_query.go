package replay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/accountsdb"
	"github.com/Overclock-Validator/mithril/pkg/mlog"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	"github.com/Overclock-Validator/mithril/pkg/state"
	"github.com/Overclock-Validator/mithril/pkg/turbine"
	bin "github.com/gagliardetto/binary"
	"github.com/gagliardetto/solana-go"
)

// Bench only: MITHRIL_BENCH_CHECKPOINT_QUERY=<workers>:<pause ms>:<shred directory>
// asks, beside the node's own replay, for what a random transaction of a
// random already-folded slot did (CheckpointQuerier), one query at a time with
// the pause between them, and logs how long the answers took. Each answer is
// compared with what the node's replay recorded for that transaction (failed
// or not, compute consumed) when replay hints are on.
// MITHRIL_BENCH_CHECKPOINT_QUERY_NOHINTS=1 runs the queries without hints.
// With kept folds, MITHRIL_BENCH_CHECKPOINT_QUERY_WHOLE=1 executes each
// target's whole block instead of its cone, and
// MITHRIL_BENCH_CHECKPOINT_QUERY_CONECHECK=1 asks every cone answer again
// from the whole block (untimed) and compares the two in full.
func startBenchCheckpointQuery(ctx context.Context, db *accountsdb.AccountsDb, persisted *state.MithrilState) (wait func()) {
	spec := os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY")
	if spec == "" || db == nil || persisted == nil {
		return func() {}
	}
	parts := strings.SplitN(spec, ":", 3)
	var workers, pauseMs int
	var err1, err2 error
	if len(parts) == 3 {
		workers, err1 = strconv.Atoi(parts[0])
		pauseMs, err2 = strconv.Atoi(parts[1])
	}
	if len(parts) != 3 || err1 != nil || err2 != nil || workers < 1 || pauseMs < 0 || parts[2] == "" {
		mlog.Log.Infof("bench checkpoint query: want <workers>:<pause ms>:<shred directory>, got %q", spec)
		return func() {}
	}
	shredDir := parts[2]
	querier := &CheckpointQuerier{DB: db, Persisted: persisted, ShredDir: shredDir, Workers: workers, NoHints: os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_NOHINTS") == "1"}
	// MITHRIL_BENCH_CHECKPOINT_QUERY_BLOCK_WORKERS=<n> gives whole-block
	// queries their own parallelism.
	if n, err := strconv.Atoi(os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_BLOCK_WORKERS")); err == nil && n > 0 {
		querier.BlockWorkers = n
	}
	querier.NoVotePrefetch = os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_NO_VOTE_PREFETCH") == "1"
	// MITHRIL_BENCH_CHECKPOINT_QUERY_KEEP=<n> keeps the n most recently
	// queried folds replayed in memory.
	querier.KeepFolds, _ = strconv.Atoi(os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_KEEP"))
	querier.WholeBlocks = os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_WHOLE") == "1"
	// MITHRIL_BENCH_CHECKPOINT_QUERY_NOHISTORY=1 keeps queries off account
	// history even when the node records it.
	querier.NoHistory = os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_NOHISTORY") == "1"
	coneCheck := os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_CONECHECK") == "1" && !querier.WholeBlocks
	var keptBytes uint64
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		rng := rand.New(rand.NewSource(7))
		type answer struct {
			blocks               int
			total, setup, replay time.Duration
			kept, built          bool
			cone                 bool
			executed, skipped    int
			blockTxs             int
		}
		var answers []answer
		var failures, wrong, checked, fellBack, failedTargets int
		var coneFellBack, coneCompared, coneDiffer, fromHistory int
		var historyAnswers []*TransactionReplay
		// MITHRIL_BENCH_CHECKPOINT_QUERY_BYSIG=1 asks by signature alone.
		bySignature := os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_BYSIG") == "1"
		var sigAsked, sigWrongSlot, sigNoRecord, sigNoTime, sigMadeUpFound int
		var sigLastNoRecord string
		var statusFailed, statusDiffer, statusReplayed int
		var statusTimes []float64
		// MITHRIL_BENCH_CHECKPOINT_QUERY_BLOCKS=1 also asks for each target's
		// whole block.
		var wholeBlocks *benchBlockQueries
		if os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_BLOCKS") == "1" {
			wholeBlocks = &benchBlockQueries{}
			defer wholeBlocks.report()
		}
		sysvarChecked := make(map[uint64]bool)
		var sysvarBoundaries, sysvarDiffer int
		defer func() {
			// Where the memory is once the run is over: what the heap holds
			// before and after a forced collection, and what the process has
			// taken from and returned to the system.
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			runtime.GC()
			runtime.ReadMemStats(&after)
			gib := func(v uint64) float64 { return float64(v) / (1 << 30) }
			mlog.Log.Infof("bench checkpoint query memory: heap in use %.2f GiB before a forced collection, %.2f after; idle heap not returned to the system %.2f GiB; taken from the system %.2f GiB; kept folds hold about %.2f GiB of account versions each",
				gib(before.HeapAlloc), gib(after.HeapAlloc), gib(after.HeapIdle-after.HeapReleased), gib(after.Sys), gib(keptBytes))
			mlog.Log.Infof("bench checkpoint query history: %s", replayHintsSidecarSummary())
			if sysvarBoundaries > 0 {
				mlog.Log.Infof("bench checkpoint query history: Clock and SlotHashes compared at %d fold boundaries, %d differ from the resume record", sysvarBoundaries, sysvarDiffer)
			}
			if reason, _ := querier.lastHistoryRefusal.Load().(string); reason != "" || fromHistory > 0 {
				mlog.Log.Infof("bench checkpoint query history: %d answers from account history (no fold replayed); it declined %d queries, %d of them after trying and not matching the recorded state; last reason: %s",
					fromHistory, querier.historyDeclined.Load(), querier.historyDisagreed.Load(), reason)
			}
			if len(historyAnswers) > 0 {
				pick := func(value func(*TransactionReplay) time.Duration, p float64) float64 {
					values := make([]float64, len(historyAnswers))
					for i, a := range historyAnswers {
						values[i] = float64(value(a)) / 1e6
					}
					sort.Float64s(values)
					return values[min(len(values)-1, int(float64(len(values))*p))]
				}
				part := func(name string, value func(*TransactionReplay) time.Duration) string {
					return fmt.Sprintf("%s %.2f/%.2f/%.2f", name, pick(value, 0.5), pick(value, 0.9), pick(value, 1))
				}
				mlog.Log.Infof("bench checkpoint query history timing, %d answers, ms median/p90/max: %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s; %s", len(historyAnswers),
					part("total", func(a *TransactionReplay) time.Duration { return a.Total - a.Queued }),
					part("setup", func(a *TransactionReplay) time.Duration { return a.Setup }),
					part("open store view", func(a *TransactionReplay) time.Duration { return a.HistorySetup.View }),
					part("bank records", func(a *TransactionReplay) time.Duration { return a.HistorySetup.Records }),
					part("read and decode block", func(a *TransactionReplay) time.Duration { return a.HistorySetup.Block }),
					part("blockhash queue", func(a *TransactionReplay) time.Duration { return a.HistorySetup.Queue }),
					part("sysvar accounts", func(a *TransactionReplay) time.Duration { return a.HistorySetup.BankAccounts }),
					part("feature accounts", func(a *TransactionReplay) time.Duration { return a.HistorySetup.Features }),
					part("build bank", func(a *TransactionReplay) time.Duration { return a.HistorySetup.Bank }),
					part("execute cone", func(a *TransactionReplay) time.Duration { return a.HistoryExecute }),
					part("of which load accounts", func(a *TransactionReplay) time.Duration { return a.ConeLoad }),
					part("load: resolve lookups", func(a *TransactionReplay) time.Duration { return a.ConeLookups }),
					part("load: read cone accounts", func(a *TransactionReplay) time.Duration { return a.ConeBatch }),
					part("cone accounts read (count, not ms)", func(a *TransactionReplay) time.Duration { return time.Duration(a.ConeAccounts) * time.Millisecond }),
					part("of which transaction loop", func(a *TransactionReplay) time.Duration { return a.ConeLoop }),
					part("compare with history", func(a *TransactionReplay) time.Duration { return a.Replay - a.HistoryExecute }))
			}
			if bySignature {
				mlog.Log.Infof("bench checkpoint query by signature: %d found through the signature index, %d at another slot than the block they were picked from, %d without a getTransaction record (last reason: %s), %d without a block time; %d made-up signatures sharing the first 8 bytes were wrongly found",
					sigAsked, sigWrongSlot, sigNoRecord, sigLastNoRecord, sigNoTime, sigMadeUpFound)
			}
			if bySignature {
				sort.Float64s(statusTimes)
				at := func(p float64) float64 {
					if len(statusTimes) == 0 {
						return 0
					}
					return statusTimes[min(len(statusTimes)-1, int(float64(len(statusTimes))*p))]
				}
				mlog.Log.Infof("bench checkpoint query status: %d outcomes read from stored hints with nothing executed (ms median %.2f p90 %.2f max %.2f), %d needed a replay, %d failed, %d differ from the replayed answer",
					len(statusTimes), at(0.5), at(0.9), at(1), statusReplayed, statusFailed, statusDiffer)
			}
			if reason, _ := querier.lastHistoryDisagreement.Load().(string); reason != "" {
				mlog.Log.Infof("bench checkpoint query history: last result that did not match: %s", reason)
			}
			if len(answers) == 0 {
				mlog.Log.Infof("bench checkpoint query: no answers, %d failures", failures)
				return
			}
			at := func(value func(answer) float64, p float64) float64 {
				values := make([]float64, len(answers))
				for i, a := range answers {
					values[i] = value(a)
				}
				sort.Float64s(values)
				return values[min(len(values)-1, int(float64(len(values))*p))]
			}
			total := func(a answer) float64 { return float64(a.total) / 1e6 }
			var blocks int
			var replay time.Duration
			for _, a := range answers {
				blocks += a.blocks
				replay += a.replay
			}
			mlog.Log.Infof("bench checkpoint query: %d answers, %d failures, %d of %d checked answers differ from the node's record, %d fell back, %d targets were failed transactions; %d workers, hints %t; wait ms median %.0f p90 %.0f max %.0f min %.0f; setup ms median %.1f; blocks replayed median %.0f; replay %.1f ms per block",
				len(answers), failures, wrong, checked, fellBack, failedTargets, workers, !querier.NoHints,
				at(total, 0.5), at(total, 0.9), at(total, 1), at(total, 0),
				at(func(a answer) float64 { return float64(a.setup) / 1e6 }, 0.5),
				at(func(a answer) float64 { return float64(a.blocks) }, 0.5),
				float64(replay)/1e6/float64(max(1, blocks)))
			if querier.KeepFolds > 0 {
				all := answers
				for _, group := range []struct {
					name  string
					built bool
				}{{"answered from a fold already kept", false}, {"had to replay and keep their fold first", true}} {
					answers = nil
					for _, a := range all {
						if a.kept && a.built == group.built {
							answers = append(answers, a)
						}
					}
					if len(answers) > 0 {
						mlog.Log.Infof("bench checkpoint query: %d queries %s: wait ms median %.1f p90 %.1f max %.1f min %.1f",
							len(answers), group.name, at(total, 0.5), at(total, 0.9), at(total, 1), at(total, 0))
					}
				}
				answers = nil
				for _, a := range all {
					if a.cone {
						answers = append(answers, a)
					}
				}
				if len(answers) > 0 {
					executed := func(a answer) float64 { return float64(a.executed) }
					skipped := func(a answer) float64 { return float64(a.skipped) }
					share := func(a answer) float64 { return 100 * float64(a.executed+a.skipped) / float64(max(1, a.blockTxs)) }
					mlog.Log.Infof("bench checkpoint query cone: %d answers from the target's cone alone, %d cone attempts fell back to the whole block; transactions executed median %.0f p90 %.0f max %.0f; recorded failures in the cone (fee only) median %.0f p90 %.0f max %.0f; cone as a share of the block's transactions median %.1f%% p90 %.1f%% max %.1f%%; wait ms median %.2f p90 %.2f max %.2f min %.2f; replay ms median %.2f p90 %.2f",
						len(answers), coneFellBack,
						at(executed, 0.5), at(executed, 0.9), at(executed, 1), at(skipped, 0.5), at(skipped, 0.9), at(skipped, 1),
						at(share, 0.5), at(share, 0.9), at(share, 1),
						at(total, 0.5), at(total, 0.9), at(total, 1), at(total, 0),
						at(func(a answer) float64 { return float64(a.replay) / 1e6 }, 0.5), at(func(a answer) float64 { return float64(a.replay) / 1e6 }, 0.9))
				} else {
					mlog.Log.Infof("bench checkpoint query cone: no answer came from a cone, %d cone attempts fell back to the whole block", coneFellBack)
				}
				if coneCheck {
					mlog.Log.Infof("bench checkpoint query cone check: %d cone answers asked again from the whole block, %d differ", coneCompared, coneDiffer)
				}
				answers = all
				mlog.Log.Infof("bench checkpoint query: keeping %d folds, about %.2f GiB each", querier.KeepFolds, float64(keptBytes)/(1<<30))
				return
			}
			// By how deep into its fold the target was.
			for _, band := range [][2]int{{1, 16}, {17, 64}, {65, 128}} {
				var inBand []answer
				for _, a := range answers {
					if a.blocks >= band[0] && a.blocks <= band[1] {
						inBand = append(inBand, a)
					}
				}
				if len(inBand) == 0 {
					continue
				}
				saved := answers
				answers = inBand
				mlog.Log.Infof("bench checkpoint query: targets %d to %d blocks into their fold: %d answers, wait ms median %.0f p90 %.0f max %.0f",
					band[0], band[1], len(inBand), at(total, 0.5), at(total, 0.9), at(total, 1))
				answers = saved
			}
		}()
		pause := func(d time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(d):
				return true
			}
		}
		// MITHRIL_BENCH_CHECKPOINT_QUERY_SLOT=<slot> asks once, as soon as the
		// slot is folded, for every transaction of that slot (untimed) and
		// reports each answer account history tried and could not match.
		everySlot, _ := strconv.ParseUint(os.Getenv("MITHRIL_BENCH_CHECKPOINT_QUERY_SLOT"), 10, 64)
		for ctx.Err() == nil {
			boundaries, err := db.CheckpointBoundaries()
			if everySlot != 0 && err == nil && len(boundaries) > 0 && boundaries[len(boundaries)-1] >= everySlot {
				benchQueryEverySlotTransaction(ctx, querier, shredDir, everySlot)
				everySlot = 0
			}
			// Folds with a settled fold after them whose shreds are here.
			var usable []uint64
			if err == nil {
				for i := 0; i+2 < len(boundaries); i++ {
					if _, statErr := os.Stat(filepath.Join(shredDir, turbine.SpoolFileName(boundaries[i]+1))); statErr == nil {
						usable = append(usable, boundaries[i])
					}
				}
			}
			if len(usable) == 0 {
				if !pause(100 * time.Millisecond) {
					return
				}
				continue
			}
			view, err := db.OpenCheckpointView(usable[rng.Intn(len(usable))])
			if err != nil {
				failures++
				continue
			}
			if at := view.ThroughSlot(); !sysvarChecked[at] && db.History() != nil && len(boundaries) > 0 {
				// Once per boundary: do the Clock and SlotHashes accounts
				// history holds for the fold's last block equal the ones its
				// resume record carries? A query's bank relies on that.
				if same, checkErr := benchHistorySysvarsMatch(ctx, db, view, boundaries[len(boundaries)-1]); checkErr == nil {
					sysvarChecked[at] = true
					sysvarBoundaries++
					if !same {
						sysvarDiffer++
						mlog.Log.Infof("bench checkpoint query history: Clock or SlotHashes in history at fold boundary %d differ from its resume record", at)
					}
				}
			}
			fold, err := view.FoldAfter()
			if err != nil || fold == nil || len(fold.Bankhashes) == 0 {
				failures++
				continue
			}
			slot := fold.Bankhashes[rng.Intn(len(fold.Bankhashes))].Slot
			// Pick the transaction (outside the timed query).
			packets, err := turbine.ReadSpoolFile(filepath.Join(shredDir, turbine.SpoolFileName(slot)))
			if err != nil {
				continue
			}
			block, err := turbine.BlockFromSpooledPackets(slot, packets)
			if err != nil || len(block.Transactions) == 0 {
				continue
			}
			target := block.Transactions[rng.Intn(len(block.Transactions))]
			for attempts := 0; attempts < 20 && target.IsVote(); attempts++ {
				target = block.Transactions[rng.Intn(len(block.Transactions))]
			}
			if len(target.Signatures) == 0 {
				continue
			}
			var result *TransactionReplay
			if bySignature {
				// As getTransaction does: the slot comes from the index.
				result, err = querier.FindTransaction(ctx, target.Signatures[0])
				if err == nil && result == nil {
					err = errors.New("the signature index does not have it")
				}
				if err == nil {
					sigAsked++
					if result.Slot != slot {
						sigWrongSlot++
					}
					if result.RecordErr != nil {
						sigNoRecord++
						sigLastNoRecord = result.RecordErr.Error()
					}
					if result.BlockTime == nil {
						sigNoTime++
					}
					// The outcome alone, as getSignatureStatuses asks: it
					// must agree with the replayed answer.
					statusStart := time.Now()
					status, statusErr := querier.FindStatus(ctx, target.Signatures[0])
					switch {
					case statusErr != nil || status == nil:
						statusFailed++
					case status.Slot != result.Slot || (status.Error == nil) != (result.Error == nil) || (status.Error != nil && !jsonEqual(status.Error, result.Error)):
						statusDiffer++
						if statusDiffer <= 5 {
							mlog.Log.Infof("bench checkpoint query status: slot %d %s: stored outcome %s, replayed outcome %s", slot, target.Signatures[0], string(status.Error), string(result.Error))
						}
					default:
						if status.Replayed {
							statusReplayed++
						} else {
							statusTimes = append(statusTimes, float64(time.Since(statusStart))/1e6)
						}
					}
					// A made-up signature sharing the first eight bytes
					// must not be found.
					madeUp := target.Signatures[0]
					madeUp[63] ^= 0xff
					if other, otherErr := querier.FindTransaction(ctx, madeUp); other != nil || (otherErr != nil && !errors.Is(otherErr, ErrSignatureIndexIncomplete)) {
						sigMadeUpFound++
					}
				}
			} else {
				result, err = querier.ReplayTransaction(ctx, slot, target.Signatures[0])
			}
			if err != nil {
				if ctx.Err() == nil {
					failures++
					if failures <= 5 {
						mlog.Log.Infof("bench checkpoint query: slot %d %s: %v", slot, target.Signatures[0], err)
					}
				}
				continue
			}
			answers = append(answers, answer{result.BlocksReplayed, result.Total, result.Setup, result.Replay, result.FromKeptFold, result.BuiltFold,
				result.FromCone, result.ConeExecuted, result.ConeSkipped, result.BlockTransactions})
			if result.FromHistory {
				fromHistory++
				historyAnswers = append(historyAnswers, result)
			}
			if result.ConeFellBack {
				coneFellBack++
				if coneFellBack <= 5 {
					mlog.Log.Infof("bench checkpoint query cone: slot %d %s: the cone did not reproduce the recorded state; answered from the whole block", slot, target.Signatures[0])
				}
			}
			if coneCheck && result.FromCone {
				querier.WholeBlocks = true
				whole, wholeErr := querier.ReplayTransaction(ctx, slot, target.Signatures[0])
				querier.WholeBlocks = false
				if wholeErr == nil {
					coneCompared++
					if !sameTransactionAnswer(result, whole) {
						coneDiffer++
						if coneDiffer <= 5 {
							mlog.Log.Infof("bench checkpoint query cone check: slot %d %s: cone answer (fee %d, %d CU, error %s, %d log lines) differs from the whole block's (fee %d, %d CU, error %s, %d log lines)",
								slot, target.Signatures[0], result.Fee, result.ComputeUnitsConsumed, string(result.Error), len(result.LogMessages),
								whole.Fee, whole.ComputeUnitsConsumed, string(whole.Error), len(whole.LogMessages))
						}
					}
				} else if ctx.Err() == nil {
					failures++
				}
			}
			keptBytes = max(keptBytes, result.KeptFoldBytes)
			if wholeBlocks != nil {
				wholeBlocks.ask(ctx, querier, slot, result)
			}
			if result.FellBack {
				fellBack++
			}
			if result.Error != nil {
				failedTargets++
			}
			if hints := hintsFor(block); hints != nil {
				if hint, known := hints.bySig[target.Signatures[0]]; known {
					checked++
					if hint.failed != (result.Error != nil) || hint.kcu != int32(result.ComputeUnitsConsumed/1000)+1 {
						wrong++
						if wrong <= 5 {
							mlog.Log.Infof("bench checkpoint query: slot %d %s: answer failed=%t %d CU, the node recorded failed=%t %d kCU", slot, target.Signatures[0], result.Error != nil, result.ComputeUnitsConsumed, hint.failed, hint.kcu-1)
						}
					}
				}
			}
			if len(answers) <= 6 {
				mlog.Log.Infof("bench checkpoint query: slot %d (%d blocks from boundary %d): %s total, setup %s, replay %s; fee %d, %d CU, error %s, %d log lines, %d accounts",
					slot, result.BlocksReplayed, result.Boundary, result.Total.Round(time.Millisecond), result.Setup.Round(100*time.Microsecond), result.Replay.Round(time.Millisecond),
					result.Fee, result.ComputeUnitsConsumed, string(result.Error), len(result.LogMessages), len(result.AccountKeys))
			}
			if !pause(time.Duration(pauseMs) * time.Millisecond) {
				return
			}
		}
	}()
	return func() { <-finished }
}

// sameTransactionAnswer compares everything two replays report a transaction
// did.
func sameTransactionAnswer(a, b *TransactionReplay) bool {
	return a.Fee == b.Fee && a.ComputeUnitsConsumed == b.ComputeUnitsConsumed && string(a.Error) == string(b.Error) &&
		reflect.DeepEqual(a.AccountKeys, b.AccountKeys) && reflect.DeepEqual(a.PreBalances, b.PreBalances) && reflect.DeepEqual(a.PostBalances, b.PostBalances) &&
		reflect.DeepEqual(a.LogMessages, b.LogMessages) && reflect.DeepEqual(a.InnerInstructions, b.InnerInstructions) && reflect.DeepEqual(a.ReturnData, b.ReturnData)
}

// benchHistorySysvarsMatch compares the Clock and SlotHashes accounts account
// history holds as of a fold boundary with the ones the boundary's resume
// record carries. It fails when history cannot be read at that slot.
func benchHistorySysvarsMatch(ctx context.Context, db *accountsdb.AccountsDb, boundary *accountsdb.CheckpointView, newest uint64) (bool, error) {
	var record state.ResumeContext
	if err := json.Unmarshal(boundary.ResumeContext(), &record); err != nil {
		return false, err
	}
	latest, err := db.OpenCheckpointView(newest)
	if err != nil {
		return false, err
	}
	source := &historyAccounts{store: db.History(), view: latest}
	sysvars, err := source.at(ctx, boundary.ThroughSlot(), []solana.PublicKey{sealevel.SysvarClockAddr, sealevel.SysvarSlotHashesAddr})
	if err != nil {
		return false, err
	}
	if sysvars[0] == nil || sysvars[1] == nil {
		return false, nil
	}
	clock, err := base64.StdEncoding.DecodeString(record.Clock)
	if err != nil {
		return false, err
	}
	var held sealevel.SysvarSlotHashes
	if err := held.UnmarshalWithDecoder(bin.NewBinDecoder(sysvars[1].Data)); err != nil {
		return false, err
	}
	return bytes.Equal(clock, sysvars[0].Data) && reflect.DeepEqual(held, DecodeSlotHashes(record.SlotHashes)), nil
}

// benchQueryEverySlotTransaction asks for every transaction of one slot and
// reports how account history answered them.
func benchQueryEverySlotTransaction(ctx context.Context, querier *CheckpointQuerier, shredDir string, slot uint64) {
	packets, err := turbine.ReadSpoolFile(filepath.Join(shredDir, turbine.SpoolFileName(slot)))
	if err != nil {
		mlog.Log.Infof("bench checkpoint query slot %d: %v", slot, err)
		return
	}
	block, err := turbine.BlockFromSpooledPackets(slot, packets)
	if err != nil {
		mlog.Log.Infof("bench checkpoint query slot %d: %v", slot, err)
		return
	}
	var asked, fromHistory, failed, unchecked, withUnchecked, notMatched, differ, shown int
	for i, tx := range block.Transactions {
		if ctx.Err() != nil {
			return
		}
		if tx == nil || len(tx.Signatures) == 0 {
			continue
		}
		asked++
		before := querier.historyDisagreed.Load()
		result, err := querier.ReplayTransaction(ctx, slot, tx.Signatures[0])
		if querier.historyDisagreed.Load() != before {
			notMatched++
		}
		if querier.historyDisagreed.Load() != before && notMatched <= 20 {
			reason, _ := querier.lastHistoryDisagreement.Load().(string)
			mlog.Log.Infof("bench checkpoint query slot %d: transaction %d not matched by account history: %s", slot, i, reason)
		}
		if err != nil {
			failed++
			continue
		}
		if result.FromHistory {
			fromHistory++
		}
		if result.ConeUnchecked > 0 {
			withUnchecked++
			unchecked += result.ConeUnchecked
		}
		for _, key := range result.ConeUncheckedDiffer {
			differ++
			if shown < 20 {
				shown++
				mlog.Log.Infof("bench checkpoint query slot %d: transaction %d wrote %s, which the block changed after its transactions",
					slot, i, key)
			}
		}
	}
	mlog.Log.Infof("bench checkpoint query slot %d: asked for all %d transactions: %d answered from account history, %d failures, %d tried by history and not matched; %d answers left %d accounts out of the comparison (ones the block may change after its transactions), %d of which it did change",
		slot, asked, fromHistory, failed, notMatched, withUnchecked, unchecked, differ)
}

// jsonEqual reports whether two JSON values are the same once decoded.
func jsonEqual(a, b json.RawMessage) bool {
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}

// benchBlockQueries asks for whole blocks and compares the answers: the
// target transaction's record with the one its own query gave, the header
// with the executed block, and (for a few blocks early in their fold) the
// block replayed from account history with the same block replayed from the
// fold boundary, whose bank hashes are compared.
type benchBlockQueries struct {
	asked, failed, fromHistory, noTime, noRewards int
	targetCompared, targetDiffer                  int
	headerCompared, headerDiffer, headerExecuted  int
	foldCompared, foldDiffer                      int
	transactions, accounts, outcomes              []float64
	total, setup, replay, check, header, fromFold []float64
	reads, readKeys, readCalls                    []float64
	singles, singleCalls                          []float64
	lastFailure, lastRefusal                      string
	workers                                       int
}

func (q *benchBlockQueries) ask(ctx context.Context, querier *CheckpointQuerier, slot uint64, target *TransactionReplay) {
	ms := func(d time.Duration) float64 { return float64(d) / 1e6 }
	q.asked++
	q.workers = querier.blockWorkers()
	block, err := querier.ReplayBlock(ctx, slot)
	if err != nil {
		q.failed++
		q.lastFailure = fmt.Sprintf("slot %d: %v", slot, err)
		return
	}
	if block.BlockTime == nil {
		q.noTime++
	}
	if len(block.Rewards) == 0 {
		q.noRewards++
	}
	if block.HistoryRefused != "" {
		q.lastRefusal = block.HistoryRefused
	}
	if target.RecordErr == nil {
		for i, signature := range block.Signatures {
			if signature != target.Signature || i >= len(block.Records) {
				continue
			}
			q.targetCompared++
			if !reflect.DeepEqual(block.Records[i], target.Record) {
				q.targetDiffer++
			}
		}
	}
	header, err := querier.BlockHeader(ctx, slot)
	if err == nil {
		q.headerCompared++
		if header.Executed {
			q.headerExecuted++
		} else {
			q.header = append(q.header, ms(header.Total))
		}
		sameTime := (header.BlockTime == nil) == (block.BlockTime == nil) && (header.BlockTime == nil || *header.BlockTime == *block.BlockTime)
		if header.ParentSlot != block.ParentSlot || header.BlockHeight != block.BlockHeight || header.Blockhash != block.Blockhash ||
			header.PreviousBlockhash != block.PreviousBlockhash || !sameTime || !reflect.DeepEqual(header.Signatures, block.Signatures) {
			q.headerDiffer++
		}
	}
	if !block.FromHistory {
		q.fromFold = append(q.fromFold, ms(block.Total-block.Queued))
		return
	}
	q.fromHistory++
	q.total, q.setup = append(q.total, ms(block.Total-block.Queued)), append(q.setup, ms(block.Setup))
	q.replay, q.check = append(q.replay, ms(block.Replay)), append(q.check, ms(block.Check))
	q.transactions = append(q.transactions, float64(len(block.Records)))
	q.reads, q.readKeys, q.readCalls = append(q.reads, ms(block.AccountReads)), append(q.readKeys, float64(block.AccountsRead)), append(q.readCalls, float64(block.ReadCalls))
	q.singles, q.singleCalls = append(q.singles, ms(block.SingleReads)), append(q.singleCalls, float64(block.SingleCalls))
	q.accounts, q.outcomes = append(q.accounts, float64(block.AccountsChecked)), append(q.outcomes, float64(block.OutcomesChecked))
	if target.FromHistory && q.foldCompared < 12 {
		// The same block from the fold boundary, if it is early in its fold.
		boundary, err := querier.boundaryBefore(slot)
		if err != nil {
			return
		}
		view, err := querier.DB.OpenCheckpointView(boundary)
		if err != nil {
			return
		}
		fold, err := view.FoldAfter()
		if err != nil || fold == nil {
			return
		}
		depth := 0
		for _, entry := range fold.Bankhashes {
			if entry.Slot <= slot {
				depth++
			}
		}
		if depth > 32 {
			return
		}
		other := &CheckpointQuerier{DB: querier.DB, Persisted: querier.Persisted, ShredDir: querier.ShredDir, BlockDir: querier.BlockDir, ArchiveDir: querier.ArchiveDir, Workers: querier.Workers, BlockWorkers: querier.BlockWorkers, NoHistory: true}
		whole, err := other.ReplayBlock(ctx, slot)
		if err != nil {
			q.failed++
			q.lastFailure = fmt.Sprintf("slot %d from its fold: %v", slot, err)
			return
		}
		q.foldCompared++
		sameTime := (whole.BlockTime == nil) == (block.BlockTime == nil) && (whole.BlockTime == nil || *whole.BlockTime == *block.BlockTime)
		if !reflect.DeepEqual(whole.Records, block.Records) || !reflect.DeepEqual(whole.Rewards, block.Rewards) || whole.BlockHeight != block.BlockHeight ||
			whole.PreviousBlockhash != block.PreviousBlockhash || !sameTime {
			q.foldDiffer++
		}
	}
}

func (q *benchBlockQueries) report() {
	spread := func(values []float64) string {
		if len(values) == 0 {
			return "none"
		}
		sorted := append([]float64(nil), values...)
		sort.Float64s(sorted)
		at := func(p float64) float64 { return sorted[min(len(sorted)-1, int(float64(len(sorted))*p))] }
		return fmt.Sprintf("%.1f/%.1f/%.1f", at(0.5), at(0.9), at(1))
	}
	mlog.Log.Infof("bench checkpoint query block: %d blocks asked, %d failed, %d from account history (no fold replayed), %d without block time, %d without rewards; target transaction record: %d compared with its own query, %d differ; header without executing: %d compared with the executed block, %d differ, %d had to execute; history block against the same block from its fold boundary: %d compared, %d differ",
		q.asked, q.failed, q.fromHistory, q.noTime, q.noRewards, q.targetCompared, q.targetDiffer, q.headerCompared, q.headerDiffer, q.headerExecuted, q.foldCompared, q.foldDiffer)
	mlog.Log.Infof("bench checkpoint query block timing from account history, %d blocks, %d workers, median/p90/max: total ms %s; setup ms %s; execute ms %s; compare ms %s; account reads during execute, ms summed over workers %s, accounts %s, calls %s, of which one account at a time ms %s in calls %s; transactions %s; accounts compared %s; outcomes compared %s; header only ms %s; blocks answered from a fold, ms %s",
		len(q.total), q.workers, spread(q.total), spread(q.setup), spread(q.replay), spread(q.check), spread(q.reads), spread(q.readKeys), spread(q.readCalls), spread(q.singles), spread(q.singleCalls), spread(q.transactions), spread(q.accounts), spread(q.outcomes), spread(q.header), spread(q.fromFold))
	if q.lastFailure != "" || q.lastRefusal != "" {
		mlog.Log.Infof("bench checkpoint query block: last failure: %s; last reason account history declined: %s", q.lastFailure, q.lastRefusal)
	}
}
