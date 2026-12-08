package seallink

import (
	"encoding/hex"
	"math/bits"
)

// AnchoredCheckpoint pairs a signed envelope with the concrete transaction
// that commits its content address. A complete cold proof supplies the ordered
// path from seq 1. The verifier computes all historic semantic IDs itself.
type AnchoredCheckpoint struct {
	Envelope M
	TxID     string
}

// VerifyCheckpointPath authenticates a complete path in a single log. The
// chain adapter supplies indexed transaction outputs, amounts and prevouts.
func VerifyCheckpointPath(chain M, path []AnchoredCheckpoint, options M, modules []string, root string, j *FencedJournal) Result {
	options = logWithBudget(options)
	options["chain"] = chain
	if n := len(path); n == 0 || n > 4096 || !logCharge(options, int64(n-1)) {
		return refused(logBadFrame)
	}
	if c := ObserveChain(chain, options); c != "" {
		return refused(c)
	}
	if j != nil {
		if c := j.Check(ChainScope{Str(chain["network"]), Str(chain["genesis"])}); c != "" {
			return refused(c)
		}
	}
	depth := max(int64(1), defaultNum(options, "required_depth", 1), defaultNum(options, "operator_min_depth", 1))
	var peaks [][]byte
	var finalPeaks []any
	var prev logCandidate
	var journalSeq int64
	var ancestor *logCandidate
	var lid, predRoot string
	var lineage map[string]bool
	for i, proof := range path {
		env := proof.Envelope
		p := Obj(env["payload"])
		if c := logWire(env, "seallink-log-checkpoint/1", modules, root); c != "" {
			return refused(c)
		}
		if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
			return refused("CHAIN_MISMATCH")
		}
		if i == 0 {
			var r Result
			predRoot, lineage, r = resolveLogLineage(options, p, depth, modules, root, j)
			if r.Verdict != "ADMIT" {
				return r
			}
		}
		cp, code := logAnchor(chain, env, proof.TxID, depth)
		if code != "" {
			return refused(code)
		}
		id, err := logScopedID(p, predRoot)
		if err != nil || id != p["log_id"] || Int(p["seq"]) != int64(i+1) {
			return refused(logBadFrame)
		}
		cp.rootLogID = logVerifiedRoot(options, p, j)
		cp.rootHeight, code = logRootHeight(options, cp, j)
		if code != "" {
			return refused(code)
		}
		if a := Obj(options["trusted_epoch_anchor"]); a != nil && a["log_id"] == id {
			anchorSeq := Int(a["seq"])
			if anchorSeq > int64(len(path)) {
				return refused(logBadFrame)
			}
			// This API accepts the whole genesis-to-head path. It must contain
			// the exact pinned transaction at the declared sequence.
			if Int(p["seq"]) == anchorSeq && !logAnchorMatches(a, cp) {
				return refused(logBadFrame)
			}
			if Int(p["seq"]) == anchorSeq+1 {
				_, _, code := logStop(options, cp, depth, j)
				if code == "LOG_COMPROMISED" {
					return refused(logAnchorConflict(options, cp, j, modules, root))
				}
				if code != "" {
					return refused(code)
				}
			}
		}
		if i == 0 {
			lid = id
			if pin, ok := options["expected_log_id"]; ok && pin != lid && !lineage[Str(pin)] {
				return refused(logBadFrame)
			}
			if !logGenesis(p) || !logPinnedGenesis(chain, p, Obj(options["genesis_seal"])) {
				return refused(logBadFrame)
			}
			if j != nil {
				journalSeq = Int(j.LogHead(lid)["max_seq"])
			}
		} else if lid != id || cp.height < prev.height || !logCheckLink(prev, cp) {
			return refused(logBadFrame)
		}
		if Int(p["batch_count"]) == 0 && Str(p["batch_root"]) != hex.EncodeToString(taggedBytes("seallink-batch-empty/1")) {
			return refused(logBadFrame)
		}
		currentRoot := taggedBytes("seallink-log-ckpt-empty/1")
		if n := len(peaks); n > 0 {
			currentRoot = peaks[n-1]
			for k := n - 2; k >= 0; k-- {
				currentRoot = ckNode(peaks[k], currentRoot)
			}
		}
		if hex.EncodeToString(currentRoot) != Str(p["checkpoints_root"]) {
			return refused(logBadFrame)
		}
		if res := logAuthRole(chain, cp, options, modules, root); res.Verdict != "ADMIT" {
			return res
		}
		if int64(i+1) == journalSeq {
			v := cp
			ancestor = &v
		}
		if i == len(path)-1 {
			finalPeaks = make([]any, len(peaks))
			for j, h := range peaks {
				finalPeaks[j] = hex.EncodeToString(h)
			}
		}
		leaf := ckLeaf(uint64(i), strictHex(cp.state, 32))
		for k := bits.TrailingZeros(^uint(i)); k > 0; k-- {
			leaf = ckNode(peaks[len(peaks)-1], leaf)
			peaks = peaks[:len(peaks)-1]
		}
		peaks = append(peaks, leaf)
		prev = cp
	}
	if j != nil && j.Closure("LOG_COMPROMISED", logSub(prev.payload)) != nil {
		return refused("LOG_COMPROMISED")
	}
	if options["is_head"] == false {
		return logResult(logObserve(j, chain, prev, ancestor, root, false, nil))
	}
	if c := logFresh(chain, prev, depth); c != "" {
		return refused(c)
	}
	return logResult(logObserve(j, chain, prev, ancestor, root, true, finalPeaks))
}
