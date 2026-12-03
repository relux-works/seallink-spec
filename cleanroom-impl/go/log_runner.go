package seallink

import (
	"encoding/hex"
	"maps"
)

func logSub(p M) M { return M{"subject_kind": "log", "log_id": p["log_id"], "role": p["role"]} }

// logCommit keeps the comparison, closure check and journal write under the
// same lock. An authenticated successor can never race past a closure.
func logCommit(j *FencedJournal, chain M, current logCandidate, ancestor *logCandidate, root string) string {
	return logObserve(j, chain, current, ancestor, root, true, nil)
}

func logObserve(j *FencedJournal, chain M, current logCandidate, ancestor *logCandidate, root string, writeHead bool, verifiedPeaks []any, verifiedOld ...M) string {
	if j == nil {
		return ""
	}
	scope := ChainScope{Network: Str(chain["network"]), Genesis: Str(chain["genesis"])}
	j.mu.Lock()
	defer j.mu.Unlock()
	if c := j.checkLocked(scope, nil); c != "" {
		return c
	}
	p := current.payload
	sub := logSub(p)
	if j.closures[journalClosureKey("LOG_COMPROMISED", sub)] != nil {
		return "LOG_COMPROMISED"
	}
	old := j.logHeads[Str(p["log_id"])]
	if len(verifiedOld) > 0 && !logEqual(old, verifiedOld[0]) {
		return logRetryState
	}
	for _, id := range []string{Str(p["predecessor_log_id"]), Str(p["log_id"])} {
		if node := j.logIndex[logIndexKey{Str(p["role"]), id}]; node != nil {
			if node.invalid {
				return logBadFrame
			}
			if node.blocked {
				return "LOG_COMPROMISED"
			}
		}
	}
	height, found := Obj(chain["blocks"])[Str(old["block_hash"])]
	active := found && lNum(height) == lNum(old["confirmed_height"])
	// Historical evidence may predate the head. Equal sequence evidence is
	// always subject to equivocation checking, including on a predecessor log.
	if old != nil && Int(p["seq"]) < Int(old["max_seq"]) {
		return logBadFrame
	}
	kind, refusal := logChange(old, current, active, ancestor)
	switch kind {
	case "closure":
		body := M{"cause": "LOG_COMPROMISED", "subject": sub, "observed_at": chain["now"], "observed_height": current.height}
		if c := j.appendLocked(scope, kind, body, root); c != "" {
			return c
		}
	case "log-head":
		if !writeHead {
			return refusal
		}
		body, err := current.headBody()
		if err != nil {
			return "WIRE_MEMBER"
		}
		if old != nil && old["root_log_id"] != nil {
			body["root_log_id"] = old["root_log_id"]
		}
		if parent := j.logHeads[Str(p["predecessor_log_id"])]; parent != nil && parent["root_log_id"] != nil {
			body["root_log_id"] = parent["root_log_id"]
		}
		if old != nil {
			switch Int(p["seq"]) - Int(old["max_seq"]) {
			case 0:
				body["checkpoints_peaks"] = old["checkpoints_peaks"]
			case 1:
				peaks, ok := logNextPeaks(old, p)
				if !ok {
					return logBadFrame
				}
				body["checkpoints_peaks"] = peaks
			}
		}
		if verifiedPeaks != nil {
			body["checkpoints_peaks"] = verifiedPeaks
		}
		if c := j.appendLocked(scope, kind, body, root); c != "" {
			return c
		}
	}
	return refusal
}

func logWire(env M, typ string, modules []string, root string) string {
	b, err := Canonical(env)
	if err != nil {
		return "WIRE_MEMBER"
	}
	return ValidateWire(root, b, typ, modules)
}

func logResult(code string) Result {
	if code == "" {
		return Result{Verdict: "ADMIT"}
	}
	return refused(code)
}

func logAuthRole(chain M, c logCandidate, options M, modules []string, root string) Result {
	p := c.payload
	issuer := Obj(p["issuer"])
	args := M{"chain": chain, "envelope": c.env, "issuer_pin": issuer, "role": p["role"], "anchor_height": c.height}
	for _, k := range []string{"pinned_genesis", "pinned_network", "origin_bundle", "trusted_origin_issuer_pins", "__freeze_cutoff"} {
		if v, ok := options[k]; ok {
			args[k] = v
		}
	}
	return VerifyHistoricalIssuer(args, modules, root, nil)
}

// VerifyLogCheckpoint applies all available anchor, state and role checks before
// recording new information in the optional chain-scoped journal.
func VerifyLogCheckpoint(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	in = logWithBudget(in)
	for {
		result, ok := verifyLogCheckpointOnce(in, modules, root, j)
		if result.Refusal != logRetryState {
			return result, ok
		}
	}
}

const logRetryState = "journal head changed during checkpoint verification"

func verifyLogCheckpointOnce(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	env, chain := Obj(in["checkpoint"]), Obj(in["chain"])
	if c := logWire(env, "seallink-log-checkpoint/1", modules, root); c != "" {
		return refused(c), true
	}
	p := Obj(env["payload"])
	// SPEC-05 §6 gives a specific refusal for a confirmed checkpoint
	// with no block_hash, before treating an absent anchor as missing.
	tx := Obj(Obj(chain["txs"])[Str(in["checkpoint_txid"])])
	if tx["confirmed_height"] != nil && tx["block_hash"] == nil {
		return refused("CHAIN_UNHEALTHY"), true
	}
	if c := ObserveChain(chain, in); c != "" {
		return refused(c), true
	}
	if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return refused("CHAIN_MISMATCH"), true
	}
	scope := ChainScope{Network: Str(chain["network"]), Genesis: Str(chain["genesis"])}
	if j != nil {
		if c := j.Check(scope); c != "" {
			return refused(c), true
		}
	}
	depth := max(int64(1), defaultNum(in, "operator_min_depth", 1), defaultNum(in, "required_depth", 1))
	if j != nil && j.Closure("LOG_COMPROMISED", logSub(p)) != nil {
		return refused("LOG_COMPROMISED"), true
	}
	predecessorRoot, lineage, decision := resolveLogLineage(in, p, depth, modules, root, j)
	if decision.Verdict != "ADMIT" {
		return decision, true
	}
	id, err := logScopedID(p, predecessorRoot)
	if err != nil || id != p["log_id"] {
		return refused(logBadFrame), true
	}
	if pin, ok := in["expected_log_id"]; ok && pin != id && !lineage[Str(pin)] {
		return refused(logBadFrame), true
	}
	current, code := logAnchor(chain, env, Str(in["checkpoint_txid"]), depth)
	if code != "" {
		return refused(code), true
	}
	current.rootLogID = logVerifiedRoot(in, p, j)
	if !logPinnedGenesis(chain, p, Obj(in["genesis_seal"])) {
		return refused(logBadFrame), true
	}
	seq := Int(p["seq"])
	if seq < 1 || seq > 4096 || Int(p["batch_count"]) == 0 && Str(p["batch_root"]) != hex.EncodeToString(taggedBytes("seallink-batch-empty/1")) {
		return refused(logBadFrame), true
	}
	var old M
	if j != nil {
		old = j.LogHead(id)
		if j.Closure("LOG_COMPROMISED", logSub(p)) != nil {
			return refused("LOG_COMPROMISED"), true
		}
	}
	stop, hops, code := logStop(in, current, depth)
	if code != "" {
		return refused(code), true
	}
	oldSeq := Int(old["max_seq"])
	h, found := Obj(chain["blocks"])[Str(old["block_hash"])]
	active := found && lNum(h) == lNum(old["confirmed_height"])
	if old != nil && active && seq == oldSeq+1 {
		tx := Obj(Obj(chain["txs"])[Str(old["checkpoint_txid"])])
		frame, code := logFrameAtZero(tx)
		if old["terminal"] != false || tx["block_hash"] != old["block_hash"] || code != "" || frame["commitment"] != old["checkpoint_id"] || !logOutputPolicy(tx, "1", Obj(old["next_log_policy"])) {
			return refused(logBadFrame), true
		}
		if c := CheckWitness(chain, tx); c != "" {
			return refused(c), true
		}
		stop = Obj(old["next_log_outpoint"])
		if !samePoint(stop, M{"txid": old["checkpoint_txid"], "vout": 1}) {
			return refused(logBadFrame), true
		}
		hops = seq - oldSeq - 1
	}
	if seq == 1 && !logGenesis(p) {
		return refused(logBadFrame), true
	}
	budget := hops
	if budget < 0 {
		budget = seq - 1
	}
	before := budget
	if c := logWalkSpine(chain, current, stop, &budget, hops); c != "" {
		return refused(c), true
	}
	if !logCharge(in, before-budget) {
		return refused(logBadFrame), true
	}
	if prev := Obj(in["prev_checkpoint"]); prev != nil || in["prev_checkpoint_txid"] != nil {
		if logWire(prev, "seallink-log-checkpoint/1", modules, root) != "" {
			return refused(logBadFrame), true
		}
		pc, c := logAnchor(chain, prev, Str(in["prev_checkpoint_txid"]), depth)
		if c != "" {
			return refused(c), true
		}
		if pc.height > current.height || !logCheckLink(pc, current) {
			return refused(logBadFrame), true
		}
		pid, e := logScopedID(pc.payload, predecessorRoot)
		if e != nil || pid != id || pid != pc.payload["log_id"] {
			return refused(logBadFrame), true
		}
		if seq == 2 && (!logGenesis(pc.payload) || hex.EncodeToString(CheckpointRoot([][]byte{strictHex(pc.state, 32)})) != p["checkpoints_root"]) {
			return refused(logBadFrame), true
		}
	}
	var ancestor *logCandidate
	if old != nil && seq > oldSeq && (!active || seq > oldSeq+1) {
		env := Obj(in["reorg_prev_checkpoint"])
		if logWire(env, "seallink-log-checkpoint/1", modules, root) != "" {
			return refused(logBadFrame), true
		}
		rc, c := logAnchor(chain, env, Str(in["reorg_prev_checkpoint_txid"]), depth)
		if c != "" {
			return refused(logBadFrame), true
		}
		pid, e := logScopedID(rc.payload, predecessorRoot)
		if e != nil || pid != id || rc.payload["log_id"] != id || Int(rc.payload["seq"]) != oldSeq || !logInclusion(rc.state, oldSeq, seq, Obj(in["reorg_prev_checkpoints_proof"]), Str(p["checkpoints_root"])) {
			return refused(logBadFrame), true
		}
		steps := seq - oldSeq - 1
		if !logCharge(in, steps) {
			return refused(logBadFrame), true
		}
		if c := logWalkSpine(chain, current, M{"txid": rc.txid, "vout": 1}, &steps, steps); c != "" {
			return refused(c), true
		}
		if r := logAuthRole(chain, rc, in, modules, root); r.Verdict != "ADMIT" {
			return r, true
		}
		ancestor = &rc
	}
	cutoff := int64(-1)
	auth := maps.Clone(in)
	auth["__freeze_cutoff"] = &cutoff
	if r := logAuthRole(chain, current, auth, modules, root); r.Verdict != "ADMIT" {
		return r, true
	}
	if in["is_head"] != false {
		if c := logFresh(chain, current, depth, cutoff); c != "" {
			return refused(c), true
		}
	}
	if cutoff >= 0 {
		if frozen, ok := in["__head_frozen"].(*bool); ok {
			*frozen = true
		}
	}
	return logResult(logObserve(j, chain, current, ancestor, root, in["is_head"] != false, nil, old)), true
}

func logGenesis(p M) bool {
	return Int(p["seq"]) == 1 && logEqual(p["prev_log_outpoint"], p["genesis_seal_outpoint"]) &&
		Int(p["cumulative_entries_count"]) == Int(p["batch_count"]) &&
		Str(p["checkpoints_root"]) == hex.EncodeToString(CheckpointRoot(nil)) &&
		(Int(p["batch_count"]) != 0 || Str(p["batch_root"]) == hex.EncodeToString(taggedBytes("seallink-batch-empty/1")))
}

func logInclusion(state string, leafSeq, headSeq int64, proof M, root string) bool {
	n := lNum(proof["tree_size"])
	idx := lNum(proof["leaf_index"])
	if leafSeq < 1 || idx != leafSeq-1 || n != headSeq-1 || n < 1 || Arr(proof["hashes"]) == nil {
		return false
	}
	var path [][]byte
	for _, v := range Arr(proof["hashes"]) {
		path = append(path, strictHex(Str(v), 32))
	}
	return VerifyCheckpointInclusion(strictHex(state, 32), uint64(idx), uint64(n), path, strictHex(root, 32))
}

func LogRun(runner string, in M, modules []string, root string) (Result, bool) {
	if d, ok := logDocuments[runner]; ok || runner == "artifact_ticket" {
		var j *FencedJournal
		if seed := Obj(in["journal"]); seed != nil {
			var c string
			j, c = JournalFromSeed(seed, journalRunnerScope(in), root)
			if c != "" {
				return refused(c), true
			}
		}
		if runner == "artifact_ticket" {
			return logTicket(in, modules, root, j), true
		}
		return logDocumentRun(d, in, modules, root, j), true
	}
	switch runner {
	case "log_fraud":
		return logVerifyFraud(in, modules, root), true
	case "log_checkpoint":
		var j *FencedJournal
		if seed := Obj(in["journal"]); seed != nil {
			var code string
			j, code = JournalFromSeed(seed, journalRunnerScope(in), root)
			if code != "" {
				return refused(code), true
			}
		}
		var start int64
		if j != nil {
			start = j.Coordinate().Pos
		}
		actual, _ := VerifyLogCheckpoint(in, modules, root, j)
		if j != nil && actual.Verdict != "UNIMPLEMENTED" {
			if count, ok := in["expect_journal_writes"]; ok && j.Coordinate().Pos-start != Int(count) {
				return Result{Verdict: "FAIL", Detail: "journal write count"}, true
			}
			p := Obj(Obj(in["checkpoint"])["payload"])
			if target, ok := in["expect_log_head_txid"]; ok && j.LogHead(Str(p["log_id"]))["checkpoint_txid"] != target {
				return Result{Verdict: "FAIL", Detail: "persisted log head"}, true
			}
			head := j.LogHead(Str(p["log_id"]))
			if n, ok := in["expect_peaks_len"]; ok && len(Arr(head["checkpoints_peaks"])) != int(Int(n)) {
				return Result{Verdict: "FAIL", Detail: "persisted checkpoint peaks length"}, true
			}
			if n, ok := in["expect_cumulative_entries_count"]; ok && lNum(head["cumulative_entries_count"]) != Int(n) {
				return Result{Verdict: "FAIL", Detail: "persisted cumulative entry count"}, true
			}
			if in["expect_closure_written"] == true && j.Closure("LOG_COMPROMISED", logSub(p)) == nil {
				return Result{Verdict: "FAIL", Detail: "missing log closure"}, true
			}
			if in["replay_restart_check"] == true && actual.Verdict == "ADMIT" {
				snapshot, err := j.Snapshot()
				if err != nil {
					return Result{Verdict: "FAIL", Detail: err.Error()}, true
				}
				restored, c := RestoreJournal(snapshot, journalRunnerScope(in), j.witness, root)
				if c != "" || !maps.EqualFunc(restored.LogHead(Str(p["log_id"])), j.LogHead(Str(p["log_id"])), logEqual) {
					return Result{Verdict: "FAIL", Detail: "log head restart"}, true
				}
			}
		}
		return actual, true
	}
	return Result{}, false
}
