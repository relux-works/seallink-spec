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
		issuer := Obj(p["issuer"])
		if writeHead || old["role"] != p["role"] || old["issuer_name"] != issuer["name"] || !samePoint(Obj(old["issuer_registration"]), Obj(issuer["registration"])) {
			return logBadFrame
		}
		return ""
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
		if current.rootHeight == 0 {
			switch {
			case p["predecessor_log_id"] == nil && Int(p["seq"]) == 1:
				current.rootHeight = current.height
			case old != nil:
				current.rootHeight = lNum(old["log_root_height"])
			case p["predecessor_log_id"] != nil:
				current.rootHeight = lNum(j.logHeads[Str(p["predecessor_log_id"])]["log_root_height"])
			}
		}
		body, err := current.headBody()
		if old != nil && current.teaVerifiedAt == "" && (active || old["checkpoint_state_id"] == current.state || ancestor != nil && ancestor.state == old["checkpoint_state_id"]) {
			if marker := old["tea_verified_at"]; marker != nil {
				body["tea_verified_at"] = marker
			}
		}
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
				peaks, ok := logNextPeaks(logReorgFrontier(old, ancestor, active), p)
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

func logIssuerInputs(chain M, c logCandidate, options M) M {
	p := c.payload
	issuer := Obj(p["issuer"])
	args := M{"chain": chain, "envelope": c.env, "issuer_pin": issuer, "role": p["role"], "anchor_height": c.height}
	for _, k := range []string{"pinned_genesis", "pinned_network", "risk_class", "require_custody_chain", "origin_bundle", "trusted_origin_issuer_pins", "__freeze_cutoff", "__record_log_freeze", "__seal_lineage", "__historical_fraud", "origin_bundles_by_oid", "trusted_epoch_anchor"} {
		if v, ok := options[k]; ok {
			args[k] = v
		}
	}
	if _, set := args["require_custody_chain"]; !set {
		args["require_custody_chain"] = true
	}
	return args
}

func logAuthRole(chain M, c logCandidate, options M, modules []string, root string) Result {
	args := logIssuerInputs(chain, c, options)
	j, _ := options["__issuer_journal"].(*FencedJournal)
	if c.rootHeight == 0 {
		var code string
		c.rootHeight, code = logRootHeight(options, c, j)
		if code != "" {
			return refused(code)
		}
	}
	args["__log_root_height"] = c.rootHeight
	return VerifyHistoricalIssuer(args, modules, root, j)
}

// VerifyLogCheckpoint applies all available anchor, state and role checks before
// recording new information in the optional chain-scoped journal.
func VerifyLogCheckpoint(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	in = maps.Clone(logWithBudget(in))
	in["__issuer_journal"] = j
	for {
		result, ok := verifyLogCheckpointOnce(in, modules, root, j)
		if result.Refusal != logRetryState {
			return result, ok
		}
	}
}

const logRetryState = "journal head changed during checkpoint verification"

func checkpointObservation(in M, modules []string, root string) string {
	env, chain := Obj(in["checkpoint"]), Obj(in["chain"])
	if c := logWire(env, "seallink-log-checkpoint/1", modules, root); c != "" {
		return c
	}
	p := Obj(env["payload"])
	if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return "CHAIN_MISMATCH"
	}
	if n := Int(p["seq"]); n < 1 || n > 4096 || n == 4096 && p["terminal"] != true {
		return logBadFrame
	}
	return ObserveChain(chain, in)
}

func verifyLogCheckpointOnce(in M, modules []string, root string, j *FencedJournal) (Result, bool) {
	if code := checkpointObservation(in, modules, root); code != "" {
		return refused(code), true
	}
	env, chain := Obj(in["checkpoint"]), Obj(in["chain"])
	p := docPayload(env)
	scope := ChainScope{Network: Str(chain["network"]), Genesis: Str(chain["genesis"])}
	if j != nil {
		if c := j.Check(scope); c != "" {
			return refused(c), true
		}
	}
	// required_depth belongs to the presented checkpoint. Independently
	// verified predecessor entries have no depth override in their schema.
	operatorDepth := max(int64(1), defaultNum(in, "operator_min_depth", 1))
	depth := max(int64(1), defaultNum(in, "required_depth", operatorDepth))
	if j != nil && j.Closure("LOG_COMPROMISED", logSub(p)) != nil {
		return refused("LOG_COMPROMISED"), true
	}
	if _, _, code := checkedLogEpoch(in, p, operatorDepth, root, j); code != "" {
		return refused(code), true
	}
	current, code := logAnchor(chain, env, Str(in["checkpoint_txid"]), depth)
	if code != "" {
		return refused(code), true
	}
	auth := logIssuerInputs(chain, current, in)
	issuer, result := authenticateHistoricalIssuer(auth, modules, root, j, false)
	if result.Verdict != "ADMIT" {
		return result, true
	}
	emptyBatch := Str(p["batch_root"]) == hex.EncodeToString(taggedBytes("seallink-batch-empty/1"))
	if (Int(p["batch_count"]) == 0) != emptyBatch {
		return refused(logBadFrame), true
	}
	var old M
	if j != nil {
		old = j.LogHead(Str(p["log_id"]))
		pin := Obj(p["issuer"])
		if old != nil && (old["role"] != p["role"] || old["issuer_name"] != pin["name"] || !samePoint(Obj(old["issuer_registration"]), Obj(pin["registration"]))) {
			return refused(logBadFrame), true
		}
	}
	var terminals []authenticatedTerminal
	in["__verified_terminals"] = &terminals
	predecessorRoot, lineage, decision := resolveLogLineage(in, p, operatorDepth, modules, root, j)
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
	if a := Obj(in["trusted_epoch_anchor"]); a != nil {
		current.teaVerifiedAt = Str(a["checkpoint_state_id"])
		if a["log_id"] == p["log_id"] && Int(p["seq"]) == Int(a["seq"])+1 && samePoint(Obj(p["prev_log_outpoint"]), M{"txid": a["checkpoint_txid"], "vout": 1}) {
			current.anchorParentTxID = Str(a["checkpoint_txid"])
		}
	}
	current.rootLogID = logVerifiedRoot(in, p, j)
	if v, ok := in["__root_log_id"].(*string); ok {
		*v = current.rootLogID
	}
	lineage[id] = true
	if ptr, ok := in["__head_lineage"].(*map[string]bool); ok && in["is_head"] != false {
		*ptr = maps.Clone(lineage)
	}
	in["__seal_lineage"] = lineage
	if !logPinnedGenesis(chain, p, Obj(in["genesis_seal"])) {
		return refused(logBadFrame), true
	}
	seq := Int(p["seq"])
	stop, hops, code := logStop(in, current, depth, j)
	if code == "LOG_COMPROMISED" {
		return refused(logAnchorConflict(in, current, j, modules, root)), true
	}
	if code != "" {
		return refused(code), true
	}
	if old != nil && old["log_id"] != nil && old["log_id"] != id {
		return refused(logBadFrame), true
	}
	oldSeq := Int(old["max_seq"])
	h, found := Obj(chain["blocks"])[Str(old["block_hash"])]
	active := found && lNum(h) == lNum(old["confirmed_height"])
	anchor := Obj(in["trusted_epoch_anchor"])
	if old != nil && active && seq > oldSeq && (anchor["log_id"] != p["log_id"] || logSupersedingHead(chain, old, anchor)) {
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
	if c := logWalkSpine(chain, current, stop, &budget, hops, j); c != "" {
		return refused(c), true
	}
	if !logCharge(in, before-budget) {
		return refused(logBadFrame), true
	}
	current.rootHeight, code = logRootHeight(in, current, j)
	if code != "" {
		return refused(code), true
	}
	cutoff := int64(-1)
	auth["__log_root_height"] = current.rootHeight
	auth["__seal_lineage"] = lineage
	auth["__freeze_cutoff"] = &cutoff
	var recordFreeze func() string
	auth["__record_log_freeze"] = &recordFreeze
	if r := issuer.checkBreaks(auth, root, j); r.Verdict != "ADMIT" {
		return r, true
	}
	ancestor, result := logCatchup(in, chain, current, old, active, depth, predecessorRoot, modules, root)
	if result.Verdict != "ADMIT" {
		return result, true
	}
	// A cryptographically established conflict closes its log even when an
	// independent freshness check on the candidate would subsequently fail.
	// The normal head update waits for all remaining checks.
	if old != nil {
		if code := logObserve(j, chain, current, ancestor, root, false, nil, old); code != "" {
			return refused(code), true
		}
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
	if cutoff >= 0 && current.height < cutoff && old != nil && Int(old["confirmed_height"]) >= cutoff && seq < oldSeq {
		if c := logFresh(chain, current, depth, cutoff); c != "" {
			return refused(c), true
		}
		if recordFreeze != nil {
			if c := recordFreeze(); c != "" {
				return refused(c), true
			}
		}
		j.mu.Lock()
		if !logEqual(j.logHeads[id], old) {
			j.mu.Unlock()
			return refused(logRetryState), true
		}
		body, err := current.headBody()
		if old != nil && current.teaVerifiedAt == "" && (active || old["checkpoint_state_id"] == current.state || ancestor != nil && ancestor.state == old["checkpoint_state_id"]) {
			if marker := old["tea_verified_at"]; marker != nil {
				body["tea_verified_at"] = marker
			}
		}
		if err != nil {
			j.mu.Unlock()
			return refused("WIRE_MEMBER"), true
		}
		code := j.appendLocked(scope, "log-head", body, root)
		j.mu.Unlock()
		if code != "" {
			return refused(code), true
		}
		if frozen, ok := in["__head_frozen"].(*bool); ok {
			*frozen = true
		}
		return admitted(), true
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
	if j != nil && in["is_head"] != false {
		for _, terminal := range terminals {
			if code := logObserve(j, chain, terminal.cp, terminal.ancestor, root, true, nil); code != "" {
				return refused(code), true
			}
		}
	}
	return logResult(logObserve(j, chain, current, ancestor, root, in["is_head"] != false, nil, old)), true
}

func logGenesis(p M) bool {
	return Int(p["seq"]) == 1 && logEqual(p["prev_log_outpoint"], p["genesis_seal_outpoint"]) &&
		Int(p["cumulative_entries_count"]) == Int(p["batch_count"]) &&
		(p["predecessor_log_id"] != nil || Int(p["batch_count"]) != 0 || p["denials_root"] == lHex(smtDefaults[256])) &&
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
			j, c = JournalFromSeed(seed, journalRunnerScope(in), root, modules...)
			if c != "" {
				return refused(c), true
			}
		}
		if runner == "artifact_ticket" {
			var start int64
			if j != nil {
				start = j.Coordinate().Pos
			}
			actual := logTicket(in, modules, root, j)
			if in["expect_zero_writes"] == true && j != nil && start != j.Coordinate().Pos {
				return assertFailed(actual, "artifact ticket wrote journal entries"), true
			}
			return actual, true
		}
		after := observeJournal(j, in)
		return after(logDocumentRun(d, in, modules, root, j)), true
	}
	switch runner {
	case "log_fraud":
		return logVerifyFraud(in, modules, root), true
	case "log_checkpoint":
		var j *FencedJournal
		if seed := Obj(in["journal"]); seed != nil {
			var code string
			j, code = JournalFromSeed(seed, journalRunnerScope(in), root, modules...)
			if code != "" {
				if earlier := checkpointObservation(in, modules, root); earlier != "" {
					return refused(earlier), true
				}
				return refused(code), true
			}
		}
		var start int64
		if j != nil {
			start = j.Coordinate().Pos
		}
		opts := maps.Clone(in)
		var lid string
		opts["__root_log_id"] = &lid
		actual, _ := VerifyLogCheckpoint(opts, modules, root, j)
		if expected, ok := in["expect_root_log_id"]; ok && actual.Verdict == "ADMIT" && lid != expected {
			return assertFailed(actual, "authenticated root log ID"), true
		}
		if j != nil && actual.Verdict != "UNIMPLEMENTED" {
			if count, ok := in["expect_journal_writes"]; ok && j.Coordinate().Pos-start != Int(count) {
				return assertFailed(actual, "journal write count"), true
			}
			p := Obj(Obj(in["checkpoint"])["payload"])
			if target, ok := in["expect_log_head_txid"]; ok && j.LogHead(Str(p["log_id"]))["checkpoint_txid"] != target {
				return assertFailed(actual, "persisted log head"), true
			}
			head := j.LogHead(Str(p["log_id"]))
			if n, ok := in["expect_peaks_len"]; ok && len(Arr(head["checkpoints_peaks"])) != int(Int(n)) {
				return assertFailed(actual, "persisted checkpoint peaks length"), true
			}
			if n, ok := in["expect_cumulative_entries_count"]; ok && lNum(head["cumulative_entries_count"]) != Int(n) {
				return assertFailed(actual, "persisted cumulative entry count"), true
			}
			if want, ok := in["expect_closure_written"]; ok && want != (j.Closure("LOG_COMPROMISED", logSub(p)) != nil) {
				return assertFailed(actual, "observed log closure differs from assertion"), true
			}
			if in["replay_restart_check"] == true && actual.Verdict == "ADMIT" {
				snapshot, err := j.Snapshot()
				if err != nil {
					return assertFailed(actual, err.Error()), true
				}
				restored, c := RestoreJournal(snapshot, journalRunnerScope(in), j.witness, root)
				if c != "" || !maps.EqualFunc(restored.LogHead(Str(p["log_id"])), j.LogHead(Str(p["log_id"])), logEqual) {
					return assertFailed(actual, "log head restart"), true
				}
			}
		}
		return actual, true
	}
	return Result{}, false
}

var logCatchupFields = []string{"head_inclusion_proof", "head_consistency_proof", "reorg_prev_consistency_proof", "reorg_prev_checkpoint", "reorg_prev_checkpoint_txid", "reorg_prev_checkpoints_proof"}

func logForwardCatchup(opts, proof M) {
	for _, k := range logCatchupFields {
		if v, ok := proof[k]; ok {
			opts[k] = v
		}
	}
}

// Authenticate a journal jump at both terminal predecessor and document-head sites.
func logCatchup(in, chain M, current logCandidate, old M, active bool, depth int64, predecessorRoot string, modules []string, root string) (*logCandidate, Result) {
	p := current.payload
	seq, oldSeq, id := Int(p["seq"]), Int(old["max_seq"]), Str(p["log_id"])
	anchor := Obj(in["trusted_epoch_anchor"])
	anchorSeq := Int(anchor["seq"])
	anchorProofs := anchor["log_id"] == id && anchor["terminal"] == false && seq > anchorSeq && (old == nil || anchorSeq > oldSeq || !active && seq > anchorSeq+1 || oldSeq >= anchorSeq && !logHeadVerifiedByAnchor(old, anchor))
	var reference M
	var refSeq int64
	switch {
	case anchorProofs:
		reference, refSeq = anchor, anchorSeq
	case old != nil && seq > oldSeq:
		reference, refSeq = old, oldSeq
	}
	if proof, exists := in["head_inclusion_proof"]; exists && (reference == nil || !logInclusion(Str(reference["checkpoint_state_id"]), refSeq, seq, Obj(proof), Str(p["checkpoints_root"]))) {
		return nil, refused(logBadFrame)
	}
	if proof, exists := in["head_consistency_proof"]; exists && (reference == nil || !logBoundConsistency(Obj(proof), refSeq, seq, Str(reference["checkpoints_root"]), Str(p["checkpoints_root"]))) {
		return nil, refused(logBadFrame)
	}
	if old == nil || seq <= oldSeq {
		if in["reorg_prev_consistency_proof"] != nil || in["reorg_prev_checkpoint"] != nil || in["reorg_prev_checkpoint_txid"] != nil || in["reorg_prev_checkpoints_proof"] != nil {
			return nil, refused(logBadFrame)
		}
		return nil, admitted()
	}
	jump := seq > oldSeq+1 || oldSeq > 1 && len(Arr(old["checkpoints_peaks"])) == 0
	reorg := !active || in["reorg_prev_checkpoint"] != nil || in["reorg_prev_checkpoint_txid"] != nil || in["reorg_prev_checkpoints_proof"] != nil
	if anchorProofs && anchorSeq > oldSeq && jump && (!reorg || in["head_inclusion_proof"] == nil || anchorSeq > 1 && in["head_consistency_proof"] == nil) {
		return nil, refused(logBadFrame)
	}
	var ancestor *logCandidate
	if reorg {
		env := Obj(in["reorg_prev_checkpoint"])
		if logWire(env, "seallink-log-checkpoint/1", modules, root) != "" {
			return nil, refused(logBadFrame)
		}
		rp := Obj(env["payload"])
		pid, e := logScopedID(rp, predecessorRoot)
		if e != nil || pid != id || rp["log_id"] != id || rp["role"] != p["role"] || Int(rp["seq"]) != oldSeq {
			return nil, refused(logBadFrame)
		}
		rc, c := logAnchor(chain, env, Str(in["reorg_prev_checkpoint_txid"]), depth)
		if c != "" || rc.height > current.height || oldSeq == 1 && !logGenesis(rp) {
			return nil, refused(logBadFrame)
		}
		// Authentication of presented reorg evidence is read-only. No refusal
		// from a malformed or unauthenticated witness can poison a journal.
		opts := maps.Clone(in)
		delete(opts, "__issuer_journal")
		opts["__reorg_ancestor"] = true
		if c := logWalkChecked(opts, rc, depth, nil, modules, root); c != "" {
			return nil, refused(logBadFrame)
		}
		if r := logAuthRole(chain, rc, opts, modules, root); r.Verdict != "ADMIT" {
			return nil, refused(logBadFrame)
		}
		steps := seq - oldSeq - 1
		if !logCharge(in, steps) || logWalkSpine(chain, current, M{"txid": rc.txid, "vout": 1}, &steps, steps) != "" ||
			!logInclusion(rc.state, oldSeq, seq, Obj(in["reorg_prev_checkpoints_proof"]), Str(p["checkpoints_root"])) {
			return nil, refused(logBadFrame)
		}
		ancestor = &rc
		// All bindings succeeded. logObserve performs the atomic comparison
		// and closure after the caller authenticates the advancing checkpoint.
		if rc.state != old["checkpoint_state_id"] {
			return ancestor, admitted()
		}
	} else if jump && !logInclusion(Str(old["checkpoint_state_id"]), oldSeq, seq, Obj(in["head_inclusion_proof"]), Str(p["checkpoints_root"])) {
		return nil, refused(logBadFrame)
	}
	required := "head_consistency_proof"
	if reorg {
		required = "reorg_prev_consistency_proof"
	}
	old = logReorgFrontier(old, ancestor, active)
	for _, field := range []string{"head_consistency_proof", "reorg_prev_consistency_proof"} {
		proof, supplied := in[field]
		if field == "head_consistency_proof" && anchorProofs {
			continue
		}
		if supplied || field == required && (reorg || jump) && oldSeq > 1 {
			if !logBoundConsistency(Obj(proof), oldSeq, seq, Str(old["checkpoints_root"]), Str(p["checkpoints_root"])) {
				return nil, refused(logBadFrame)
			}
		}
	}
	return ancestor, admitted()
}

func logBoundConsistency(proof M, oldSeq, seq int64, oldRoot, newRoot string) bool {
	return lNum(proof["first"]) == oldSeq-1 && lNum(proof["second"]) == seq-1 &&
		VerifyCheckpointConsistency(oldSeq-1, seq-1, Arr(proof["hashes"]), oldRoot, newRoot)
}

type authenticatedTerminal struct {
	cp       logCandidate
	ancestor *logCandidate
}
