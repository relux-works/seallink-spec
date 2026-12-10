package seallink

// Epoch policy is scoped to its issuer, registration, role and immutable ID.
// The trusted state reference may omit the older epoch's payloads, but its
// indexed transaction and confirmation depth are independently observed.
func logEpoch(in, subject M, depth int64) (M, string) {
	a := Obj(in["trusted_epoch_anchor"])
	if _, present := in["trusted_epoch_anchor"]; !present {
		return nil, ""
	}
	if a == nil || (a["log_id"] == a["root_log_id"]) != (a["predecessor_log_id"] == nil) {
		return nil, logBadFrame
	}
	if pred := a["predecessor_log_id"]; pred != nil && pred != a["root_log_id"] && a["ancestor_log_ids"] == nil {
		return nil, logBadFrame
	}
	if v, present := a["ancestor_log_ids"]; present {
		ids := Arr(v)
		if len(ids) == 0 || ids[0] != a["root_log_id"] || ids[len(ids)-1] != a["predecessor_log_id"] {
			return nil, logBadFrame
		}
		for _, id := range ids {
			if id == a["log_id"] {
				return nil, logBadFrame
			}
		}
	}
	issuer := Obj(subject["issuer"])
	p := M{"issuer": issuer, "role": subject["role"], "network": subject["network"], "genesis": subject["genesis"], "genesis_seal_outpoint": a["genesis_seal_outpoint"]}
	if pred := a["predecessor_log_id"]; pred != nil {
		p["predecessor_log_id"] = pred
	}
	id, err := logScopedID(p, Str(a["predecessor_terminal_denials_root"]))
	if err != nil || id != a["log_id"] || a["issuer_name"] != issuer["name"] || !samePoint(Obj(a["issuer_registration"]), Obj(issuer["registration"])) {
		return nil, logBadFrame
	}
	ch := Obj(in["chain"])
	tx := Obj(Obj(ch["txs"])[Str(a["checkpoint_txid"])])
	if tx == nil && subject["log_id"] == a["log_id"] && in["__reorg_ancestor"] != true {
		if j, _ := in["__issuer_journal"].(*FencedJournal); j != nil {
			h := j.LogHead(id)
			if logSupersedingHead(ch, h, a) && Int(a["log_root_height"]) == Int(h["log_root_height"]) {
				return a, ""
			}
		}
	}
	if !activeRecord(ch, tx) || Int(ch["tip_height"])-Int(tx["confirmed_height"])+1 < depth {
		return nil, logBadFrame
	}
	seq, height := Int(a["seq"]), lNum(a["log_root_height"])
	if height <= 0 || height > lNum(tx["confirmed_height"]) ||
		seq == 1 && (a["checkpoints_root"] != lHex(CheckpointRoot(nil)) ||
			a["log_id"] == a["root_log_id"] && height != lNum(tx["confirmed_height"])) {
		return nil, logBadFrame
	}
	if _, code := logFrameAtZero(tx); code != "" {
		return nil, logBadFrame
	}
	if code := CheckWitness(ch, tx); code != "" {
		return nil, code
	}
	for _, key := range []string{"next_log_policy", "handover_next_policy"} {
		if pol := Obj(a[key]); pol != nil && !logOutputPolicy(tx, "1", pol) {
			return nil, logBadFrame
		}
	}
	return a, ""
}

func logSupersedingHead(ch, h, a M) bool {
	at, ok := Obj(ch["blocks"])[Str(h["block_hash"])]
	return ok && Int(at) == Int(h["confirmed_height"]) && Int(h["max_seq"]) > Int(a["seq"]) && h["tea_verified_at"] == a["checkpoint_state_id"] && h["role"] != nil && h["log_id"] == a["log_id"] && h["issuer_name"] == a["issuer_name"] && samePoint(Obj(h["issuer_registration"]), Obj(a["issuer_registration"]))
}

func logHeadVerifiedByAnchor(head, a M) bool {
	if head == nil || a == nil {
		return false
	}
	if head["tea_verified_at"] == a["checkpoint_state_id"] {
		return true
	}
	return Int(head["max_seq"]) == Int(a["seq"]) && head["checkpoint_txid"] == a["checkpoint_txid"] && head["checkpoint_state_id"] == a["checkpoint_state_id"] && head["denials_root"] == a["denials_root"] && head["checkpoints_root"] == a["checkpoints_root"]
}
func logAnchorMatches(a M, cp logCandidate) bool {
	for _, field := range []string{"next_log_policy", "handover_next_policy"} {
		if value, supplied := a[field]; supplied && !logEqual(value, cp.payload[field]) {
			return false
		}
	}
	return a["predecessor_log_id"] == cp.payload["predecessor_log_id"] && Int(a["seq"]) == Int(cp.payload["seq"]) && a["terminal"] == cp.payload["terminal"] && cp.txid == a["checkpoint_txid"] && cp.state == a["checkpoint_state_id"] && cp.payload["denials_root"] == a["denials_root"] && cp.payload["checkpoints_root"] == a["checkpoints_root"] && samePoint(Obj(cp.payload["genesis_seal_outpoint"]), Obj(a["genesis_seal_outpoint"]))
}

// Return the cold walk's stopping outpoint and exact remaining distance.
func logStop(in M, cp logCandidate, depth int64, journals ...*FencedJournal) (M, int64, string) {
	p := cp.payload
	a, code := logEpoch(in, p, depth)
	if code != "" {
		return nil, 0, code
	}
	if a == nil || a["log_id"] != p["log_id"] {
		return Obj(p["genesis_seal_outpoint"]), Int(p["seq"]) - 1, ""
	}
	if cp.txid == a["checkpoint_txid"] {
		if !logAnchorMatches(a, cp) {
			return nil, 0, logBadFrame
		}
		return Obj(p["prev_log_outpoint"]), 0, ""
	}
	if in["__reorg_ancestor"] == true && Int(p["seq"]) < Int(a["seq"]) {
		return Obj(p["genesis_seal_outpoint"]), Int(p["seq"]) - 1, ""
	}
	if a["terminal"] != false || Int(p["seq"]) <= Int(a["seq"]) {
		return nil, 0, logBadFrame
	}
	stop := M{"txid": a["checkpoint_txid"], "vout": 1}
	oldSeq, seq := Int(a["seq"]), Int(p["seq"])
	leaves := oldSeq - 1
	direct := seq == oldSeq+1
	if direct {
		if !samePoint(Obj(p["prev_log_outpoint"]), stop) {
			return nil, 0, logBadFrame
		}
		leaf := ckLeaf(uint64(leaves), strictHex(Str(a["checkpoint_state_id"]), 32))
		expectedRoot := leaf
		if leaves > 0 {
			expectedRoot = ckNode(strictHex(Str(a["checkpoints_root"]), 32), leaf)
		}
		if p["prev_checkpoint_id"] != a["checkpoint_state_id"] ||
			leaves&(leaves-1) == 0 && p["checkpoints_root"] != lHex(expectedRoot) {
			return nil, 0, "LOG_COMPROMISED"
		}
	}
	newerHead := false
	if len(journals) > 0 && journals[0] != nil {
		head := journals[0].LogHead(Str(p["log_id"]))
		h, found := Obj(Obj(in["chain"])["blocks"])[Str(head["block_hash"])]
		newerHead = found && lNum(h) == lNum(head["confirmed_height"]) && Int(head["max_seq"]) >= oldSeq && logHeadVerifiedByAnchor(head, a)
	}
	if in["__reorg_ancestor"] != true && !newerHead && (!direct || leaves&(leaves-1) != 0) {
		if !logInclusion(Str(a["checkpoint_state_id"]), oldSeq, seq, Obj(in["head_inclusion_proof"]), Str(p["checkpoints_root"])) ||
			(oldSeq > 1 || in["head_consistency_proof"] != nil) && !logBoundConsistency(Obj(in["head_consistency_proof"]), oldSeq, seq, Str(a["checkpoints_root"]), Str(p["checkpoints_root"])) {
			return nil, 0, logBadFrame
		}
	}
	return stop, seq - oldSeq - 1, ""
}

// A warm fraud/replay verifier may rely on the checked active journal head
// as a seal-chain induction point.
func logWalkChecked(in M, cp logCandidate, depth int64, j *FencedJournal, modules []string, root string) string {
	ch := Obj(in["chain"])
	stop, steps, code := logStop(in, cp, depth, j)
	if code == "LOG_COMPROMISED" {
		return logAnchorConflict(in, cp, j, modules, root)
	}
	if code != "" {
		return code
	}
	if j != nil {
		anchor := Obj(in["trusted_epoch_anchor"])
		cached := j.LogHead(Str(cp.payload["log_id"]))
		if anchor["log_id"] == cp.payload["log_id"] && !logSupersedingHead(ch, cached, anchor) {
			cached = nil
		}
		h := cached
		tx := Obj(Obj(ch["txs"])[Str(h["checkpoint_txid"])])
		if h != nil && activeRecord(ch, tx) && tx["block_hash"] == h["block_hash"] {
			switch {
			case cp.txid == h["checkpoint_txid"] && cp.state == h["checkpoint_state_id"] && Int(cp.payload["seq"]) == Int(h["max_seq"]):
				return ""
			case Int(cp.payload["seq"]) > Int(h["max_seq"]):
				frame, code := logFrameAtZero(tx)
				if code != "" || frame["commitment"] != h["checkpoint_id"] || !samePoint(Obj(h["next_log_outpoint"]), M{"txid": h["checkpoint_txid"], "vout": 1}) || !logOutputPolicy(tx, "1", Obj(h["next_log_policy"])) {
					return logBadFrame
				}
				steps = Int(cp.payload["seq"]) - Int(h["max_seq"]) - 1
				stop = Obj(h["next_log_outpoint"])
			}
		}
	}
	limit := int64(4096)
	left := limit
	if code := logWalkSpine(ch, cp, stop, &left, steps, j); code != "" {
		return code
	}
	if !logCharge(in, limit-left) {
		return logBadFrame
	}
	return ""
}

// Find the authenticated terminal state used to cross a handover. The head
// verifier independently authenticates this log as an ancestor of the target.
func logTerminalEvidence(in, candidate M, candidateID string, j *FencedJournal) (M, string) {
	p := Obj(candidate["payload"])
	id := Str(p["log_id"])
	for _, item := range Arr(in["predecessor_chain"]) {
		proof := Obj(item)
		env := Obj(proof["checkpoint"])
		t := Obj(env["payload"])
		if t["log_id"] == id && t["terminal"] == true {
			return t, Str(proof["checkpoint_txid"])
		}
	}
	sid, e := CheckpointStateID(p)
	if e != nil {
		return nil, ""
	}
	state := lHex(sid)
	if a := Obj(in["trusted_epoch_anchor"]); a != nil && a["log_id"] == id && a["checkpoint_txid"] == candidateID && a["checkpoint_state_id"] == state && a["denials_root"] == p["denials_root"] && p["terminal"] == true {
		return p, candidateID
	}
	if j != nil {
		h := j.LogHead(id)
		if h["terminal"] == true && h["issuer_name"] == Obj(p["issuer"])["name"] && samePoint(Obj(h["issuer_registration"]), Obj(Obj(p["issuer"])["registration"])) && h["role"] == p["role"] {
			if h["checkpoint_txid"] == candidateID && (h["checkpoint_state_id"] != state || Int(h["max_seq"]) != Int(p["seq"])) {
				return nil, ""
			}
			return M{"log_id": id, "seq": h["max_seq"], "checkpoints_root": h["checkpoints_root"]}, Str(h["checkpoint_txid"])
		}
	}
	return nil, ""
}

// An authenticated direct contradiction of the trusted state is durable.
// Check the issuer before letting a presenter cause a journal write.
func logAnchorConflict(in M, cp logCandidate, j *FencedJournal, modules []string, root string) string {
	ch := Obj(in["chain"])
	if r := logAuthRole(ch, cp, in, modules, root); r.Verdict != "ADMIT" {
		return r.Refusal
	}
	if j != nil {
		scope := ChainScope{Str(ch["network"]), Str(ch["genesis"])}
		body := M{"cause": "LOG_COMPROMISED", "subject": logSub(cp.payload), "observed_at": ch["now"], "observed_height": cp.height}
		if code := j.RecordClosure(scope, body, root); code != "" {
			return code
		}
	}
	return "LOG_COMPROMISED"
}
