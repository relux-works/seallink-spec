package seallink

// Resolve the founding checkpoint, whose confirmation height is independent of
// the age of the funding UTXO. A previously authenticated epoch or journal head
// carries the same height across handovers without any pre-anchor lookups.
func logRootHeight(in M, cp logCandidate, j *FencedJournal) (int64, string) {
	p, chain := cp.payload, Obj(in["chain"])
	height, _ := in["__log_root_height"].(int64)
	bind := func(observed int64) bool {
		if observed <= 0 || height != 0 && height != observed {
			return false
		}
		height = observed
		return true
	}
	if a := Obj(in["trusted_epoch_anchor"]); a != nil && !bind(lNum(a["log_root_height"])) {
		return 0, logBadFrame
	}
	if p["predecessor_log_id"] == nil && Int(p["seq"]) == 1 && !bind(cp.height) {
		return 0, logBadFrame
	}
	for _, id := range []string{Str(p["log_id"]), Str(p["predecessor_log_id"])} {
		if j == nil || id == "" {
			continue
		}
		head := j.LogHead(id)
		at, active := Obj(chain["blocks"])[Str(head["block_hash"])]
		if active && lNum(at) == lNum(head["confirmed_height"]) {
			if !bind(lNum(head["log_root_height"])) ||
				head["predecessor_log_id"] == nil && Int(head["max_seq"]) == 1 && !bind(lNum(head["confirmed_height"])) {
				return 0, logBadFrame
			}
		}
	}
	if height > 0 {
		return height, ""
	}
	if p["predecessor_log_id"] != nil {
		// resolveLogLineage authenticates the supplied ancestry bottom-up.
		chainProof := Arr(in["predecessor_chain"])
		if one := Obj(in["predecessor_terminal_checkpoint"]); one != nil {
			chainProof = []any{one}
		}
		if len(chainProof) == 0 {
			return 0, logBadFrame
		}
		item := Obj(chainProof[len(chainProof)-1])
		p = Obj(Obj(item["checkpoint"])["payload"])
		if p["predecessor_log_id"] != nil {
			if j != nil {
				if h := lNum(j.LogHead(Str(p["predecessor_log_id"]))["log_root_height"]); h > 0 {
					return h, ""
				}
			}
			return 0, logBadFrame
		}
	}
	// In the normalized ChainView the founding transaction is the unique
	// confirmed active 0x14 spender of the immutable root genesis outpoint.
	point := Obj(p["genesis_seal_outpoint"])
	for _, raw := range Obj(chain["txs"]) {
		tx := Obj(raw)
		if !activeRecord(chain, tx) || !logSpends(tx, point) {
			continue
		}
		if _, code := logFrameAtZero(tx); code != "" || height != 0 {
			return 0, logBadFrame
		}
		height = lNum(tx["confirmed_height"])
	}
	if height <= 0 {
		return 0, logBadFrame
	}
	return height, ""
}

// Return the most restrictive live cutoff for this issuer and authenticated
// lineage. An unbounded closure and any number of narrower segment closures
// can coexist and only scopes covering this log's birth height apply.
func (j *FencedJournal) logSealCutoff(name string, reg M, ids map[string]bool, height int64) (int64, string, int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	cutoff, floor := int64(-1), int64(-1)
	var scope string
	for _, entry := range j.closures {
		sub := Obj(entry["subject"])
		id := Str(sub["log_id"])
		minimum := lNum(sub["min_log_root_height"])
		if entry["cause"] != "CRED_ISSUER_CLOSED" || sub["subject_kind"] != "log_seal" || sub["name"] != name || !samePoint(Obj(sub["registration"]), reg) || !ids[id] || minimum > height {
			continue
		}
		h := lNum(sub["cutoff_height"])
		if h >= 0 && (cutoff < 0 || h < cutoff || h == cutoff && (minimum < floor || minimum == floor && id < scope)) {
			cutoff, scope, floor = h, id, minimum
		}
	}
	return cutoff, scope, floor
}
