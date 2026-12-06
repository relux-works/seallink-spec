package seallink

// resolveLogLineage consumes the presenter chain once (newest first), then
// authenticates terminal checkpoints from the oldest back to the child.
// A persisted predecessor is used only when its recorded anchor remains active.
func resolveLogLineage(in, child M, depth int64, mods []string, root string, j *FencedJournal) (string, map[string]bool, Result) {
	return logLineage(in, child, depth, mods, root, j, true)
}

// The Mode 4 verifier authenticates the lineage while independently testing
// whether the signed first checkpoint violates its inherited denial state.
func logLineage(in, child M, depth int64, mods []string, root string, j *FencedJournal, checkChildRoot bool) (string, map[string]bool, Result) {
	ok := Result{Verdict: "ADMIT"}
	ch := Obj(in["chain"])
	evidence := Arr(in["predecessor_chain"])
	if singleton := Obj(in["predecessor_terminal_checkpoint"]); singleton != nil {
		if len(evidence) != 0 {
			return "", nil, refused(logBadFrame)
		}
		evidence = []any{singleton}
	}
	ancestors := map[string]bool{}
	lid := Str(child["log_id"])
	needed := Str(child["predecessor_log_id"])
	if a, ok := in["trusted_epoch_anchor"]; ok && ValidateSchema(root, "schemas/log.schema.json#/$defs/TrustedEpochAnchor", a) != "" {
		return "", nil, refused(logBadFrame)
	}
	anchor, refusal := logEpoch(in, child, depth)
	if refusal != "" {
		return "", nil, refused(refusal)
	}
	anchorIDs := make(map[string]bool)
	anchorSeen := anchor != nil && anchor["log_id"] == lid
	if anchor != nil {
		for _, k := range []string{"log_id", "root_log_id", "predecessor_log_id"} {
			if id := Str(anchor[k]); id != "" {
				anchorIDs[id] = true
			}
		}
		for _, id := range Arr(anchor["ancestor_log_ids"]) {
			anchorIDs[Str(id)] = true
		}
		for id := range anchorIDs {
			if j != nil && j.Closure("LOG_COMPROMISED", M{"subject_kind": "log", "role": child["role"], "log_id": id}) != nil {
				return "", nil, refused("LOG_COMPROMISED")
			}
		}
		if anchorSeen && len(evidence) == 0 {
			return Str(anchor["predecessor_terminal_denials_root"]), anchorIDs, ok
		}
	}
	verifyPrefix := anchorSeen
	if needed == "" {
		if anchor != nil {
			return "", nil, refused(logBadFrame)
		}
		if len(evidence) != 0 {
			return "", nil, refused(logBadFrame)
		}
		return "", ancestors, ok
	}
	type node struct {
		head     M
		proof    M
		ancestor *logCandidate
		cert     *logCandidate
	}
	nodes := []node{}
	used := 0
	nextGenesis := Obj(child["genesis_seal_outpoint"])
	actor := Obj(child["issuer"])
	role := Str(child["role"])
	seen := map[string]bool{lid: true}
	for needed != "" {
		if seen[needed] {
			return "", nil, refused(logBadFrame)
		}
		seen[needed] = true
		ancestors[needed] = true
		sub := M{"subject_kind": "log", "log_id": needed, "role": role}
		if j != nil && j.Closure("LOG_COMPROMISED", sub) != nil {
			return "", nil, refused("LOG_COMPROMISED")
		}
		var head M
		var cert *logCandidate
		var evidenceItem M
		if anchor != nil && anchor["log_id"] == needed && used == len(evidence) {
			if anchor["terminal"] != true || anchor["handover_next_policy"] == nil || !samePoint(nextGenesis, M{"txid": anchor["checkpoint_txid"], "vout": 1}) {
				return "", nil, refused(logBadFrame)
			}
			anchorSeen = true
			nodes = append(nodes, node{head: M{"denials_root": anchor["denials_root"]}})
			break
		}
		if used < len(evidence) {
			if used >= 64 || !logCharge(in, 1) {
				return "", nil, refused(logBadFrame)
			}
			item := Obj(evidence[used])
			evidenceItem = item
			used++
			env := Obj(item["checkpoint"])
			p := Obj(env["payload"])
			if c := logWire(env, "seallink-log-checkpoint/1", mods, root); c != "" {
				return "", nil, refused(logBadFrame)
			}
			if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] || p["role"] != role || p["log_id"] != needed || !logActorEqual(Obj(p["issuer"]), actor) {
				return "", nil, refused(logBadFrame)
			}
			if anchor != nil && anchor["log_id"] == needed && anchor["terminal"] == true && item["checkpoint_txid"] != anchor["checkpoint_txid"] {
				return "", nil, refused(logBadFrame)
			}
			candidate, code := logAnchor(ch, env, Str(item["checkpoint_txid"]), depth)
			// An unanchored or insufficiently confirmed terminal cannot establish
			// the parent of the child. The child's own anchor errors remain distinct.
			if code == "CRED_ANCHOR_MISSING" || code == "CHAIN_DEPTH_INSUFFICIENT" {
				return "", nil, refused(logBadFrame)
			}
			if code != "" {
				return "", nil, refused(code)
			}

			cert = &candidate
			head, _ = candidate.headBody()
		} else if j != nil {
			head = j.LogHead(needed)
		}
		if head == nil || head["terminal"] != true || head["role"] != role || head["issuer_name"] != actor["name"] || !logEqual(head["issuer_registration"], actor["registration"]) || head["handover_next_policy"] == nil {
			return "", nil, refused(logBadFrame)
		}
		if nextGenesis != nil && !samePoint(Obj(head["handover_next_outpoint"]), nextGenesis) {
			return "", nil, refused(logBadFrame)
		}
		txid := Str(head["checkpoint_txid"])
		tx := Obj(Obj(ch["txs"])[txid])
		if !activeRecord(ch, tx) || tx["block_hash"] != head["block_hash"] || Int(ch["tip_height"])-Int(tx["confirmed_height"])+1 < depth {
			return "", nil, refused(logBadFrame)
		}
		if !logOutputPolicy(tx, "1", Obj(head["handover_next_policy"])) {
			return "", nil, refused(logBadFrame)
		}
		f, c := logFrameAtZero(tx)
		if c != "" || f["commitment"] != head["checkpoint_id"] {
			return "", nil, refused(logBadFrame)
		}
		if c := CheckWitness(ch, tx); c != "" {
			return "", nil, refused(c)
		}
		nextGenesis = nil
		if cert != nil {
			nextGenesis = Obj(cert.payload["genesis_seal_outpoint"])
		}
		nodes = append(nodes, node{head: head, cert: cert, proof: evidenceItem})
		if cert == nil {
			// The terminal head already authenticated every older handover on insertion.
			// Only an explicit older pin or an intervening closure requires looking
			// farther back through the journal's local predecessor index.
			if rootID := Str(head["root_log_id"]); rootID != "" {
				ancestors[rootID] = true
			}
			if c := logCachedAncestry(j, needed, role, Str(in["expected_log_id"]), ancestors); c != "" {
				return "", nil, refused(c)
			}
			break
		}
		if anchor != nil && anchor["log_id"] == needed {
			anchorSeen = true
			if cert.txid == anchor["checkpoint_txid"] && !logAnchorMatches(anchor, *cert) {
				return "", nil, refused(logBadFrame)
			}
			if used == len(evidence) {
				break
			}
			verifyPrefix = true
		}
		needed = Str(head["predecessor_log_id"])
	}
	if used != len(evidence) {
		return "", nil, refused(logBadFrame)
	}
	prevRoot := ""
	if anchor != nil {
		if !anchorSeen {
			return "", nil, refused(logBadFrame)
		}
		if verifyPrefix {
			bottom := nodes[len(nodes)-1]
			if bottom.head["predecessor_log_id"] != nil || bottom.head["log_id"] != anchor["root_log_id"] {
				return "", nil, refused(logBadFrame)
			}
			if ids := Arr(anchor["ancestor_log_ids"]); ids != nil {
				// A supplied full prefix also authenticates the order of the
				// declared ancestors. Compare it from the oldest epoch upward.
				at := 0
				for i := len(nodes) - 1; i >= 0 && nodes[i].head["log_id"] != anchor["log_id"]; i-- {
					if at >= len(ids) || nodes[i].head["log_id"] != ids[at] {
						return "", nil, refused(logBadFrame)
					}
					at++
				}
				if at != len(ids) {
					return "", nil, refused(logBadFrame)
				}
			}
		} else {
			prevRoot = Str(anchor["predecessor_terminal_denials_root"])
		}
		for id := range anchorIDs {
			ancestors[id] = true
		}
	}
	// For a compact proof the policy authenticates the older IDs. A supplied
	// prefix authenticates them one epoch at a time from its verified root.
	verifiedIDs := map[string]bool{}
	if !verifyPrefix {
		for id := range anchorIDs {
			verifiedIDs[id] = true
		}
	}
	for i := len(nodes) - 1; i >= 0; i-- {
		n := nodes[i]
		if n.cert != nil {
			p := n.cert.payload
			verifiedIDs[Str(p["log_id"])] = true
			opts := logProofSuffix(in, p)
			opts["__seal_lineage"] = verifiedIDs
			if res := logAuthRole(ch, *n.cert, opts, mods, root); res.Verdict != "ADMIT" {
				return "", nil, res
			}
			id, e := logScopedID(p, prevRoot)
			if e != nil || id != p["log_id"] {
				return "", nil, refused(logBadFrame)
			}
			if Int(p["seq"]) == 1 && (!logGenesis(p) || prevRoot != "" && (p["predecessor_terminal_denials_root"] != prevRoot || p["denials_root"] != prevRoot)) {
				return "", nil, refused(logBadFrame)
			}
			if j != nil {
				old := j.LogHead(Str(p["log_id"]))
				h, exists := Obj(ch["blocks"])[Str(old["block_hash"])]
				active := exists && lNum(h) == lNum(old["confirmed_height"])
				opts := logProofSuffix(in, p)
				for _, k := range []string{"head_inclusion_proof", "head_consistency_proof", "reorg_prev_consistency_proof", "reorg_prev_checkpoint", "reorg_prev_checkpoint_txid", "reorg_prev_checkpoints_proof"} {
					delete(opts, k)
				}
				logForwardCatchup(opts, n.proof)
				ancestor, r := logCatchup(opts, ch, *n.cert, old, active, depth, prevRoot, mods, root)
				if r.Verdict != "ADMIT" {
					return "", nil, r
				}
				nodes[i].ancestor = ancestor
			}
			if code := logWalkChecked(opts, *n.cert, depth, j); code != "" {
				return "", nil, refused(code)
			}

		}
		prevRoot = Str(n.head["denials_root"])
		if len(strictHex(prevRoot, 32)) != 32 {
			return "", nil, refused(logBadFrame)
		}
	}
	if checkChildRoot && Int(child["seq"]) == 1 && (child["predecessor_terminal_denials_root"] != prevRoot || child["denials_root"] != prevRoot) {
		return "", nil, refused(logBadFrame)
	}
	derived, e := logScopedID(child, prevRoot)
	if e != nil || derived != lid {
		return "", nil, refused(logBadFrame)
	}
	if pin := Str(in["expected_log_id"]); pin != "" && pin != lid && !ancestors[pin] {
		return "", nil, refused(logBadFrame)
	}
	for _, n := range nodes {
		if n.cert != nil {
			if code := logObserve(j, ch, *n.cert, n.ancestor, root, false, nil); code != "" {
				return "", nil, refused(code)
			}
		}
	}
	return prevRoot, ancestors, ok
}

func logCachedAncestry(j *FencedJournal, id, role, pin string, ancestors map[string]bool) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	node := j.logIndex[logIndexKey{role, id}]
	if node == nil || node.invalid {
		return logBadFrame
	}
	if node.blocked {
		return "LOG_COMPROMISED"
	}
	// This walks only the authenticated in-memory predecessor index. RPC
	// work is still constant and all historical freeze scopes reach the issuer.
	head := j.logHeads[id]
	for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
		if h := j.logHeads[ancestor.id]; h != nil {
			if h["terminal"] != true || h["role"] != role || h["issuer_name"] != head["issuer_name"] ||
				!samePoint(Obj(h["issuer_registration"]), Obj(head["issuer_registration"])) || h["handover_next_policy"] == nil {
				return logBadFrame
			}
		}
		ancestors[ancestor.id] = true
	}
	if pin != "" && node.descendsFrom(j.logIndex[logIndexKey{role, pin}]) {
		ancestors[pin] = true
	}
	return ""
}

// Called only after authenticating the presented predecessor chain. An epoch
// pin inside a pruned lineage does not reveal an earlier genesis log ID.
func logVerifiedRoot(in, p M, j *FencedJournal) string {
	if a := Obj(in["trusted_epoch_anchor"]); a != nil {
		return Str(a["root_log_id"])
	}
	pred := Str(p["predecessor_log_id"])
	if pred == "" {
		return Str(p["log_id"])
	}
	evidence := Arr(in["predecessor_chain"])
	if one := Obj(in["predecessor_terminal_checkpoint"]); one != nil {
		evidence = []any{one}
	}
	if n := len(evidence); n > 0 {
		last := Obj(Obj(Obj(evidence[n-1])["checkpoint"])["payload"])
		pred = Str(last["predecessor_log_id"])
		if pred == "" {
			return Str(last["log_id"])
		}
	}
	if a := Obj(in["trusted_epoch_anchor"]); a != nil && a["log_id"] == pred && a["predecessor_log_id"] == nil {
		return pred
	}
	if j != nil {
		return Str(j.LogHead(pred)["root_log_id"])
	}
	return ""
}
