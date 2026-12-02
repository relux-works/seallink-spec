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
	if needed == "" {
		if len(evidence) != 0 {
			return "", nil, refused(logBadFrame)
		}
		return "", ancestors, ok
	}
	type node struct {
		head M
		cert *logCandidate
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
		if used < len(evidence) {
			if used >= 64 || !logCharge(in, 1) {
				return "", nil, refused(logBadFrame)
			}
			item := Obj(evidence[used])
			used++
			env := Obj(item["checkpoint"])
			p := Obj(env["payload"])
			if c := logWire(env, "seallink-log-checkpoint/1", mods, root); c != "" {
				return "", nil, refused(logBadFrame)
			}
			if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] || p["role"] != role || p["log_id"] != needed || !logActorEqual(Obj(p["issuer"]), actor) {
				return "", nil, refused(logBadFrame)
			}
			candidate, code := logAnchor(ch, env, Str(item["checkpoint_txid"]), depth)
			if code != "" {
				return "", nil, refused(code)
			}
			if res := logAuthRole(ch, candidate, in, mods, root); res.Verdict != "ADMIT" {
				return "", nil, res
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
		nodes = append(nodes, node{head, cert})
		if cert == nil {
			// The terminal head already authenticated every older handover on insertion.
			// Only an explicit older pin or an intervening closure requires looking
			// farther back through the journal's local predecessor index.
			if c := logCachedAncestry(j, needed, role, Str(in["expected_log_id"]), ancestors); c != "" {
				return "", nil, refused(c)
			}
			break
		}
		needed = Str(head["predecessor_log_id"])
	}
	if used != len(evidence) {
		return "", nil, refused(logBadFrame)
	}
	prevRoot := ""
	for i := len(nodes) - 1; i >= 0; i-- {
		n := nodes[i]
		if n.cert != nil {
			p := n.cert.payload
			id, e := logScopedID(p, prevRoot)
			if e != nil || id != p["log_id"] {
				return "", nil, refused(logBadFrame)
			}
			if Int(p["seq"]) == 1 && (!logGenesis(p) || prevRoot != "" && (p["predecessor_terminal_denials_root"] != prevRoot || p["denials_root"] != prevRoot)) {
				return "", nil, refused(logBadFrame)
			}
			steps := Int(p["seq"]) - 1
			if !logCharge(in, steps) {
				return "", nil, refused(logBadFrame)
			}
			if code := logFraudSealPath(ch, *n.cert, &steps, true); code != "" {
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
			if code := logObserve(j, ch, *n.cert, nil, root, false, nil); code != "" {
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
	if pin != "" && node.descendsFrom(j.logIndex[logIndexKey{role, pin}]) {
		ancestors[pin] = true
	}
	return ""
}
