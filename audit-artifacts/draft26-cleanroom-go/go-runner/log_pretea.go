package seallink

import "maps"

// The head consumes only the post-anchor prefix. Historical inclusion items
// independently authenticate the remaining terminal checkpoints.
func logSplitEvidence(in M, head M) ([]any, []any) {
	chain := Arr(in["predecessor_chain"])
	a := Obj(in["trusted_epoch_anchor"])
	if a == nil {
		return chain, nil
	}
	want := head["predecessor_log_id"]
	for i, item := range chain {
		if head["log_id"] == a["log_id"] || want == nil {
			return chain[:i], chain[i:]
		}
		p := Obj(Obj(Obj(item)["checkpoint"])["payload"])
		if p["log_id"] != want {
			return chain[:i], chain[i:]
		}
		if want == a["log_id"] {
			return chain[:i+1], chain[i+1:]
		}
		want = p["predecessor_log_id"]
	}
	return chain, nil
}

func logEarlier(a, p M) bool {
	id := Str(p["log_id"])
	return a != nil && id != "" && id != a["log_id"] && (a["root_log_id"] == id || a["predecessor_log_id"] == id || containsString(Arr(a["ancestor_log_ids"]), id))
}

// Authenticate each terminal from the TEA backwards. A cold hop names the
// preceding terminal via its genesis outpoint. Persisted heads may instead
// rely on their previously verified predecessor indices.
func logPreTerminal(in M, a M, cp logCandidate, head M, proof M, depth int64, mods []string, root string, j *FencedJournal) (string, Result) {
	chain := Obj(in["chain"])
	txs := Obj(chain["txs"])
	p := cp.payload
	target := Str(p["log_id"])
	_, evidence := logSplitEvidence(in, head)
	lid := Str(a["predecessor_log_id"])
	out := Obj(a["genesis_seal_outpoint"])
	dr := Str(a["predecessor_terminal_denials_root"])
	capH := Int(Obj(txs[Str(a["checkpoint_txid"])])["confirmed_height"])
	actor := Obj(p["issuer"])
	seen := map[string]bool{}
	for pos := 0; lid != ""; pos++ {
		if seen[lid] {
			return "", refused(logBadFrame)
		}
		seen[lid] = true
		if j != nil && j.Closure("LOG_COMPROMISED", M{"subject_kind": "log", "log_id": lid, "role": p["role"]}) != nil {
			return "", refused("LOG_COMPROMISED")
		}
		var h M
		var nextOut M
		var nextRoot string
		if pos < len(evidence) || pos == 0 && lid == target && cp.txid == out["txid"] {
			if pos >= 64 || !logCharge(in, 1) {
				return "", refused(logBadFrame)
			}
			env, txid := cp.env, cp.txid
			if pos < len(evidence) {
				entry := Obj(evidence[pos])
				env = Obj(entry["checkpoint"])
				txid = Str(entry["checkpoint_txid"])
			}
			q := Obj(env["payload"])
			tx := Obj(txs[txid])
			outpoint := M{"txid": txid, "vout": q["handover_next_vout"]}
			matchesEpoch := q["log_id"] == lid && q["role"] == p["role"] && logActorEqual(Obj(q["issuer"]), actor)
			matchesHandover := q["terminal"] == true && q["handover_next_policy"] != nil && Int(outpoint["vout"]) == 1 &&
				(out == nil || samePoint(out, outpoint)) && (dr == "" || q["denials_root"] == dr)
			onChain := q["network"] == chain["network"] && q["genesis"] == chain["genesis"] && activeRecord(chain, tx)
			if !matchesEpoch || !matchesHandover || !onChain || Int(tx["confirmed_height"]) > capH {
				return "", refused(logBadFrame)
			}
			if code := logWire(env, "seallink-log-checkpoint/1", mods, root); code != "" {
				return "", refused(logBadFrame)
			}
			c, code := logAnchor(chain, env, txid, depth)
			if code != "" {
				return "", refused(code)
			}
			if Int(q["seq"]) == 1 && !logGenesis(q) {
				return "", refused(logBadFrame)
			}
			nextOut = Obj(q["genesis_seal_outpoint"])
			nextRoot = Str(q["predecessor_terminal_denials_root"])
			if q["predecessor_log_id"] != nil && nextRoot == "" {
				switch {
				case pos+1 < len(evidence):
					nextRoot = Str(Obj(Obj(Obj(evidence[pos+1])["checkpoint"])["payload"])["denials_root"])
				case lid == target:
					nextRoot = Str(Obj(in["__history_item"])["predecessor_terminal_denials_root"])
					if nextRoot == "" {
						nextRoot = Str(p["predecessor_terminal_denials_root"])
					}
				case j != nil:
					nextRoot = Str(j.LogHead(Str(q["predecessor_log_id"]))["denials_root"])
				}
			}
			recomputed, err := logScopedID(q, nextRoot)
			if err != nil || recomputed != lid {
				return "", refused(logBadFrame)
			}
			if Int(q["seq"]) == 1 && q["predecessor_log_id"] != nil && q["denials_root"] != nextRoot {
				return "", refused(logBadFrame)
			}
			steps := Int(q["seq"]) - 1
			left := steps
			if !logCharge(in, steps) {
				return "", refused(logBadFrame)
			}
			if code := logWalkSpine(chain, c, nextOut, &left, steps, j); code != "" {
				return "", refused(code)
			}
			c.rootHeight = Int(a["log_root_height"])
			auth := maps.Clone(in)
			auth["__issuer_journal"] = j
			if r := logAuthRole(chain, c, auth, mods, root); r.Verdict != "ADMIT" {
				return "", r
			}
			h, _ = c.headBody()
		} else if j != nil {
			h = j.LogHead(lid)
			// The persisted terminal is already authenticated. Determine
			// whether its recorded block remains active using the same
			// height/hash predicate as a warm head in SPEC-05 §6.
			at, active := Obj(chain["blocks"])[Str(h["block_hash"])]
			next := Obj(h["handover_next_outpoint"])
			matchesEpoch := h["role"] == p["role"] && h["issuer_name"] == actor["name"] &&
				samePoint(Obj(h["issuer_registration"]), Obj(actor["registration"])) && Int(h["log_root_height"]) == Int(a["log_root_height"])
			matchesHandover := h["terminal"] == true && h["handover_next_policy"] != nil &&
				samePoint(next, M{"txid": h["checkpoint_txid"], "vout": 1}) && (out == nil || samePoint(next, out)) && (dr == "" || h["denials_root"] == dr)
			if !matchesEpoch || !matchesHandover || !active || lNum(at) != lNum(h["confirmed_height"]) || Int(h["confirmed_height"]) > capH {
				return "", refused(logBadFrame)
			}
		} else {
			return "", refused(logBadFrame)
		}
		capH = Int(h["confirmed_height"])
		if lid == target {
			n, seq := Int(h["max_seq"]), Int(p["seq"])
			if pos+1 < len(evidence) || cp.height > capH || seq > n || seq == n && (cp.state != h["checkpoint_state_id"] || cp.txid != h["checkpoint_txid"]) || seq < n && !logInclusion(cp.state, seq, n, proof, Str(h["checkpoints_root"])) {
				return "", refused(logBadFrame)
			}
			return Str(h["checkpoint_txid"]), admitted()
		}
		lid = Str(h["predecessor_log_id"])
		out = nextOut
		dr = nextRoot
	}
	return "", refused(logBadFrame)
}
