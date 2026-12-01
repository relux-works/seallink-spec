package seallink

import (
	"encoding/hex"
	"maps"
	"math/bits"
)

// The fraud verifier authenticates the signed anchor, role and seal path
// without applying the very sequence/root invariant a Mode 4 proof disputes.
func logFraudSealPath(chain M, cp logCandidate, limit *int64, checkCount bool) string {
	gen := Obj(cp.payload["genesis_seal_outpoint"])
	prev := Obj(cp.payload["prev_log_outpoint"])
	txs := Obj(chain["txs"])
	lastHeight := cp.height
	seen := map[string]bool{}
	var hops int64
	for !samePoint(prev, gen) {
		if *limit <= 0 || lNum(prev["vout"]) != 1 {
			return logBadFrame
		}
		*limit--
		id := Str(prev["txid"])
		if seen[id] {
			return logBadFrame
		}
		seen[id] = true
		tx := Obj(txs[id])
		if !activeRecord(chain, tx) || Int(tx["confirmed_height"]) > lastHeight {
			return logBadFrame
		}
		if _, code := logFrameAtZero(tx); code != "" {
			return logBadFrame
		}
		if code := CheckWitness(chain, tx); code != "" {
			return code
		}
		output := Obj(Obj(tx["outputs"])["1"])
		if output == nil || output["script_pubkey_hex"] == "51024e73" {
			return logBadFrame
		}
		var candidate M
		for _, v := range Arr(tx["inputs"]) {
			i := Obj(v)
			q := M{"txid": i["prev_txid"], "vout": i["prev_vout"]}
			if samePoint(q, gen) {
				candidate = q
				break
			}
			if lNum(q["vout"]) == 1 {
				pred := Obj(txs[Str(q["txid"])])
				if _, code := logFrameAtZero(pred); code == "" {
					if candidate != nil {
						return logBadFrame
					}
					candidate = q
				}
			}
		}
		if candidate == nil {
			return logBadFrame
		}
		prev = candidate
		lastHeight = Int(tx["confirmed_height"])
		hops++
	}
	if checkCount && hops != Int(cp.payload["seq"])-1 {
		return logBadFrame
	}
	return ""
}

func logFraudStates(f M, cp map[string]logCandidate, in M, modules []string, root string) Result {
	mode := Str(f["fraud_mode"])
	a, b := cp["cp_a"], cp["cp_b"]
	if mode == "invalid_checkpoint_chain" {
		next := cp["cp_next"]
		p := next.payload
		n := Int(p["seq"])
		if n == 1 {
			if !samePoint(Obj(p["prev_log_outpoint"]), Obj(p["genesis_seal_outpoint"])) {
				return refused(logBadFrame)
			}
			if p["checkpoints_root"] != logPeakRoot(nil) || Int(p["cumulative_entries_count"]) != Int(p["batch_count"]) {
				return Result{Verdict: "ADMIT"}
			}
			return refused(logBadFrame)
		}
		prev, ok := cp["cp_prev"]
		if !ok || !samePoint(Obj(p["prev_log_outpoint"]), M{"txid": prev.txid, "vout": 1}) || prev.payload["log_id"] != p["log_id"] {
			return refused(logBadFrame)
		}
		// Validate supplied peaks BEFORE using their claimed contradiction.
		peaks, has := f["peaks"]
		var hashes [][]byte
		if has {
			nLeaves := n - 2
			if nLeaves < 0 || len(Arr(peaks)) != bits.OnesCount64(uint64(nLeaves)) {
				return refused(logBadFrame)
			}
			for _, v := range Arr(peaks) {
				h := strictHex(Str(v), 32)
				if h == nil {
					return refused(logBadFrame)
				}
				hashes = append(hashes, h)
			}
			if logPeakRoot(hashes) != Str(prev.payload["checkpoints_root"]) {
				return refused(logBadFrame)
			}
		}
		if !logCheckLink(prev, next) {
			return Result{Verdict: "ADMIT"}
		}
		if has {
			last := ckLeaf(uint64(n-2), strictHex(prev.state, 32))
			for count := n - 2; count&1 != 0; count >>= 1 {
				last = ckNode(hashes[len(hashes)-1], last)
				hashes = hashes[:len(hashes)-1]
			}
			if logPeakRoot(append(hashes, last)) != Str(p["checkpoints_root"]) {
				return Result{Verdict: "ADMIT"}
			}
		}
		return refused(logBadFrame)
	}
	if a.payload != nil {
		if a.payload["log_id"] != b.payload["log_id"] {
			return incomplete("predecessor log fraud inclusion")
		}
		if a.txid == b.txid {
			if !logEqual(a.env, b.env) || mode != "revocation_omission" {
				return refused(logBadFrame)
			}
		} else if !logInclusion(a.state, Int(a.payload["seq"]), Int(b.payload["seq"]), Obj(f["checkpoints_proof"]), Str(b.payload["checkpoints_root"])) {
			return refused(logBadFrame)
		}
	}
	if f["rec_b_inclusion"] != nil {
		return incomplete("historical state-record introduction authentication")
	}
	var left, sa, sb M
	if mode == "revocation_omission" {
		left = Obj(f["revocation"])
		lp := Obj(left["payload"])
		sb = Obj(f["smt_proof"])
		addr, err := logJCSHash(left)
		if err != nil {
			return refused(logBadFrame)
		}
		digest := hex.EncodeToString(taggedBytes("seallink-log-entry/1", []byte{2}, strictHex(addr, 32)))
		proof := Obj(f["batch_proof"])
		if proof["leaf_digest"] != digest || !validBatchProof(proof, Str(a.payload["batch_root"])) || lp["type"] != "seallink-log-revocation/1" {
			return refused(logBadFrame)
		}
	} else if mode == "illegal_reversion" {
		left = Obj(f["rec_a"])
		sa = Obj(f["smt_proof_a"])
		sb = Obj(f["smt_proof_b"])
		if a.payload != nil {
			if !VerifySmtProof(sa, strictHex(Str(a.payload["denials_root"]), 32)) || sa["key_str"] != sb["key_str"] {
				return refused(logBadFrame)
			}
			if sa["state"] == "included" {
				addr, e := logJCSHash(left)
				if e != nil || left == nil || sa["value"] != addr {
					return refused(logBadFrame)
				}
			} else if left != nil {
				return refused(logBadFrame)
			}
		} else if Int(b.payload["seq"]) != 1 || sa != nil || left != nil {
			return refused(logBadFrame)
		}
	} else {
		return refused(logBadFrame)
	}
	if !VerifySmtProof(sb, strictHex(Str(b.payload["denials_root"]), 32)) {
		return refused(logBadFrame)
	}
	if left != nil {
		lp := Obj(left["payload"])
		if lp["log_id"] != a.payload["log_id"] || lp["role"] != f["role"] || lp["genesis"] != f["genesis"] || lp["network"] != f["network"] || lp["denial_key"] != sb["key_str"] || !logActorEqual(Obj(lp["issuer"]), Obj(a.payload["issuer"])) {
			return refused(logBadFrame)
		}
		// A batch omission must concern an authentic revocation, not an
		// invalid record submitted by a third party.
		if mode == "revocation_omission" {
			r := logDocumentIssuer(in, left, Obj(lp["issuer"]), Str(f["role"]), a.height, false, modules, root, nil)
			if r.Verdict != "ADMIT" {
				return r
			}
		}
	}
	if sb["state"] == "absent" {
		if left != nil {
			return Result{Verdict: "ADMIT"}
		}
		return refused(logBadFrame)
	}
	right := Obj(f["rec_b"])
	rp := Obj(right["payload"])
	addr, e := logJCSHash(right)
	if f["rec_b_raw_hex"] != nil {
		return incomplete("committed raw-record validity determination")
	}
	if right == nil || e != nil || sb["value"] != addr {
		return refused(logBadFrame)
	}
	if mode == "illegal_reversion" && left == nil {
		if a.payload != nil && Int(b.payload["seq"]) != Int(a.payload["seq"])+1 {
			return refused(logBadFrame)
		}
		if rp["type"] != "seallink-log-revocation/1" || Int(rp["state_seq"]) != 1 {
			return Result{Verdict: "ADMIT"}
		}
	} else {
		lp := Obj(left["payload"])
		leftID, _ := logJCSHash(left)
		if addr == leftID {
			return refused(logBadFrame)
		}
		if Int(rp["state_seq"]) <= Int(lp["state_seq"]) {
			return Result{Verdict: "ADMIT"}
		}
		if mode == "illegal_reversion" && Int(rp["state_seq"]) == Int(lp["state_seq"])+1 && rp["prev_record_id"] != leftID {
			return Result{Verdict: "ADMIT"}
		}
	}
	return incomplete("conclusive fraud across the full historical policy interval")
}

func logPeakRoot(peaks [][]byte) string {
	r := taggedBytes("seallink-log-ckpt-empty/1")
	if n := len(peaks); n > 0 {
		r = peaks[n-1]
		for i := n - 2; i >= 0; i-- {
			r = ckNode(peaks[i], r)
		}
	}
	return hex.EncodeToString(r)
}

func logVerifyFraud(in M, modules []string, root string) Result {
	f, ch := Obj(in["fraud"]), Obj(in["chain"])
	var j *FencedJournal
	if c := logWire(f, "seallink-log-fraud/1", modules, root); c != "" {
		return refused(c)
	}
	if c := ObserveChain(ch, in); c != "" {
		return refused(c)
	}
	if f["network"] != ch["network"] || f["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	if seed := Obj(in["journal"]); seed != nil {
		var code string
		j, code = JournalFromSeed(seed, journalRunnerScope(in), root)
		if code != "" {
			return refused(code)
		}
		if code = j.Check(journalRunnerScope(in)); code != "" {
			return refused(code)
		}
	}
	if f["predecessor_log_id"] == nil && len(Arr(f["predecessor_chain"])) > 0 {
		return refused(logBadFrame)
	}
	limit := defaultNum(in, "max_total_0x14_steps", 16384)
	depth := max(int64(1), defaultNum(in, "operator_min_depth", 1))
	cp := map[string]logCandidate{}
	for _, key := range []string{"cp_b", "cp_next", "cp_a", "cp_prev"} {
		env := Obj(f[key])
		if env == nil {
			continue
		}
		p := Obj(env["payload"])
		if p["role"] != f["role"] || p["network"] != f["network"] || p["genesis"] != f["genesis"] {
			return refused(logBadFrame)
		}
		if key == "cp_b" || key == "cp_next" {
			if p["log_id"] != f["log_id"] || !logEqual(p["genesis_seal_outpoint"], f["genesis_seal_outpoint"]) {
				return refused(logBadFrame)
			}
		}
		cert, c := logAnchor(ch, env, Str(f[key+"_txid"]), depth)
		if c != "" {
			return refused(c)
		}
		if p["predecessor_log_id"] != nil || f["predecessor_log_id"] != nil {
			return incomplete("fraud predecessor handover certificate")
		}
		id, e := logScopedID(p, "")
		if e != nil || id != Str(f["log_id"]) || id != Str(p["log_id"]) {
			return refused(logBadFrame)
		}
		cp[key] = cert
		if code := logFraudSealPath(ch, cert, &limit, key != "cp_next"); code != "" {
			return refused(code)
		}
		if r := logAuthRole(ch, cert, in, modules, root); r.Verdict != "ADMIT" {
			return r
		}
	}
	r := logFraudStates(f, cp, in, modules, root)
	if r.Verdict != "ADMIT" {
		return r
	}
	if j != nil {
		body := M{"cause": "LOG_COMPROMISED", "subject": logSub(f), "observed_at": ch["now"]}
		if c := j.RecordClosure(journalRunnerScope(in), body, root); c != "" {
			return refused(c)
		}
		if t := Obj(in["post_fraud_ticket"]); t != nil {
			opts := maps.Clone(in)
			opts["ticket"] = t
			opts["policy"] = in["post_fraud_policy"]
			return logTicket(opts, modules, root, j)
		}
		if rel := Obj(in["post_fraud_release"]); rel != nil {
			opts := maps.Clone(in)
			opts["release"] = rel
			opts["log_ctx"] = in["post_fraud_log_ctx"]
			return logDocumentRun(logDocuments["release"], opts, modules, root, j)
		}
	}
	return r
}
