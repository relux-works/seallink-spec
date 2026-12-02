package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math/bits"
)

// The fraud verifier authenticates the signed anchor, role and seal path
// without applying the very sequence/root invariant a Mode 4 proof disputes.
func logFraudSealPath(chain M, cp logCandidate, limit *int64, checkCount bool) string {
	expected := int64(-1)
	if checkCount {
		expected = Int(cp.payload["seq"]) - 1
	}
	return logWalkSpine(chain, cp, Obj(cp.payload["genesis_seal_outpoint"]), limit, expected)
}

func logWalkSpine(chain M, cp logCandidate, gen M, limit *int64, expected int64) string {
	if gen == nil {
		return logBadFrame
	}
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
	if expected >= 0 && hops != expected {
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
			predRoot := Str(in["__verified_predecessor_denials"])
			if p["predecessor_log_id"] != nil && (p["denials_root"] != predRoot || p["predecessor_terminal_denials_root"] != predRoot) {
				return admitted()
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
		ancestor, ancestorID := b.payload, b.txid
		if a.payload["log_id"] != b.payload["log_id"] {
			ancestor = nil
			for _, item := range Arr(f["predecessor_chain"]) {
				node := Obj(item)
				p := Obj(Obj(node["checkpoint"])["payload"])
				if p["log_id"] == a.payload["log_id"] {
					ancestor, ancestorID = p, Str(node["checkpoint_txid"])
					break
				}
			}
			if ancestor == nil {
				return refused(logBadFrame)
			}
		}
		if a.txid == ancestorID {
			if a.payload["log_id"] == b.payload["log_id"] && (!logEqual(a.env, b.env) || mode != "revocation_omission") {
				return refused(logBadFrame)
			}
		} else if !logInclusion(a.state, Int(a.payload["seq"]), Int(ancestor["seq"]), Obj(f["checkpoints_proof"]), Str(ancestor["checkpoints_root"])) {
			return refused(logBadFrame)
		}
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
	if sb["state"] == "absent" && f["rec_b_inclusion"] != nil {
		return refused(logBadFrame)
	}
	if sb["state"] == "absent" {
		if left != nil {
			return Result{Verdict: "ADMIT"}
		}
		return refused(logBadFrame)
	}
	var raw []byte
	right := Obj(f["rec_b"])
	if rawHex, ok := f["rec_b_raw_hex"]; ok {
		var err error
		raw, err = hex.DecodeString(Str(rawHex))
		digest := sha256.Sum256(raw)
		if err != nil || hex.EncodeToString(digest[:]) != sb["value"] {
			return refused(logBadFrame)
		}
		right, _ = ParseJCS(raw)
	} else if addr, e := logJCSHash(right); e != nil || right == nil || addr != sb["value"] {
		return refused(logBadFrame)
	}
	addr := Str(sb["value"])
	rp := Obj(right["payload"])
	kind := Str(rp["type"])
	seqA, seqB := Int(a.payload["seq"]), Int(b.payload["seq"])
	end := b.height
	proof := Obj(f["rec_b_inclusion"])
	sameLog := a.payload["log_id"] == b.payload["log_id"]
	adjacent := sameLog && seqB == seqA+1
	if proof != nil {
		pp := Obj(Obj(proof["checkpoint"])["payload"])
		n := Int(pp["seq"])
		if pp["log_id"] != b.payload["log_id"] || n < 1 || n > seqB || sameLog && (n < seqA || n == seqA && mode != "revocation_omission") {
			return refused(logBadFrame)
		}
		intro, r := logRecordIntro(in, proof, right, b.env, b.txid, modules, root)
		if r.Verdict != "ADMIT" {
			return refused(logBadFrame)
		}
		end = intro
	}
	if mode == "illegal_reversion" && a.payload != nil && left == nil && !adjacent && (proof == nil || !sameLog || Int(Obj(Obj(proof["checkpoint"])["payload"])["seq"]) != seqA+1) {
		return refused(logBadFrame)
	}
	if right == nil || (kind != "seallink-log-revocation/1" && kind != "seallink-log-reinstatement/1") || logWire(right, kind, modules, root) != "" {
		if raw == nil || mode == "illegal_reversion" && !adjacent && seqB != 1 && proof == nil {
			return refused(logBadFrame)
		}
		return admitted()
	}

	if mode == "illegal_reversion" && left == nil {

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
	if mode == "illegal_reversion" && !adjacent && seqB != 1 && proof == nil {
		return refused(logBadFrame)
	}
	validID := rp["log_id"] == b.payload["log_id"]
	for _, x := range Arr(f["predecessor_chain"]) {
		if Obj(Obj(Obj(x)["checkpoint"])["payload"])["log_id"] == rp["log_id"] {
			validID = true
		}
	}
	if !validID || rp["role"] != f["role"] || rp["genesis"] != f["genesis"] || rp["network"] != f["network"] || rp["denial_key"] != sb["key_str"] || !logActorEqual(Obj(rp["issuer"]), Obj(b.payload["issuer"])) {
		return admitted()
	}
	issuer := Obj(b.payload["issuer"])
	line := originLines(Obj(in["chain"]))[originPoint(issuer["registration"])]
	if line.name != issuer["name"] || line.first() == nil || !line.complete(end) {
		return refused("NAME_HISTORY_UNAVAILABLE")
	}
	start := a.height
	if a.payload == nil {
		start = Int(line.first()["confirmed_height"])
	}
	if start > end {
		return refused(logBadFrame)
	}
	heights := []int64{start}
	for _, update := range line.updates() {
		h := Int(Obj(update)["confirmed_height"])
		if h > start && h <= end {
			heights = append(heights, h)
		}
	}
	for _, h := range heights {
		r := logDocumentIssuer(in, right, Obj(rp["issuer"]), Str(f["role"]), h, false, modules, root, nil)
		if r.Verdict == "ADMIT" {
			return refused(logBadFrame)
		}
		switch r.Refusal {
		case "WIRE_SIGNATURE", "NAME_OWNER_MISMATCH", "NAME_ROLE_CHANGED", "CRED_ISSUER_CLOSED", "NAME_NOT_FOUND", "NAME_VALUE_INVALID":
		default:
			return r
		}
	}
	return admitted()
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
	in = logWithBudget(in)
	if f["predecessor_chain"] != nil {
		in["predecessor_chain"] = f["predecessor_chain"]
	}
	limit := min(int64(16384), defaultNum(in, "max_total_0x14_steps", 16384))
	lineage := map[string]bool{Str(f["log_id"]): true}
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
		var predRoot string
		if key == "cp_b" || key == "cp_next" {
			if p["predecessor_log_id"] != f["predecessor_log_id"] {
				return refused(logBadFrame)
			}
			var ids map[string]bool
			var r Result
			mode4 := key == "cp_next" && f["fraud_mode"] == "invalid_checkpoint_chain"
			predRoot, ids, r = logLineage(in, p, depth, modules, root, nil, !mode4)
			if mode4 {
				in["__verified_predecessor_denials"] = predRoot
			}
			if r.Verdict != "ADMIT" {
				return r
			}
			for id := range ids {
				lineage[id] = true
			}
		} else if p["predecessor_log_id"] != nil {
			var r Result
			predRoot, _, r = resolveLogLineage(logProofSuffix(in, p), p, depth, modules, root, nil)
			if r.Verdict != "ADMIT" {
				return r
			}
		}
		id, e := logScopedID(p, predRoot)
		if e != nil || !lineage[id] || id != p["log_id"] {
			return refused(logBadFrame)
		}

		cp[key] = cert
		before := limit
		if code := logFraudSealPath(ch, cert, &limit, key != "cp_next"); code != "" {
			return refused(code)
		}
		if !logCharge(in, before-limit) {
			return refused(logBadFrame)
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
