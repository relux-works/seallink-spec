package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math/bits"
)

func logWalkSpine(chain M, cp logCandidate, gen M, limit *int64, expected int64, journals ...*FencedJournal) string {
	return logWalkSpineAvoiding(chain, cp, gen, limit, expected, nil, journals...)
}
func logWalkSpineAvoiding(chain M, cp logCandidate, gen M, limit *int64, expected int64, forbidden map[string]bool, journals ...*FencedJournal) string {
	if gen == nil {
		return logBadFrame
	}
	prev := Obj(cp.payload["prev_log_outpoint"])
	txs := Obj(chain["txs"])
	lastHeight := cp.height
	seen := map[string]bool{}
	var hops int64
	// Use a single local lookup per UTXO hop. A journaled terminal in
	// another epoch cannot authenticate a continuation in this epoch.
	other := map[string]bool{}
	if len(journals) > 0 && journals[0] != nil {
		j := journals[0]
		j.mu.Lock()
		for lid, h := range j.logHeads {
			if lid != cp.payload["log_id"] {
				other[Str(h["checkpoint_txid"])] = true
			}
		}
		j.mu.Unlock()
	}
	for {
		if forbidden[Str(prev["txid"])] {
			return logBadFrame
		}
		if samePoint(prev, gen) {
			break
		}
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
		if other[id] {
			return logBadFrame
		}
		if !activeRecord(chain, tx) || Int(tx["confirmed_height"]) > lastHeight {
			return logBadFrame
		}
		if _, code := logFrameAtZero(tx); code != "" {
			return logBadFrame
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
		if code := CheckWitness(chain, tx); code != "" {
			return logBadFrame
		}
		prev = candidate
		lastHeight = Int(tx["confirmed_height"])
		hops++
	}
	if Int(cp.payload["seq"]) >= 2 && samePoint(gen, Obj(cp.payload["genesis_seal_outpoint"])) {
		funding := Obj(txs[Str(gen["txid"])])
		if !activeRecord(chain, funding) || Int(funding["confirmed_height"]) > lastHeight || CheckWitness(chain, funding) != "" {
			return logBadFrame
		}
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
		tx := Obj(Obj(Obj(in["chain"])["txs"])[next.txid])
		badOutputs := !logLegalOutputs(tx, p)
		n := Int(p["seq"])
		if f["cp_prev"] == nil {
			if n != 1 {
				return refused(logBadFrame)
			}
			if !samePoint(Obj(p["prev_log_outpoint"]), Obj(p["genesis_seal_outpoint"])) {
				return refused(logBadFrame)
			}
			predRoot := Str(in["__verified_predecessor_denials"])
			if p["predecessor_log_id"] != nil && (p["denials_root"] != predRoot || p["predecessor_terminal_denials_root"] != predRoot) {
				return admitted()
			}
			if !logGenesis(p) || badOutputs {
				return Result{Verdict: "ADMIT"}
			}
			return refused(logBadFrame)
		}
		prev, ok := cp["cp_prev"]
		if !ok || prev.payload["log_id"] != p["log_id"] {
			return refused(logBadFrame)
		}
		expectedPrev := M{"txid": prev.txid, "vout": 1}
		direct := samePoint(Obj(p["prev_log_outpoint"]), expectedPrev) && logSpends(tx, expectedPrev)
		if prev.payload["terminal"] == true && (n <= Int(prev.payload["seq"]) || !samePoint(Obj(p["genesis_seal_outpoint"]), Obj(prev.payload["genesis_seal_outpoint"])) || !logActorEqual(Obj(p["issuer"]), Obj(prev.payload["issuer"]))) {
			return refused(logBadFrame)
		}
		if prev.height > next.height || !direct && !(prev.payload["terminal"] == true && logDescends(in, next, prev, -1)) {
			return refused(logBadFrame)
		}
		if badOutputs || n > 4096 || n == 4096 && p["terminal"] != true || n != Int(prev.payload["seq"])+1 || prev.payload["terminal"] == true || Int(p["batch_count"]) == 0 && p["batch_root"] != hex.EncodeToString(taggedBytes("seallink-batch-empty/1")) {
			return admitted()
		}
		// Validate supplied peaks BEFORE using their claimed contradiction.
		peaks, has := f["peaks"]
		var hashes [][]byte
		if has {
			nLeaves := Int(prev.payload["seq"]) - 1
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
	delta := Int(b.payload["seq"]) - Int(a.payload["seq"])
	if a.payload != nil {
		ancestor, ancestorID := b.payload, b.txid
		if a.payload["log_id"] != b.payload["log_id"] {
			j, _ := in["__fraud_journal"].(*FencedJournal)
			ancestor, ancestorID = logTerminalEvidence(in, a.env, a.txid, j)
			if ancestor == nil {
				return refused(logBadFrame)
			}
			// Crossing an epoch boundary preserves the denial map: no transition
			// occurs at the first checkpoint of a successor epoch.
			delta = Int(ancestor["seq"]) - Int(a.payload["seq"]) + Int(b.payload["seq"]) - 1
			predecessor := Str(b.payload["predecessor_log_id"])
			for predecessor != Str(a.payload["log_id"]) {
				var tail M
				for _, item := range Arr(in["predecessor_chain"]) {
					p := Obj(Obj(Obj(item)["checkpoint"])["payload"])
					if p["log_id"] == predecessor {
						tail = p
						break
					}
				}
				if tail == nil && j != nil {
					if h := j.LogHead(predecessor); h != nil {
						tail = M{"seq": h["max_seq"], "predecessor_log_id": h["predecessor_log_id"]}
					}
				}
				if tail == nil || Int(tail["seq"]) < 1 {
					return refused(logBadFrame)
				}
				delta += Int(tail["seq"]) - 1
				predecessor = Str(tail["predecessor_log_id"])
			}
		}
		if a.height > b.height {
			return refused(logBadFrame)
		}
		if a.txid == ancestorID {
			if a.payload["log_id"] == b.payload["log_id"] && (!logEqual(a.env, b.env) || mode != "revocation_omission") {
				return refused(logBadFrame)
			}
		} else {
			sa, sb := Int(a.payload["seq"]), Int(ancestor["seq"])
			if sa >= sb {
				return refused(logBadFrame)
			}
			presented, exists := f["checkpoints_proof"]
			if exists {
				if !logInclusion(a.state, sa, sb, Obj(presented), Str(ancestor["checkpoints_root"])) {
					return refused(logBadFrame)
				}
			} else {
				tip := b
				if a.payload["log_id"] != b.payload["log_id"] {
					tip.payload, tip.txid = ancestor, ancestorID
					tip.height = Int(Obj(Obj(Obj(in["chain"])["txs"])[ancestorID])["confirmed_height"])
				}
				if !logDescends(in, tip, a, sb-sa-1) {
					return refused(logBadFrame)
				}
			}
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
		if proof["leaf_digest"] != digest || !logBatchProof(proof, a.payload) || lp["type"] != "seallink-log-revocation/1" {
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
		} else if Int(b.payload["seq"]) != 1 || b.payload["predecessor_log_id"] != nil || sa != nil || left != nil {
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
	if mode == "illegal_reversion" && sa["state"] == "included" && sa["value"] == sb["value"] {
		return refused(logBadFrame)
	}
	addr := Str(sb["value"])
	rp := Obj(right["payload"])
	kind := Str(rp["type"])
	seqA, seqB := Int(a.payload["seq"]), Int(b.payload["seq"])
	end := b.height
	proof := Obj(f["rec_b_inclusion"])
	sameLog := a.payload["log_id"] == b.payload["log_id"]
	adjacent := delta == 1
	if proof != nil {
		pp := Obj(Obj(proof["checkpoint"])["payload"])
		n := Int(pp["seq"])
		if pp["log_id"] != b.payload["log_id"] || n < 1 || n > seqB || sameLog && (n < seqA || n == seqA && mode != "revocation_omission") {
			return refused(logBadFrame)
		}
		introOpts := maps.Clone(in)
		introOpts["__fraud_record_inclusion"] = true
		intro, r := logRecordIntro(introOpts, proof, right, b.env, b.txid, modules, root)
		if r.Verdict != "ADMIT" {
			switch r.Refusal {
			case "CHAIN_TX_CONSTRUCTION", "CHAIN_DEPTH_INSUFFICIENT", "CHAIN_UNHEALTHY", "NAME_HISTORY_UNAVAILABLE", "CRED_ISSUER_CLOSED", "LOG_COMPROMISED", "JOURNAL_LOST", "JOURNAL_FENCED":
				return r
			default:
				return refused(logBadFrame)
			}
		}
		end = intro
	}
	if right == nil || (kind != "seallink-log-revocation/1" && kind != "seallink-log-reinstatement/1") || logWire(right, kind, modules, root) != "" {
		if raw == nil {
			return refused(logBadFrame)
		}
		return admitted()
	}
	transitionViolation := false
	if mode == "illegal_reversion" && left == nil {
		initial := a.payload == nil || adjacent || proof != nil && delta-(seqB-Int(Obj(Obj(proof["checkpoint"])["payload"])["seq"])) == 1
		if initial && (rp["type"] != "seallink-log-revocation/1" || Int(rp["state_seq"]) != 1) || Int(rp["state_seq"]) > delta && a.payload != nil {
			transitionViolation = true
		}
	} else {
		lp := Obj(left["payload"])
		leftID, _ := logJCSHash(left)
		if addr == leftID {
			return refused(logBadFrame)
		}
		from, to := Int(lp["state_seq"]), Int(rp["state_seq"])
		if to <= from {
			transitionViolation = true
		}
		if mode == "illegal_reversion" && (delta == 1 && (to != from+1 || rp["prev_record_id"] != leftID) || to-from > delta) {
			transitionViolation = true
		}
	}
	lineage, _ := in["__seal_lineage"].(map[string]bool)
	validID := lineage[Str(rp["log_id"])]
	if !validID || rp["role"] != f["role"] || rp["genesis"] != f["genesis"] || rp["network"] != f["network"] || rp["denial_key"] != sb["key_str"] || !logActorEqual(Obj(rp["issuer"]), Obj(b.payload["issuer"])) {
		transitionViolation = true
	}

	issuer := Obj(b.payload["issuer"])
	line := originLines(Obj(in["chain"]))[originPoint(issuer["registration"])]
	if line.name != issuer["name"] || line.first() == nil || !line.complete(end) {
		return refused("NAME_HISTORY_UNAVAILABLE")
	}
	start := a.height
	if a.payload == nil {
		if line.first()["firstupdate_self_funded"] == true {
			start = Int(line.first()["confirmed_height"])
		} else {
			found := false
			var prior *historyEntry
			for _, row := range line.updates() {
				entry, code := readHistoryEntry(line.name, Obj(row), prior, false, root)
				if code != "" {
					return refused(code)
				}
				prior = &entry
				if entry.writer {
					start, found = entry.height, true
					break
				}
			}
			if !found {
				return refused("NAME_HISTORY_UNAVAILABLE")
			}
		}
	}
	if start > end {
		return refused(logBadFrame)
	}
	// An inclusion proof establishes the actual introduction policy.
	// Without it, a queued record may have been signed under any
	// eligible policy in the closed checkpoint interval.
	if proof != nil {
		start = end
	}
	heights := []int64{start}
	for _, update := range line.updates() {
		h := Int(Obj(update)["confirmed_height"])
		if h > start && h <= end {
			heights = append(heights, h)
		}
	}
	bounded := maps.Clone(in)
	bounded["__role_break_confirmed_through"] = end
	// The eligible policies belong to the authenticated checkpoint issuer.
	// A malformed record cannot select a different name's truncated history.
	recordPin := maps.Clone(Obj(rp["issuer"]))
	recordPin["name"] = issuer["name"]
	recordPin["registration"] = issuer["registration"]
	for _, h := range heights {
		// Without an inclusion proof, a queued record could have entered
		// at this candidate policy height, before a later back-dated break.
		if proof == nil && a.payload != nil {
			bounded["__role_break_confirmed_through"] = h
		}
		r := logDocumentIssuer(bounded, right, recordPin, Str(f["role"]), h, false, modules, root, nil)
		if r.Verdict == "ADMIT" {
			if transitionViolation {
				return admitted()
			}
			return refused(logBadFrame)
		}
		if !logConclusiveError(r.Refusal) {
			return r
		}
	}
	return admitted()
}

// SPEC-05 §6 gives Modes 2c, 3 and 4 one closed role-validation error set.
func logConclusiveError(code string) bool {
	switch code {
	case "WIRE_SIGNATURE", "WIRE_DUPLICATE", "CHAIN_SCRIPT_UNSUPPORTED",
		"NAME_OWNER_MISMATCH", "NAME_ROLE_CHANGED", "NAME_WRITER_UNVERIFIED",
		"CRED_ISSUER_CLOSED", "NAME_NOT_FOUND", "NAME_VALUE_INVALID":
		return true
	}
	return false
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

func logVerifyFraud(in M, modules []string, root string) (result Result) {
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
		j, code = JournalFromSeed(seed, journalRunnerScope(in), root, modules...)
		if code != "" {
			return refused(code)
		}
		if code = j.Check(journalRunnerScope(in)); code != "" {
			return refused(code)
		}
	}
	if j != nil && (in["expect_zero_writes"] == true || in["expect_zero_closures"] == true) {
		start := j.Coordinate().Pos
		startEntries := len(j.entries)
		defer func() {
			j.mu.Lock()
			defer j.mu.Unlock()
			if in["expect_zero_writes"] == true && j.head.Pos != start {
				result = assertFailed(result, "fraud proof wrote journal entries")
				return
			}
			if in["expect_zero_closures"] == true {
				for _, entry := range j.entries[startEntries:] {
					if journalDecode(entry)["kind"] == "closure" {
						result = assertFailed(result, "fraud proof wrote a closure")
						return
					}
				}
			}
		}()
	}
	if f["predecessor_log_id"] == nil && len(Arr(f["predecessor_chain"])) > 0 {
		return refused(logBadFrame)
	}
	in = logWithBudget(in)
	if _, set := in["require_custody_chain"]; !set {
		in["require_custody_chain"] = false
	}
	in["__historical_fraud"] = true
	verifiedJournal := j
	if j != nil {
		var code string
		verifiedJournal, code = logReadOnlyFork(j)
		if code != "" {
			return refused(code)
		}
	}
	in["__fraud_journal"] = verifiedJournal
	in["__issuer_journal"] = verifiedJournal
	if f["predecessor_chain"] != nil {
		in["predecessor_chain"] = f["predecessor_chain"]
	}

	lineage := map[string]bool{Str(f["log_id"]): true}
	depth := max(int64(1), defaultNum(in, "operator_min_depth", 1))
	cp := map[string]logCandidate{}
	if f["cp_next_raw_hex"] != nil && f["cp_next"] != nil {
		return refused(logBadFrame)
	}
	for _, key := range []string{"cp_b", "cp_prev", "cp_a", "cp_next"} {
		env := Obj(f[key])
		if env == nil {
			continue
		}
		p := Obj(env["payload"])
		if (Int(p["seq"]) > 4096 || Int(p["seq"]) == 4096 && p["terminal"] != true) && key != "cp_next" || Int(p["seq"]) < 1 {
			return refused(logBadFrame)
		}
		if p["role"] != f["role"] || p["network"] != f["network"] || p["genesis"] != f["genesis"] {
			return refused(logBadFrame)
		}
		if key == "cp_prev" && p["terminal"] == true && (p["handover_next_vout"] == nil || p["handover_next_policy"] == nil) {
			return refused(logBadFrame)
		}
		rawHandover := key == "cp_prev" && f["cp_next_raw_hex"] != nil && p["terminal"] == true && p["log_id"] != f["log_id"]
		if rawHandover {
			if p["handover_next_policy"] == nil || p["log_id"] != f["predecessor_log_id"] || !samePoint(Obj(f["genesis_seal_outpoint"]), M{"txid": f["cp_prev_txid"], "vout": 1}) {
				return refused(logBadFrame)
			}
			successor := maps.Clone(f)
			successor["issuer"] = p["issuer"]
			id, e := logScopedID(successor, Str(p["denials_root"]))
			if e != nil || id != f["log_id"] {
				return refused(logBadFrame)
			}
			lineage[Str(p["log_id"])] = true
		}
		if key == "cp_b" || key == "cp_next" || key == "cp_prev" && f["cp_next"] == nil && !rawHandover {
			if p["log_id"] != f["log_id"] || !logEqual(p["genesis_seal_outpoint"], f["genesis_seal_outpoint"]) {
				return refused(logBadFrame)
			}
		}
		cert, c := logAnchorEvidence(ch, env, Str(f[key+"_txid"]), depth, false)
		if c != "" {
			return refused(c)
		}
		// A structured Mode 4 proof may show either an illegal successor
		// output or a continuation after permanent EOL. Other evidence
		// checkpoints must carry valid continuation/handover outputs.
		mode4Next := key == "cp_next" && f["fraud_mode"] == "invalid_checkpoint_chain"
		if !mode4Next && !logLegalOutputs(Obj(Obj(ch["txs"])[cert.txid]), p) {
			return refused(logBadFrame)
		}
		var predRoot string
		if key == "cp_b" || key == "cp_next" || key == "cp_prev" && f["cp_next"] == nil && !rawHandover {
			if p["predecessor_log_id"] != f["predecessor_log_id"] {
				return refused(logBadFrame)
			}
			var ids map[string]bool
			var r Result
			mode4 := key == "cp_next" && f["fraud_mode"] == "invalid_checkpoint_chain"
			predRoot, ids, r = logLineage(in, p, depth, modules, root, verifiedJournal, !mode4 && key != "cp_b")
			if mode4 {
				in["__verified_predecessor_denials"] = predRoot
			}
			if r.Verdict != "ADMIT" {
				return r
			}
			for id := range ids {
				lineage[id] = true
			}
		} else if p["predecessor_log_id"] != nil || rawHandover {
			var r Result
			predRoot, _, r = resolveLogLineage(logProofSuffix(in, p), p, depth, modules, root, verifiedJournal)
			if r.Verdict != "ADMIT" {
				return r
			}
		}
		id, e := logScopedID(p, predRoot)
		if e != nil || !lineage[id] || id != p["log_id"] {
			return refused(logBadFrame)
		}

		opts := logProofSuffix(in, p)
		opts["__seal_lineage"] = lineage
		if mode4Next && f["cp_prev"] != nil && p["predecessor_log_id"] == nil && Int(p["seq"]) == 1 {
			cert.rootHeight = cp["cp_prev"].rootHeight
		} else {
			cert.rootHeight, c = logRootHeight(opts, cert, verifiedJournal)
		}
		if c != "" {
			return refused(c)
		}
		cp[key] = cert
		if key != "cp_next" {
			if code := logWalkChecked(opts, cert, depth, verifiedJournal, modules, root); code != "" {
				return refused(code)
			}
		}
		in["__seal_lineage"] = lineage
		if r := logAuthRole(ch, cert, opts, modules, root); r.Verdict != "ADMIT" {
			return r
		}
		if verifiedJournal != nil {
			old := verifiedJournal.LogHead(id)
			issuer := Obj(p["issuer"])
			if old != nil && (old["role"] != p["role"] || old["issuer_name"] != issuer["name"] || !samePoint(Obj(old["issuer_registration"]), Obj(issuer["registration"]))) {
				return refused(logBadFrame)
			}
			if old != nil && Int(old["max_seq"]) == Int(p["seq"]) && old["checkpoint_state_id"] != cert.state {
				return refused("LOG_COMPROMISED")
			}
		}
	}
	var r Result
	if _, raw := f["cp_next_raw_hex"]; raw {
		r = logRawCheckpoint(f, cp["cp_prev"], in, depth, modules, root)
	} else {
		r = logFraudStates(f, cp, in, modules, root)
	}
	if r.Verdict != "ADMIT" {
		return r
	}
	if j != nil {
		body := M{"cause": "LOG_COMPROMISED", "subject": logSub(f), "observed_at": ch["now"], "observed_height": ch["tip_height"]}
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

// Validate only the spend path between two already authenticated checkpoints.
func logDescends(in M, child, ancestor logCandidate, distance int64) bool {
	if child.height <= ancestor.height {
		return false
	}
	limit := int64(16384)
	if c := logWalkSpine(Obj(in["chain"]), child, M{"txid": ancestor.txid, "vout": 1}, &limit, distance); c != "" {
		return false
	}
	return logCharge(in, 16384-limit+1)
}

// Origin evidence is presenter-supplied. Its failures must never be counted
// among a successor's conclusive role/signature defects in Mode 4.
func logRawIssuerOrigin(in M, cp logCandidate, modules []string, root string) Result {
	pin := Obj(cp.payload["issuer"])
	ch := Obj(in["chain"])
	line := originLines(ch)[originPoint(pin["registration"])]
	var previous M
	var oid string
	for _, raw := range line.updates() {
		u := Obj(raw)
		if Int(u["confirmed_height"]) > cp.height {
			break
		}
		if originAuthor(u, previous) {
			link, code := originLink(u)
			if code == "" && link["origin"] != nil {
				if oid != "" && link["origin"] != oid {
					return refused("ORIGIN_UNVERIFIED")
				}
				oid = Str(link["origin"])
			}
		}
		previous = u
	}
	j, _ := in["__fraud_journal"].(*FencedJournal)
	return logIssuerOrigin(in, pin, oid, cp.height, modules, root, j)
}

// Raw proofs carry bytes committed by the tx, even when they cannot decode
// to a checkpoint. The physical issuer and genesis binding must still hold.
func logRawCheckpoint(f M, prev logCandidate, in M, depth int64, mods []string, root string) Result {
	if f["fraud_mode"] != "invalid_checkpoint_chain" {
		return refused(logBadFrame)
	}
	ch := Obj(in["chain"])
	tx := Obj(Obj(ch["txs"])[Str(f["cp_next_txid"])])
	if !activeRecord(ch, tx) {
		return refused("CRED_ANCHOR_MISSING")
	}
	h := Int(tx["confirmed_height"])
	frame, code := logFrameAtZero(tx)
	if code != "" {
		return refused(code)
	}
	if code := CheckWitness(ch, tx); code != "" {
		return refused(code)
	}
	if Int(ch["tip_height"])-h+1 < depth {
		return refused("CHAIN_DEPTH_INSUFFICIENT")
	}
	raw, err := hex.DecodeString(Str(f["cp_next_raw_hex"]))
	digest := sha256.Sum256(raw)
	if err != nil || frame["commitment"] != hex.EncodeToString(digest[:]) {
		return refused(logBadFrame)
	}
	if prev.payload != nil {
		if !logSpends(tx, M{"txid": prev.txid, "vout": 1}) || prev.height > h {
			return refused(logBadFrame)
		}
		opts := maps.Clone(in)
		cutoff := int64(-1)
		opts["__freeze_cutoff"] = &cutoff
		if r := logAuthRole(ch, prev, opts, mods, root); r.Verdict != "ADMIT" {
			return r
		}
		if cutoff >= 0 && h >= cutoff {
			return refused("CRED_ISSUER_CLOSED")
		}
		validWire := ValidateWire(root, raw, "seallink-log-checkpoint/1", mods) == ""
		env, _ := ParseJCS(raw)
		p := Obj(env["payload"])
		pp := prev.payload
		handover := pp["terminal"] == true
		zombie := handover && pp["log_id"] == f["log_id"]
		// A terminal predecessor cannot be convicted on unparseable bytes
		// or a successor that does not authenticate as its own zombie.
		if zombie && (!validWire || p["log_id"] != pp["log_id"] || !samePoint(Obj(p["prev_log_outpoint"]), M{"txid": prev.txid, "vout": pp["handover_next_vout"]}) || Int(p["seq"]) <= Int(pp["seq"])) {
			return refused(logBadFrame)
		}
		if !validWire {
			return admitted()
		}
		invalid := func() Result {
			if zombie {
				return refused(logBadFrame)
			}
			return admitted()
		}
		if p["role"] != f["role"] || p["network"] != f["network"] || p["genesis"] != f["genesis"] || p["log_id"] != f["log_id"] ||
			!logActorEqual(Obj(p["issuer"]), Obj(pp["issuer"])) || !logEqual(p["genesis_seal_outpoint"], f["genesis_seal_outpoint"]) || p["predecessor_log_id"] != f["predecessor_log_id"] {
			return invalid()
		}
		next, c := logAnchorEvidence(ch, env, Str(f["cp_next_txid"]), depth, false)
		if c != "" {
			if c == "CHAIN_FRAME_INVALID" {
				return invalid()
			}
			return refused(c)
		}
		next.rootHeight = prev.rootHeight
		if r := logRawIssuerOrigin(in, next, mods, root); r.Verdict != "ADMIT" {
			return r
		}
		if r := logAuthRole(ch, next, in, mods, root); r.Verdict != "ADMIT" {
			if r.Refusal != "CRED_ISSUER_CLOSED" && logConclusiveError(r.Refusal) {
				return invalid()
			}
			return r
		}
		if zombie || !logLegalOutputs(tx, p) || Int(p["seq"]) > 4096 || Int(p["seq"]) == 4096 && p["terminal"] != true {
			return admitted()
		}
		if Int(p["batch_count"]) == 0 && p["batch_root"] != hex.EncodeToString(taggedBytes("seallink-batch-empty/1")) {
			return admitted()
		}
		if handover {
			if !logGenesis(p) || p["predecessor_terminal_denials_root"] != pp["denials_root"] || p["denials_root"] != pp["denials_root"] {
				return admitted()
			}
			return refused(logBadFrame)
		}
		if !logCheckLink(prev, next) {
			return admitted()
		}
		proof := maps.Clone(f)
		// When the prior root has one peak or is empty the entire
		// frontier is known directly, with no witness required.
		n := Int(pp["seq"]) - 1
		if proof["peaks"] == nil && (n == 0 || n&(n-1) == 0) {
			proof["peaks"] = logColdPeaks(pp)
		}
		return logFraudStates(proof, map[string]logCandidate{"cp_prev": prev, "cp_next": next}, in, mods, root)
	}
	return refused("WIRE_MEMBER")
}
