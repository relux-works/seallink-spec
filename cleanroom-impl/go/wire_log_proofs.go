package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/bits"
	"slices"
)

func logBatch(proof, cp, entry obj, kind byte) bool {
	key := wireTag("seallink-log-entry/1", []byte{kind}, wireSHA(wireJCS(entry)))
	return num(cp["batch_count"]) > 0 && bytes.Equal(key, wireHex(proof["leaf_digest"])) && ledgerBatchProof(proof, wireHex(cp["batch_root"]))
}
func logAncestor(a, b, proof obj) bool {
	if a["log_id"] != b["log_id"] {
		return false
	}
	i, n := num(a["seq"]), num(b["seq"])
	if i == n {
		return coreAddr(a) == coreAddr(b)
	}
	if i == 0 || i >= n {
		return false
	}
	leaf := wireTag("seallink-log-ckpt-leaf/1", wireUint64(i), wireSHA(wireJCS(a)))
	return logRFCProof(proof, leaf, i-1, n-1, str(b["checkpoints_root"]))
}
func logSMT(proof, cp obj, key string) bool {
	return proof["key_str"] == key && proof["root"] == cp["denials_root"] && bytes.Equal(wireSMTRoot(proof), wireHex(cp["denials_root"]))
}

// logLineEnd is an authenticated terminal or live head for one log in the
// verified handover chain. The checkpoint object ID excludes signatures.
type logLineEnd struct {
	seq                       uint64
	id, root, previousDenials string
}

func logLineage(in, ctx, head obj, term string) map[string]logLineEnd {
	hp := payload(head)
	out := map[string]logLineEnd{str(hp["log_id"]): {num(hp["seq"]), coreAddr(hp), str(hp["checkpoints_root"]), term}}
	entries := list(ctx["predecessor_chain"])
	prev := ""
	for i := len(entries) - 1; i >= 0; i-- {
		p := payload(object(object(entries[i])["checkpoint"]))
		out[str(p["log_id"])] = logLineEnd{num(p["seq"]), coreAddr(p), str(p["checkpoints_root"]), prev}
		prev = str(p["denials_root"])
	}
	if len(entries) == 0 {
		id := str(hp["predecessor_log_id"])
		j := object(in["journal"])
		for i := 0; id != "" && i < 64; i++ {
			p := logHead(j, id)
			pred := str(p["predecessor_log_id"])
			root := str(logHead(j, pred)["denials_root"])
			out[id] = logLineEnd{num(p["max_seq"]), str(p["checkpoint_object_id"]), str(p["checkpoints_root"]), root}
			id = pred
		}
	}
	return out
}
func (e logLineEnd) contains(p, proof obj) bool {
	n := num(p["seq"])
	if n == e.seq {
		return coreAddr(p) == e.id
	}
	if n == 0 || n >= e.seq {
		return false
	}
	leaf := wireTag("seallink-log-ckpt-leaf/1", wireUint64(n), wireSHA(wireJCS(p)))
	return logRFCProof(proof, leaf, n-1, e.seq-1, e.root)
}
func logTracked(in, doc, ctx obj, role string) (uint64, string) {
	p := payload(doc)
	head, cp := object(ctx["head_checkpoint"]), object(ctx["checkpoint"])
	hp, ep := payload(head), payload(cp)
	if hp == nil || ep == nil {
		return 0, "CHAIN_FRAME_INVALID"
	}
	a := shallow(in)
	a["predecessor_chain"] = ctx["predecessor_chain"]
	budget := coreInt(in["max_total_0x14_steps"], 16384)
	term, code := logHistory(a, head, &budget)
	if code != "" {
		return 0, code
	}
	ends := logLineage(a, ctx, head, term)
	if expected, ok := in["expected_log_id"].(string); ok {
		if _, present := ends[expected]; !present {
			return 0, "CHAIN_FRAME_INVALID"
		}
	}
	issuer := object(p["issuer"])
	if role == "notary" {
		issuer = object(p["notary"])
	}
	end, valid := ends[str(ep["log_id"])]
	if !valid || ep["log_id"] != p["log_id"] || hp["role"] != role || ep["role"] != role || !logSameIssuer(issuer, object(ep["issuer"])) || !logSameIssuer(issuer, object(hp["issuer"])) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	hh, code := logCP(a, head, str(ctx["head_checkpoint_txid"]), term, true, true, &budget)
	if code != "" {
		return 0, code
	}
	eh := hh
	if !coreEqual(cp, head) || ctx["checkpoint_txid"] != ctx["head_checkpoint_txid"] {
		eh, code = logCP(a, cp, str(ctx["checkpoint_txid"]), end.previousDenials, false, true, &budget)
		if code != "" {
			return 0, code
		}
	}
	if !end.contains(ep, object(ctx["checkpoints_proof"])) || !logBatch(object(ctx["batch_proof"]), ep, doc, 1) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	if maxAge, ok := uintVal(in["heartbeat_max_blocks"]); ok && !(hp["terminal"] == true && hp["handover_next_policy"] == nil) && num(object(in["chain"])["tip_height"])-hh > maxAge {
		return 0, "CRED_WINDOW_CLOSED"
	}
	if code := logPersist(a, head, str(ctx["head_checkpoint_txid"]), hh); code != "ADMIT" {
		return 0, code
	}
	prefix := map[string]string{"cred": "cred", "notary": "act", "release": "rel"}[role]
	key := prefix + ":" + coreAddr(p) + "|*"
	if code := logDenial(a, hp, issuer, ends, key, object(ctx["smt_proof"]), object(ctx["state_record"]), object(ctx["state_record_inclusion"]), hh, &budget); code != "" {
		return 0, code
	}
	if role == "notary" && (ctx["target_smt_proof"] != nil || ctx["target_state_record"] != nil) {
		if code := logDenial(a, hp, issuer, ends, "target:"+str(p["target_sha256"])+"|*", object(ctx["target_smt_proof"]), object(ctx["target_state_record"]), object(ctx["target_state_inclusion"]), hh, &budget); code != "" {
			return 0, code
		}
	}
	return eh, ""
}
func logDenial(in, hp, issuer obj, ends map[string]logLineEnd, key string, proof, record, inc obj, headHeight uint64, budget *int64) string {
	if !logSMT(proof, hp, key) {
		return "CHAIN_FRAME_INVALID"
	}
	if proof["state"] == "absent" {
		if record != nil || inc != nil {
			return "CHAIN_FRAME_INVALID"
		}
		return ""
	}
	rp := payload(record)
	end, ok := ends[str(rp["log_id"])]
	if !ok || proof["value"] != coreAddr(record) || rp["denial_key"] != key || rp["role"] != hp["role"] || rp["network"] != hp["network"] || rp["genesis"] != hp["genesis"] || !logSameIssuer(issuer, object(rp["issuer"])) {
		return "CHAIN_FRAME_INVALID"
	}
	kind := byte(2)
	if rp["type"] == "seallink-log-reinstatement/1" {
		kind = 3
	} else if rp["type"] != "seallink-log-revocation/1" {
		return "CHAIN_FRAME_INVALID"
	}
	if code := wireCheck(record, in, str(rp["type"])); code != "" {
		return code
	}
	anchor := headHeight
	if inc != nil {
		if !schemaValid("schemas/log.schema.json#/$defs/StateRecordInclusion", inc) {
			return "CHAIN_FRAME_INVALID"
		}
		icp := object(inc["checkpoint"])
		ip := payload(icp)
		if ip["log_id"] != rp["log_id"] || !logSameIssuer(issuer, object(ip["issuer"])) || ip["role"] != hp["role"] {
			return "CHAIN_FRAME_INVALID"
		}
		var code string
		anchor, code = logCP(in, icp, str(inc["checkpoint_txid"]), end.previousDenials, false, true, budget)
		if code != "" {
			return code
		}
		if !end.contains(ip, object(inc["checkpoints_proof"])) || !logBatch(object(inc["batch_proof"]), ip, record, kind) {
			return "CHAIN_FRAME_INVALID"
		}
	}
	if code, ok := coreIssuer(in, record, object(rp["issuer"]), str(hp["role"]), anchor); !ok || code != "ADMIT" {
		if !ok {
			return "UNIMPLEMENTED_ISSUER"
		}
		return code
	}
	if kind == 2 || in["allow_reinstatement"] == false {
		return "LOG_ENTRY_REVOKED"
	}
	return ""
}
func logFoldPeaks(peaks [][]byte) []byte {
	if len(peaks) == 0 {
		return wireMTH(nil)
	}
	cur := peaks[len(peaks)-1]
	for i := len(peaks) - 2; i >= 0; i-- {
		cur = wireTag(wireCkptNode, peaks[i], cur)
	}
	return cur
}
func logFraudChain(f obj) (bool, string) {
	next := payload(object(f["cp_next"]))
	seq := num(next["seq"])
	if seq == 1 {
		return next["checkpoints_root"] != hex.EncodeToString(wireMTH(nil)) || next["cumulative_entries_count"] != next["batch_count"], ""
	}
	prev := payload(object(f["cp_prev"]))
	n := seq - 2
	if prev == nil || num(prev["seq"])+1 != seq || prev["log_id"] != next["log_id"] || next["prev_checkpoint_id"] != coreAddr(prev) || object(next["prev_log_outpoint"])["txid"] != f["cp_prev_txid"] {
		return false, "CHAIN_FRAME_INVALID"
	}
	if len(list(f["peaks"])) != bits.OnesCount64(n) {
		return false, "CHAIN_FRAME_INVALID"
	}
	peaks := [][]byte{}
	for _, v := range list(f["peaks"]) {
		h := wireHex(v)
		if len(h) != 32 {
			return false, "CHAIN_FRAME_INVALID"
		}
		peaks = append(peaks, h)
	}
	if !bytes.Equal(logFoldPeaks(peaks), wireHex(prev["checkpoints_root"])) {
		return false, "CHAIN_FRAME_INVALID"
	}
	carry := wireTag("seallink-log-ckpt-leaf/1", wireUint64(seq-1), wireSHA(wireJCS(prev)))
	for n&1 != 0 {
		carry = wireTag(wireCkptNode, peaks[len(peaks)-1], carry)
		peaks = peaks[:len(peaks)-1]
		n >>= 1
	}
	peaks = append(peaks, carry)
	return !bytes.Equal(logFoldPeaks(peaks), wireHex(next["checkpoints_root"])) || num(next["cumulative_entries_count"]) != num(prev["cumulative_entries_count"])+num(next["batch_count"]), ""
}
func logFraud(in obj) string {
	f := object(in["fraud"])
	if code := wireCheck(f, in, "seallink-log-fraud/1"); code != "" {
		return code
	}
	if code := logChain(in, f); code != "" {
		return code
	}
	budget := coreInt(in["max_total_0x14_steps"], 16384)
	primary := object(f["cp_b"])
	if primary == nil {
		primary = object(f["cp_next"])
	}
	pp := payload(primary)
	if pp["log_id"] != f["log_id"] || pp["role"] != f["role"] || !coreSamePoint(object(pp["genesis_seal_outpoint"]), object(f["genesis_seal_outpoint"])) || pp["predecessor_log_id"] != f["predecessor_log_id"] {
		return "CHAIN_FRAME_INVALID"
	}
	a := shallow(in)
	a["predecessor_chain"] = f["predecessor_chain"]
	term, err := logHistory(a, primary, &budget)
	if err != "" {
		return err
	}
	ends := logLineage(a, f, primary, term)
	issuer := object(pp["issuer"])
	var bHeight uint64
	for _, key := range []string{"cp_b", "cp_next", "cp_a", "cp_prev"} {
		env := object(f[key])
		if env == nil {
			continue
		}
		p := payload(env)
		end, ok := ends[str(p["log_id"])]
		if !ok || p["role"] != f["role"] || p["genesis"] != f["genesis"] || p["network"] != f["network"] || !logSameIssuer(issuer, object(p["issuer"])) {
			return "CHAIN_FRAME_INVALID"
		}
		if key != "cp_a" && p["log_id"] != f["log_id"] {
			return "CHAIN_FRAME_INVALID"
		}
		h, code := logCP(a, env, str(f[key+"_txid"]), end.previousDenials, false, false, &budget)
		if code != "" {
			return code
		}
		if key == "cp_b" || key == "cp_next" {
			bHeight = h
		}
	}
	proven := false
	var code string
	cpA, cpB := payload(object(f["cp_a"])), payload(object(f["cp_b"]))
	switch f["fraud_mode"] {
	case "invalid_checkpoint_chain":
		proven, code = logFraudChain(f)
	case "revocation_omission":
		if !ends[str(cpA["log_id"])].contains(cpA, object(f["checkpoints_proof"])) {
			return "CHAIN_FRAME_INVALID"
		}
		rev := object(f["revocation"])
		p := payload(rev)
		if code := wireCheck(rev, in, "seallink-log-revocation/1"); code != "" {
			return code
		}
		if p["role"] != f["role"] || p["log_id"] != cpA["log_id"] || !logSameIssuer(issuer, object(p["issuer"])) || !logBatch(object(f["batch_proof"]), cpA, rev, 2) {
			return "CHAIN_FRAME_INVALID"
		}
		ha := num(object(object(object(in["chain"])["txs"])[str(f["cp_a_txid"])])["confirmed_height"])
		if res, ok := coreIssuer(in, rev, object(p["issuer"]), str(p["role"]), ha); !ok || res != "ADMIT" {
			if !ok {
				return "UNIMPLEMENTED_ISSUER"
			}
			return res
		}
		proof := object(f["smt_proof"])
		if !logSMT(proof, cpB, str(p["denial_key"])) {
			return "CHAIN_FRAME_INVALID"
		}
		recB := object(f["rec_b"])
		intro := bHeight
		if f["rec_b_inclusion"] != nil {
			intro, code = logRecordIntroduction(in, f, cpA, cpB, recB, true, term, &budget)
			if code != "" {
				return code
			}
		}
		if proof["state"] == "absent" {
			proven = true
		} else {
			rec := object(f["rec_b"])
			rp := payload(rec)
			_, recInLineage := ends[str(rp["log_id"])]
			if proof["value"] != coreAddr(rec) || rp["denial_key"] != p["denial_key"] || !recInLineage {
				return "CHAIN_FRAME_INVALID"
			}
			if num(rp["state_seq"]) < num(p["state_seq"]) {
				proven = true
			} else if rp["role"] != f["role"] || !logSameIssuer(issuer, object(rp["issuer"])) {
				proven = true
			} else {
				lo := ha
				if ha < intro {
					lo++
				}
				proven, code = logBadAcrossInterval(in, rec, str(f["role"]), lo, intro)
			}
		}
	case "illegal_reversion":
		a, b := object(f["smt_proof_a"]), object(f["smt_proof_b"])
		if !logSMT(b, cpB, str(b["key_str"])) {
			return "CHAIN_FRAME_INVALID"
		}
		if cpA != nil {
			if !ends[str(cpA["log_id"])].contains(cpA, object(f["checkpoints_proof"])) || (cpA["log_id"] == cpB["log_id"] && num(cpA["seq"]) >= num(cpB["seq"])) || !logSMT(a, cpA, str(b["key_str"])) {
				return "CHAIN_FRAME_INVALID"
			}
		} else if num(cpB["seq"]) != 1 || cpB["predecessor_log_id"] != nil {
			return "CHAIN_FRAME_INVALID"
		}
		recA, recB := object(f["rec_a"]), object(f["rec_b"])
		pa, pb := payload(recA), payload(recB)
		if a["state"] == "included" && (a["value"] != coreAddr(recA) || pa["denial_key"] != a["key_str"]) {
			return "CHAIN_FRAME_INVALID"
		}
		if b["state"] == "included" && b["value"] != coreAddr(recB) {
			return "CHAIN_FRAME_INVALID"
		}
		intro := bHeight
		if f["rec_b_inclusion"] != nil {
			intro, code = logRecordIntroduction(in, f, cpA, cpB, recB, false, term, &budget)
			if code != "" {
				return code
			}
		}
		if a["state"] != "included" {
			if b["state"] != "included" {
				return "CHAIN_FRAME_INVALID"
			}
			proven = num(pb["state_seq"]) != 1 || pb["type"] != "seallink-log-revocation/1" || pb["denial_key"] != b["key_str"] || pb["role"] != f["role"] || pb["log_id"] != f["log_id"] || !logSameIssuer(issuer, object(pb["issuer"]))
		} else {
			if _, recAInLineage := ends[str(pa["log_id"])]; !recAInLineage || pa["role"] != f["role"] || !logSameIssuer(issuer, object(pa["issuer"])) {
				return "CHAIN_FRAME_INVALID"
			}
			if b["state"] == "absent" {
				proven = true
			} else {
				if coreAddr(recA) == coreAddr(recB) {
					return "CHAIN_FRAME_INVALID"
				}
				oldSeq, newSeq := num(pa["state_seq"]), num(pb["state_seq"])
				proven = newSeq <= oldSeq || newSeq == oldSeq+1 && pb["prev_record_id"] != coreAddr(recA)
			}
		}
		if !proven {
			if f["rec_b_inclusion"] == nil {
				intro, code = logRecordIntroduction(in, f, cpA, cpB, recB, false, term, &budget)
				if code != "" {
					return code
				}
			}
			lo := uint64(0)
			if cpA != nil {
				tx := object(object(object(in["chain"])["txs"])[str(f["cp_a_txid"])])
				lo = num(tx["confirmed_height"])
				if lo < intro {
					lo++
				}
			}
			proven, code = logBadAcrossInterval(in, recB, str(f["role"]), lo, intro)
		}
	default:
		return "WIRE_MEMBER"
	}
	if code != "" {
		return code
	}
	if !proven {
		return "CHAIN_FRAME_INVALID"
	}
	journal := object(in["journal"])
	if journal == nil {
		var id [32]byte
		if _, err := rand.Read(id[:]); err != nil {
			return "JOURNAL_LOST"
		}
		journal = obj{"journal_id": hex.EncodeToString(id[:])}
	}
	c := object(in["chain"])
	body := obj{"subject": obj{"subject_kind": "log", "log_id": f["log_id"], "role": f["role"]}, "cause": "LOG_COMPROMISED", "observed_at": c["now"], "observed_height": jNumber(bHeight)}
	if logClosure(journal, "log", str(f["log_id"])) == "" {
		if code := appendJournal(in, journal, "closure", body); code != "" {
			return code
		}
	}
	if in["expect_zero_closures"] == true || in["expect_zero_writes"] == true {
		return "ASSERTION_FAILED"
	}
	if ticket := object(in["post_fraud_ticket"]); ticket != nil {
		a := shallow(in)
		a["journal"] = journal
		a["ticket"] = ticket
		a["policy"] = in["post_fraud_policy"]
		result, ok := runOptional("artifact_ticket", a)
		if !ok {
			return "UNIMPLEMENTED_TICKET"
		}
		return result
	}
	if release := object(in["post_fraud_release"]); release != nil {
		a := shallow(in)
		a["journal"] = journal
		a["release"] = release
		a["log_ctx"] = in["post_fraud_log_ctx"]
		result, ok := logItem(a, "release")
		if !ok {
			return "UNIMPLEMENTED_RELEASE"
		}
		return result
	}
	return "ADMIT"
}

// logRecordIntroduction authenticates the presenter's timestamp for a state
// record. Without this proof only the adjacent or genesis window can establish
// signature fraud for a transition. Mode 2 also allows the left endpoint.
func logRecordIntroduction(in, f, cpA, cpB, rec obj, mode2 bool, term string, budget *int64) (uint64, string) {
	c := object(in["chain"])
	txs := object(c["txs"])
	hb := num(object(txs[str(f["cp_b_txid"])])["confirmed_height"])
	inc := object(f["rec_b_inclusion"])
	if inc == nil {
		if mode2 || num(cpB["seq"]) == 1 || cpA["log_id"] == cpB["log_id"] && num(cpA["seq"])+1 == num(cpB["seq"]) {
			return hb, ""
		}
		return 0, "CHAIN_FRAME_INVALID"
	}
	doc := object(inc["checkpoint"])
	p := payload(doc)
	seq := num(p["seq"])
	if rec == nil || p["log_id"] != f["log_id"] || p["role"] != f["role"] || !logSameIssuer(object(p["issuer"]), object(cpB["issuer"])) || seq > num(cpB["seq"]) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	if cpA["log_id"] == p["log_id"] && (seq < num(cpA["seq"]) || !mode2 && seq == num(cpA["seq"])) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	h, code := logCP(in, doc, str(inc["checkpoint_txid"]), term, false, false, budget)
	if code != "" {
		return 0, code
	}
	kind := byte(2)
	if payload(rec)["type"] == "seallink-log-reinstatement/1" {
		kind = 3
	}
	if !logAncestor(p, cpB, object(inc["checkpoints_proof"])) || !logBatch(object(inc["batch_proof"]), p, rec, kind) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	return h, ""
}

// A role rotation affects an interval of heights. Query a representative at
// the beginning of every such interval, as well as its final endpoint.
func logBadAcrossInterval(in, record obj, role string, lo, hi uint64) (bool, string) {
	p := payload(record)
	pin := object(p["issuer"])
	c := object(in["chain"])
	name := str(pin["name"])
	if lo > hi {
		return false, "CHAIN_FRAME_INVALID"
	}
	if code := wireCheck(record, in, str(p["type"])); code != "" {
		if code == "WIRE_SIGNATURE" {
			return true, ""
		}
		return false, code
	}
	heights := []uint64{lo, hi}
	sources := []any{object(c["names"])[name]}
	sources = append(sources, list(object(c["name_registrations"])[name])...)
	found := false
	for _, v := range sources {
		line := object(v)
		if !coreSamePoint(object(pin["registration"]), object(line["registration"])) {
			continue
		}
		found = true
		if line["history_truncated"] == true || line["first_error_height"] != nil && num(line["first_error_height"]) <= hi {
			return false, "NAME_HISTORY_UNAVAILABLE"
		}
		for _, v := range list(line["updates"]) {
			u := object(v)
			h := num(u["confirmed_height"])
			if h >= lo && h <= hi {
				heights = append(heights, h)
			}
		}
	}
	if !found {
		return false, "NAME_HISTORY_UNAVAILABLE"
	}
	slices.Sort(heights)
	heights = slices.Compact(heights)
	transient := ""
	for _, h := range heights {
		v, ok := coreIssuer(in, record, pin, role, h)
		if !ok {
			return false, "UNIMPLEMENTED_ISSUER"
		}
		switch v {
		case "ADMIT":
			return false, ""
		case "WIRE_SIGNATURE", "NAME_OWNER_MISMATCH", "NAME_ROLE_CHANGED", "CRED_ISSUER_CLOSED", "NAME_NOT_FOUND", "NAME_VALUE_INVALID":
		default:
			if transient == "" {
				transient = v
			}
		}
	}
	if transient != "" {
		return false, transient
	}
	return true, ""
}
