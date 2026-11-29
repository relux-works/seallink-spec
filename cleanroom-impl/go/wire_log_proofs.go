package main

import (
	"bytes"
	"encoding/hex"
	"math/bits"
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
	if in["expected_log_id"] != nil && hp["log_id"] != in["expected_log_id"] {
		found := false
		for _, v := range list(ctx["predecessor_chain"]) {
			if payload(object(object(v)["checkpoint"]))["log_id"] == in["expected_log_id"] {
				found = true
			}
		}
		if !found {
			return 0, "CHAIN_FRAME_INVALID"
		}
	}
	issuer := object(p["issuer"])
	if role == "notary" {
		issuer = object(p["notary"])
	}
	if ep["log_id"] != p["log_id"] || hp["role"] != role || ep["role"] != role || !logSameIssuer(issuer, object(ep["issuer"])) || !logSameIssuer(issuer, object(hp["issuer"])) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	if ep["log_id"] != hp["log_id"] {
		return 0, "UNIMPLEMENTED_CROSS_LOG_INCLUSION"
	}
	hh, code := logCP(a, head, str(ctx["head_checkpoint_txid"]), term, true, true, &budget)
	if code != "" {
		return 0, code
	}
	eh := hh
	if !coreEqual(cp, head) || ctx["checkpoint_txid"] != ctx["head_checkpoint_txid"] {
		eh, code = logCP(a, cp, str(ctx["checkpoint_txid"]), term, false, true, &budget)
		if code != "" {
			return 0, code
		}
	}
	if !logAncestor(ep, hp, object(ctx["checkpoints_proof"])) || !logBatch(object(ctx["batch_proof"]), ep, doc, 1) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	if maxAge, ok := uintVal(in["heartbeat_max_blocks"]); ok && !(hp["terminal"] == true && hp["handover_next_policy"] == nil) && num(object(in["chain"])["tip_height"])-hh > maxAge {
		return 0, "CRED_WINDOW_CLOSED"
	}
	j := object(in["journal"])
	if prior := logHead(j, str(hp["log_id"])); prior != nil {
		if num(prior["max_seq"]) > num(hp["seq"]) {
			return 0, "CHAIN_FRAME_INVALID"
		}
		return 0, "UNIMPLEMENTED_LOG_HEAD_RECONCILIATION"
	}
	prefix := map[string]string{"cred": "cred", "notary": "act", "release": "rel"}[role]
	key := prefix + ":" + coreAddr(p) + "|*"
	proof := object(ctx["smt_proof"])
	if !logSMT(proof, hp, key) {
		return 0, "CHAIN_FRAME_INVALID"
	}
	if role == "notary" && (ctx["target_smt_proof"] != nil || ctx["target_state_record"] != nil) {
		return 0, "UNIMPLEMENTED_TARGET_DENIAL"
	}
	if proof["state"] == "included" {
		rec := object(ctx["state_record"])
		rp := payload(rec)
		if proof["value"] != coreAddr(rec) || rp["denial_key"] != key || rp["role"] != role || !logSameIssuer(issuer, object(rp["issuer"])) {
			return 0, "CHAIN_FRAME_INVALID"
		}
		if rp["log_id"] != hp["log_id"] {
			return 0, "UNIMPLEMENTED_INHERITED_DENIAL"
		}
		kind := byte(2)
		if rp["type"] == "seallink-log-reinstatement/1" {
			kind = 3
		} else if rp["type"] != "seallink-log-revocation/1" {
			return 0, "CHAIN_FRAME_INVALID"
		}
		if code := wireCheck(rec, in, str(rp["type"])); code != "" {
			return 0, code
		}
		anchor := hh
		if inc := object(ctx["state_record_inclusion"]); inc != nil {
			icp := object(inc["checkpoint"])
			ip := payload(icp)
			if ip["log_id"] != hp["log_id"] || !logSameIssuer(issuer, object(ip["issuer"])) || ip["role"] != role {
				return 0, "CHAIN_FRAME_INVALID"
			}
			anchor, code = logCP(a, icp, str(inc["checkpoint_txid"]), term, false, true, &budget)
			if code != "" {
				return 0, code
			}
			if !logAncestor(ip, hp, object(inc["checkpoints_proof"])) || !logBatch(object(inc["batch_proof"]), ip, rec, kind) {
				return 0, "CHAIN_FRAME_INVALID"
			}
		}
		if code, ok := coreIssuer(in, rec, object(rp["issuer"]), role, anchor); !ok || code != "ADMIT" {
			if !ok {
				return 0, "UNIMPLEMENTED_ISSUER"
			}
			return 0, code
		}
		if kind == 2 || in["allow_reinstatement"] == false {
			return 0, "LOG_ENTRY_REVOKED"
		}
	} else if ctx["state_record"] != nil {
		return 0, "CHAIN_FRAME_INVALID"
	}
	return eh, ""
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
	var issuer obj
	var bHeight uint64
	for _, key := range []string{"cp_b", "cp_next", "cp_a", "cp_prev"} {
		env := object(f[key])
		if env == nil {
			continue
		}
		p := payload(env)
		a := shallow(in)
		a["predecessor_chain"] = f["predecessor_chain"]
		if p["role"] != f["role"] || p["genesis"] != f["genesis"] || p["network"] != f["network"] {
			return "CHAIN_FRAME_INVALID"
		}
		if issuer == nil {
			issuer = object(p["issuer"])
		} else if !logSameIssuer(issuer, object(p["issuer"])) {
			return "CHAIN_FRAME_INVALID"
		}
		if p["log_id"] != f["log_id"] {
			if len(list(f["predecessor_chain"])) > 0 {
				return "UNIMPLEMENTED_FRAUD_HANDOVER"
			}
			return "CHAIN_FRAME_INVALID"
		}
		if !coreSamePoint(object(p["genesis_seal_outpoint"]), object(f["genesis_seal_outpoint"])) || p["predecessor_log_id"] != f["predecessor_log_id"] {
			return "CHAIN_FRAME_INVALID"
		}
		term, code := logHistory(a, env, &budget)
		if code != "" {
			return code
		}
		h, code := logCP(a, env, str(f[key+"_txid"]), term, false, false, &budget)
		if code != "" {
			return code
		}
		if key == "cp_b" {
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
		if !logAncestor(cpA, cpB, object(f["checkpoints_proof"])) {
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
		if f["rec_b_inclusion"] != nil {
			return "UNIMPLEMENTED_FRAUD_RECORD_INCLUSION"
		}
		if proof["state"] == "absent" {
			proven = true
		} else {
			rec := object(f["rec_b"])
			rp := payload(rec)
			if proof["value"] != coreAddr(rec) || rp["denial_key"] != p["denial_key"] || rp["log_id"] != p["log_id"] {
				return "CHAIN_FRAME_INVALID"
			}
			if num(rp["state_seq"]) >= num(p["state_seq"]) {
				return "UNIMPLEMENTED_FRAUD_ROLE_HISTORY"
			}
			proven = true
		}
	case "illegal_reversion":
		if f["rec_b_inclusion"] != nil {
			return "UNIMPLEMENTED_FRAUD_RECORD_INCLUSION"
		}
		a, b := object(f["smt_proof_a"]), object(f["smt_proof_b"])
		if !logSMT(b, cpB, str(b["key_str"])) {
			return "CHAIN_FRAME_INVALID"
		}
		if cpA != nil {
			if !logAncestor(cpA, cpB, object(f["checkpoints_proof"])) || num(cpA["seq"]) >= num(cpB["seq"]) || !logSMT(a, cpA, str(b["key_str"])) {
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
		if a["state"] != "included" {
			if b["state"] != "included" {
				return "CHAIN_FRAME_INVALID"
			}
			proven = num(pb["state_seq"]) != 1 || pb["type"] != "seallink-log-revocation/1" || pb["denial_key"] != b["key_str"] || pb["role"] != f["role"] || pb["log_id"] != f["log_id"] || !logSameIssuer(issuer, object(pb["issuer"]))
		} else {
			// Signature validity of the old record is evaluated at its introduction.
			// A live-tip signature check would make honest rotations look like fraud.
			return "UNIMPLEMENTED_FRAUD_OLD_RECORD_AUTH"
		}
		if !proven {
			return "UNIMPLEMENTED_FRAUD_ROLE_HISTORY"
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
	j := object(in["journal"])
	if j != nil {
		c := object(in["chain"])
		body := obj{"subject": obj{"subject_kind": "log", "log_id": f["log_id"], "role": f["role"]}, "cause": "LOG_COMPROMISED", "observed_at": c["now"], "observed_height": jNumber(bHeight)}
		if code := appendJournal(in, j, "closure", body); code != "" {
			return code
		}
	}
	if in["post_fraud_ticket"] != nil || in["post_fraud_release"] != nil {
		return "UNIMPLEMENTED_FRAUD_POSTCONDITION"
	}
	return "ADMIT"
}
