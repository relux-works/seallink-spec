package transparency

import (
	"encoding/binary"
	"math/bits"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/ledger"
	"strings"
)

func ckNode(l, r string) string { return tagged("seallink-log-ckpt-node/1", raw(l), raw(r)) }
func ckLeaf(seq int, cp M) string {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(seq))
	return tagged("seallink-log-ckpt-leaf/1", b, raw(id(cp)))
}
func ckFold(peaks []string) string {
	if len(peaks) == 0 {
		return tagged("seallink-log-ckpt-empty/1")
	}
	r := peaks[len(peaks)-1]
	for j := len(peaks) - 2; j >= 0; j-- {
		r = ckNode(peaks[j], r)
	}
	return r
}
func historyProof(q, p, h M) bool {
	size := n(q["tree_size"])
	idx := n(q["leaf_index"])
	s1, s2 := n(p["seq"]), n(h["seq"])
	if size != s2-1 || idx != s1-1 || idx < 0 || idx >= size {
		return false
	}
	r := ckLeaf(s1, p)
	last := size - 1
	for _, z := range a(q["hashes"]) {
		if last == 0 || len(raw(z)) != 32 {
			return false
		}
		if idx&1 != 0 || idx == last {
			r = ckNode(s(z), r)
			for idx != 0 && idx&1 == 0 {
				idx >>= 1
				last >>= 1
			}
		} else {
			r = ckNode(r, s(z))
		}
		idx >>= 1
		last >>= 1
	}
	return last == 0 && h["checkpoints_root"] == r
}
func sameIssuer(a, b M) bool {
	return a["name"] == b["name"] && eq(a["registration"], b["registration"])
}
func objectLogID(p M, dr string) string {
	pin := m(p["issuer"])
	seed := M{"network": p["network"], "genesis": p["genesis"], "genesis_seal_outpoint": p["genesis_seal_outpoint"], "issuer_name": pin["name"], "issuer_registration": pin["registration"], "role": p["role"]}
	if p["predecessor_log_id"] != nil {
		seed["predecessor_log_id"] = p["predecessor_log_id"]
		seed["predecessor_terminal_denials_root"] = dr
	}
	return tagged("seallink-log-id/1", jt(seed))
}
func (e *env) fraud() string {
	f := m(e.i["fraud"])
	if f["network"] != e.chain["network"] || f["genesis"] != e.chain["genesis"] {
		return "CHAIN_MISMATCH"
	}
	if c := e.wire(f); c != "" {
		return c
	}
	nameA, nameB := "cp_a", "cp_b"
	mode := s(f["fraud_mode"])
	if mode == "invalid_checkpoint_chain" {
		nameA, nameB = "cp_prev", "cp_next"
	}
	b := m(f[nameB])
	pb := m(b["payload"])
	if pb["role"] != f["role"] || !eq(pb["genesis_seal_outpoint"], f["genesis_seal_outpoint"]) || pb["log_id"] != f["log_id"] {
		return invalid
	}
	if pb["predecessor_log_id"] == nil && len(a(f["predecessor_chain"])) != 0 {
		return invalid
	}
	tb, c := e.anchor(b, s(f[nameB+"_txid"]))
	if c != "" {
		return c
	}
	ad := m(f[nameA])
	pa := m(ad["payload"])
	var ta M
	if ad != nil {
		if pa["role"] != pb["role"] || !sameIssuer(m(pa["issuer"]), m(pb["issuer"])) {
			return invalid
		}
		var c string
		ta, c = e.anchor(ad, s(f[nameA+"_txid"]))
		if c != "" {
			return c
		}
	}
	if pb["predecessor_log_id"] != nil || ad != nil && pa["log_id"] != pb["log_id"] {
		return "?fraud verification must authenticate the entire predecessor log chain before closing"
	}
	if objectLogID(pb, "") != pb["log_id"] || ad != nil && objectLogID(pa, "") != pa["log_id"] {
		return invalid
	}
	if !spend(tb, m(pb["prev_log_outpoint"])) {
		return invalid
	}
	proven := false
	if mode == "invalid_checkpoint_chain" {
		seq := n(pb["seq"])
		if seq == 1 {
			proven = pb["checkpoints_root"] != ckFold(nil) || n(pb["batch_count"]) != n(pb["cumulative_entries_count"])
		} else {
			if ad == nil || n(pa["seq"])+1 != seq || !eq(pb["prev_log_outpoint"], point(f["cp_prev_txid"], 1)) || pb["prev_checkpoint_id"] != id(pa) {
				return invalid
			}
			var peaks []string
			for _, v := range a(f["peaks"]) {
				peaks = append(peaks, s(v))
			}
			sz := seq - 2
			if len(peaks) != bits.OnesCount(uint(sz)) || ckFold(peaks) != pa["checkpoints_root"] {
				return invalid
			}
			leaf := ckLeaf(seq-1, pa)
			for sz&1 != 0 {
				leaf = ckNode(peaks[len(peaks)-1], leaf)
				peaks = peaks[:len(peaks)-1]
				sz >>= 1
			}
			peaks = append(peaks, leaf)
			proven = ckFold(peaks) != pb["checkpoints_root"] || n(pb["cumulative_entries_count"]) != n(pa["cumulative_entries_count"])+n(pb["batch_count"])
		}
	}
	if mode != "invalid_checkpoint_chain" {
		if ad == nil {
			return invalid
		}
		if !eq(ad, b) && !historyProof(m(f["checkpoints_proof"]), pa, pb) {
			return invalid
		}
		var key string
		var qa, qb, recA M
		if mode == "revocation_omission" {
			recA = m(f["revocation"])
			p := m(recA["payload"])
			key = s(p["denial_key"])
			if e.wire(recA) != "" || !ledger.VerifyBatch(m(f["batch_proof"]), tagged("seallink-log-entry/1", []byte{2}, raw(id(recA))), s(pa["batch_root"])) {
				return invalid
			}
			qb = m(f["smt_proof"])
		} else {
			recA = m(f["rec_a"])
			qa = m(f["smt_proof_a"])
			qb = m(f["smt_proof_b"])
			key = s(qa["key_str"])
			if !ledger.VerifySMT(qa, key, s(pa["denials_root"])) {
				return invalid
			}
			if qa["state"] == "included" && qa["value"] != id(recA) {
				return invalid
			}
		}
		if !ledger.VerifySMT(qb, key, s(pb["denials_root"])) {
			return invalid
		}
		if qb["state"] == "absent" {
			proven = mode == "revocation_omission" || qa["state"] == "included"
		} else {
			rb := m(f["rec_b"])
			if rb == nil || qb["value"] != id(rb) {
				return invalid
			}
			rp, ap := m(rb["payload"]), m(recA["payload"])
			if rp["denial_key"] != key || rp["role"] != pb["role"] || rp["log_id"] != pb["log_id"] {
				return invalid
			}
			if z := m(f["rec_b_inclusion"]); z != nil {
				cp := m(z["checkpoint"])
				p := m(cp["payload"])
				if p["log_id"] != pb["log_id"] || n(p["seq"]) > n(pb["seq"]) || n(p["seq"]) < n(pa["seq"]) || mode == "illegal_reversion" && n(p["seq"]) == n(pa["seq"]) {
					return invalid
				}
				if _, c := e.anchor(cp, s(z["checkpoint_txid"])); c != "" {
					return invalid
				}
				kind := byte(2)
				if strings.Contains(s(rp["type"]), "reinstatement") {
					kind = 3
				}
				if !ledger.VerifyBatch(m(z["batch_proof"]), tagged("seallink-log-entry/1", []byte{kind}, raw(id(rb))), s(p["batch_root"])) {
					return invalid
				}
			}
			if mode == "revocation_omission" {
				proven = n(rp["state_seq"]) < n(ap["state_seq"])
			} else if qa["state"] == "absent" {
				proven = n(rp["state_seq"]) != 1 || rp["prev_record_id"] != nil
			} else if id(rb) != id(recA) {
				proven = n(rp["state_seq"]) <= n(ap["state_seq"]) || n(rp["state_seq"]) == n(ap["state_seq"])+1 && rp["prev_record_id"] != id(recA)
			}
			if !proven && id(rb) != id(recA) && (m(f["rec_b_inclusion"]) != nil || n(pb["seq"]) == 1 || n(pb["seq"]) == n(pa["seq"])+1) {
				if x := m(m(e.chain["names"])[s(m(pb["issuer"])["name"])]); x["history_truncated"] == true {
					return "NAME_HISTORY_UNAVAILABLE"
				}
				e.gap("historical signatures for queued state records require every signing policy in the checkpoint interval")
				if e.wire(rb) != "" {
					proven = true
				}
			}
		}
		if recA != nil && m(recA["payload"])["issuer"] != nil {
			rp := m(recA["payload"])
			if role := domain.RoleAt(e.root, e.chain, m(rp["issuer"]), s(rp["role"]), n(ta["confirmed_height"])); role != "" {
				return invalid
			}
		}
	}
	if !proven {
		if e.missing != "" && strings.HasPrefix(e.missing, "historical") {
			return "?" + e.missing
		}
		return invalid
	}
	if e.missing != "" {
		return "?" + e.missing
	}
	if e.j != nil {
		body := M{"cause": "LOG_COMPROMISED", "observed_at": e.chain["now"], "observed_height": e.chain["tip_height"], "subject": M{"subject_kind": "log", "log_id": f["log_id"], "role": f["role"]}}
		if er := e.j.Append("closure", body); er != nil {
			return er.Error()
		}
		e.writes++
		e.closure = true
	}
	if e.i["post_fraud_ticket"] != nil || e.i["post_fraud_release"] != nil {
		return "?post-fraud lookup requires a shared journal view"
	}
	return ""
}
