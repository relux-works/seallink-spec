package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

func logOut(c, point obj) obj {
	return object(object(object(object(c["txs"])[str(point["txid"])])["outputs"])[fmt.Sprint(point["vout"])])
}
func logSpends(tx, point obj) bool {
	for _, v := range list(tx["inputs"]) {
		p := object(v)
		if p["prev_txid"] == point["txid"] && num(p["prev_vout"]) == num(point["vout"]) {
			return true
		}
	}
	return false
}
func logHead(j obj, id string) obj {
	head := object(object(j["log_heads"])[id])
	for _, field := range []string{"initial_entries", "entries"} {
		for _, v := range list(j[field]) {
			e := object(v)
			b := object(e["body"])
			if e["kind"] == "log-head" && b["log_id"] == id {
				head = b
			}
		}
	}
	return head
}
func logIdentity(p obj, termRoot string) string {
	pin := object(p["issuer"])
	m := obj{"network": p["network"], "genesis": p["genesis"], "role": p["role"], "issuer_name": pin["name"], "issuer_registration": pin["registration"], "genesis_seal_outpoint": p["genesis_seal_outpoint"]}
	if p["predecessor_log_id"] != nil {
		m["predecessor_log_id"] = p["predecessor_log_id"]
		m["predecessor_terminal_denials_root"] = termRoot
	}
	return hex.EncodeToString(wireTag("seallink-log-id/1", wireJCS(m)))
}
func logSameIssuer(a, b obj) bool {
	return a["name"] == b["name"] && coreEqual(a["registration"], b["registration"])
}
func logOutputLayout(tx, p obj) string {
	outputs := object(tx["outputs"])
	zero := object(outputs["0"])
	anchored := false
	for _, v := range list(tx["opreturns"]) {
		op := object(v)
		if strings.HasPrefix(str(op["script_pubkey_hex"]), "6a05534c4e4b14") {
			if n, ok := uintVal(op["vout"]); !ok || n != 0 {
				return "CHAIN_FRAME_INVALID"
			}
			anchored = true
		}
	}
	if zero != nil {
		if !strings.HasPrefix(str(zero["script_pubkey_hex"]), "6a05534c4e4b14") || num(zero["value_sat"]) != 0 {
			return "CHAIN_FRAME_INVALID"
		}
		anchored = true
	}
	if !anchored {
		return "UNIMPLEMENTED_ANCHOR_POSITION_EVIDENCE"
	}
	out1 := object(outputs["1"])
	key := "next_log_policy"
	if p["terminal"] == true {
		key = "handover_next_policy"
	}
	if pol := object(p[key]); pol != nil {
		spk, _, code := ledgerCompile(pol)
		if code != "" {
			return code
		}
		if out1["script_pubkey_hex"] != hex.EncodeToString(spk) {
			return "CHAIN_FRAME_INVALID"
		}
	} else {
		for k := range outputs {
			if k != "0" && k != "1" && k != "2" {
				return "CHAIN_FRAME_INVALID"
			}
		}
		if out1 != nil && out1["script_pubkey_hex"] != "51024e73" || out1 == nil && outputs["2"] != nil {
			return "CHAIN_FRAME_INVALID"
		}
	}
	return ""
}
func logWalk(in, tx, p obj, txid string, budget *int64) string {
	c := object(in["chain"])
	txs := object(c["txs"])
	pt := object(p["prev_log_outpoint"])
	gen := object(p["genesis_seal_outpoint"])
	seq := num(p["seq"])
	if seq < 1 || !logSpends(tx, pt) {
		return "CHAIN_FRAME_INVALID"
	}
	for {
		if *budget <= 0 {
			return "CHAIN_FRAME_INVALID"
		}
		*budget--
		funding := object(txs[str(pt["txid"])])
		out := logOut(c, pt)
		if out == nil || out["script_pubkey_hex"] == "51024e73" || out["spent_by_txid"] != txid {
			return "CHAIN_FRAME_INVALID"
		}
		if code := logConfirm(in, funding); code != "" {
			return code
		}
		if coreSamePoint(pt, gen) {
			if seq != 1 {
				return "CHAIN_FRAME_INVALID"
			}
			break
		}
		if seq <= 1 || num(pt["vout"]) != 1 {
			return "CHAIN_FRAME_INVALID"
		}
		h := num(funding["confirmed_height"])
		f, code := coreTxFrame(funding, &h)
		if code != "" {
			return code
		}
		if f["action"] != "0x14" {
			return "CHAIN_FRAME_INVALID"
		}
		var prev obj
		for _, v := range list(funding["inputs"]) {
			i := object(v)
			candidate := obj{"txid": i["prev_txid"], "vout": i["prev_vout"]}
			if seq == 2 && !coreSamePoint(candidate, gen) || seq > 2 && num(candidate["vout"]) != 1 {
				continue
			}
			if logOut(c, candidate)["spent_by_txid"] != pt["txid"] {
				continue
			}
			if prev != nil {
				return "UNIMPLEMENTED_AMBIGUOUS_PARENT"
			}
			prev = candidate
		}
		if prev == nil {
			return "CHAIN_FRAME_INVALID"
		}
		txid = str(pt["txid"])
		pt = prev
		seq--
	}
	if supplied := object(in["genesis_seal"]); supplied != nil {
		if !coreSamePoint(gen, supplied) {
			return "CHAIN_FRAME_INVALID"
		}
		s, _, err := ledgerCompile(object(supplied["script_policy"]))
		if err != "" || hex.EncodeToString(s) != logOut(c, gen)["script_pubkey_hex"] {
			return "CHAIN_FRAME_INVALID"
		}
	}
	return ""
}
func logFresh(in, p, tx obj, txid string) string {
	if p["terminal"] == true && p["handover_next_policy"] == nil {
		return ""
	}
	out := object(object(tx["outputs"])["1"])
	spender := str(out["spent_by_txid"])
	if spender == "" {
		if out["absent_from_utxo"] == true {
			return "CHAIN_FRAME_INVALID"
		}
		return ""
	}
	c := object(in["chain"])
	spend := object(object(c["txs"])[spender])
	if spend == nil || !logSpends(spend, obj{"txid": txid, "vout": jNumber(1)}) {
		return "CHAIN_FRAME_INVALID"
	}
	frame, code := coreTxFrame(spend, nil)
	if code != "" || frame["action"] != "0x14" {
		return "CHAIN_FRAME_INVALID"
	}
	if spend["confirmed_height"] == nil {
		if spend["in_mempool"] == true || spend["mempool"] == true {
			return ""
		}
		return "CHAIN_FRAME_INVALID"
	}
	if code := logConfirm(in, spend); code == "CHAIN_DEPTH_INSUFFICIENT" {
		return ""
	} else if code != "" {
		return code
	}
	return "CHAIN_FRAME_INVALID"
}
func logCP(in, doc obj, txid, termRoot string, head, honest bool, budget *int64) (uint64, string) {
	if code := wireCheck(doc, in, "seallink-log-checkpoint/1"); code != "" {
		return 0, code
	}
	p := payload(doc)
	if code := logChain(in, p); code != "" {
		return 0, code
	}
	if logIdentity(p, termRoot) != p["log_id"] {
		return 0, "CHAIN_FRAME_INVALID"
	}
	tx, h, code := logAnchor(in, doc, txid, "0x14")
	if code != "" {
		return 0, code
	}
	if v, ok := coreIssuer(in, doc, object(p["issuer"]), str(p["role"]), h); !ok || v != "ADMIT" {
		if !ok {
			return 0, "UNIMPLEMENTED_ISSUER"
		}
		return 0, v
	}
	if code := logOutputLayout(tx, p); code != "" {
		return 0, code
	}
	if code := logWalk(in, tx, p, txid, budget); code != "" {
		return 0, code
	}
	if honest {
		if num(p["batch_count"]) == 0 && p["batch_root"] != hex.EncodeToString(wireTag("seallink-batch-empty/1")) {
			return 0, "CHAIN_FRAME_INVALID"
		}
		if num(p["seq"]) == 1 && (p["checkpoints_root"] != hex.EncodeToString(wireMTH(nil)) || p["cumulative_entries_count"] != p["batch_count"]) {
			return 0, "CHAIN_FRAME_INVALID"
		}
		if p["predecessor_log_id"] != nil && num(p["seq"]) == 1 && (p["denials_root"] != termRoot || p["predecessor_terminal_denials_root"] != termRoot) {
			return 0, "CHAIN_FRAME_INVALID"
		}
	}
	if head {
		if code := logFresh(in, p, tx, txid); code != "" {
			return 0, code
		}
	}
	j := object(in["journal"])
	if code := logClosure(j, "log", str(p["log_id"])); code != "" {
		return 0, code
	}
	if j != nil {
		if code := continuity(j); code != "" {
			return 0, code
		}
	}
	return h, ""
}
func logHistory(in, doc obj, budget *int64) (string, string) {
	p := payload(doc)
	chain := list(in["predecessor_chain"])
	pred := str(p["predecessor_log_id"])
	if pred == "" {
		if len(chain) > 0 || in["predecessor_terminal_checkpoint"] != nil {
			return "", "CHAIN_FRAME_INVALID"
		}
		return "", ""
	}
	if len(chain) > 64 {
		return "", "CHAIN_FRAME_INVALID"
	}
	if len(chain) == 0 {
		return "", "UNIMPLEMENTED_PERSISTED_HANDOVER"
	}
	seen := map[string]bool{str(p["log_id"]): true}
	prev := p
	for _, v := range chain {
		item := object(v)
		cp := payload(object(item["checkpoint"]))
		if pred == "" || seen[pred] || cp["log_id"] != pred || cp["terminal"] != true || cp["handover_next_vout"] == nil || cp["role"] != p["role"] || !logSameIssuer(object(cp["issuer"]), object(p["issuer"])) || !coreSamePoint(object(prev["genesis_seal_outpoint"]), obj{"txid": item["checkpoint_txid"], "vout": cp["handover_next_vout"]}) {
			return "", "CHAIN_FRAME_INVALID"
		}
		seen[pred] = true
		prev = cp
		pred = str(cp["predecessor_log_id"])
	}
	if pred != "" {
		return "", "CHAIN_FRAME_INVALID"
	}
	root := ""
	for i := len(chain) - 1; i >= 0; i-- {
		item := object(chain[i])
		cp := object(item["checkpoint"])
		if _, code := logCP(in, cp, str(item["checkpoint_txid"]), root, false, true, budget); code != "" {
			return "", code
		}
		root = str(payload(cp)["denials_root"])
	}
	return root, ""
}
func logStandalone(in obj) string {
	cp := object(in["checkpoint"])
	p := payload(cp)
	tid := str(in["checkpoint_txid"])
	budget := coreInt(in["max_total_0x14_steps"], 16384)
	if code := wireCheck(cp, in, "seallink-log-checkpoint/1"); code != "" {
		return code
	}
	if code := logChain(in, p); code != "" {
		return code
	}
	term, code := logHistory(in, cp, &budget)
	if code != "" {
		return code
	}
	h, code := logCP(in, cp, tid, term, in["is_head"] != false, true, &budget)
	if code != "" {
		return code
	}
	if prev := object(in["prev_checkpoint"]); prev != nil {
		pp := payload(prev)
		pt := str(in["prev_checkpoint_txid"])
		if _, code := logCP(in, prev, pt, term, false, true, &budget); code != "" {
			return code
		}
		if p["log_id"] != pp["log_id"] || num(p["seq"]) != num(pp["seq"])+1 || num(p["cumulative_entries_count"]) != num(pp["cumulative_entries_count"])+num(p["batch_count"]) || p["prev_checkpoint_id"] != coreAddr(pp) || !coreSamePoint(object(p["prev_log_outpoint"]), obj{"txid": pt, "vout": pp["next_log_vout"]}) {
			return "CHAIN_FRAME_INVALID"
		}
	}
	j := object(in["journal"])
	if j == nil {
		return "ADMIT"
	}
	state := shallow(p)
	delete(state, "prev_log_outpoint")
	stateID := coreAddr(state)
	prev := logHead(j, str(p["log_id"]))
	c := object(in["chain"])
	tx := object(object(c["txs"])[tid])
	seq, old := num(p["seq"]), num(prev["max_seq"])
	id := str(p["log_id"])
	if prev != nil {
		if prev["issuer_name"] != object(p["issuer"])["name"] || !coreEqual(prev["issuer_registration"], object(p["issuer"])["registration"]) || prev["role"] != p["role"] || seq < old {
			return "CHAIN_FRAME_INVALID"
		}
		if seq == old && stateID != prev["checkpoint_state_id"] {
			b := obj{"subject": obj{"subject_kind": "log", "log_id": id, "role": p["role"]}, "cause": "LOG_COMPROMISED", "observed_at": c["now"], "observed_height": c["tip_height"]}
			if code := appendJournal(in, j, "closure", b); code != "" {
				return code
			}
			return "LOG_COMPROMISED"
		}
		if seq == old && prev["checkpoint_txid"] == tid {
			if in["expect_journal_writes"] != nil && num(in["expect_journal_writes"]) != 0 {
				return "ASSERTION_FAILED"
			}
			return "ADMIT"
		}
		if seq == old && object(c["blocks"])[str(prev["block_hash"])] != nil {
			return "CHAIN_FRAME_INVALID"
		}
		if seq > old && prev["terminal"] == true {
			return "CHAIN_FRAME_INVALID"
		}
		if seq == old+1 && (!coreSamePoint(object(p["prev_log_outpoint"]), object(prev["next_log_outpoint"])) || p["prev_checkpoint_id"] != prev["checkpoint_object_id"]) {
			return "CHAIN_FRAME_INVALID"
		}
	}
	b := obj{"log_id": id, "issuer_name": object(p["issuer"])["name"], "issuer_registration": object(p["issuer"])["registration"], "role": p["role"], "max_seq": p["seq"], "checkpoint_id": coreAddr(cp), "checkpoint_object_id": coreAddr(p), "checkpoint_state_id": stateID, "checkpoint_txid": tid, "block_hash": tx["block_hash"], "confirmed_height": jNumber(h), "denials_root": p["denials_root"], "checkpoints_root": p["checkpoints_root"], "terminal": p["terminal"]}
	for _, prefix := range []string{"next_log", "handover_next"} {
		if pol := p[prefix+"_policy"]; pol != nil {
			b[prefix+"_policy"] = pol
			b[prefix+"_outpoint"] = obj{"txid": tid, "vout": jNumber(1)}
		}
	}
	if pred := p["predecessor_log_id"]; pred != nil {
		b["predecessor_log_id"] = pred
	}
	if code := appendJournal(in, j, "log-head", b); code != "" {
		return code
	}
	if in["expect_journal_writes"] != nil && num(in["expect_journal_writes"]) != 1 || in["expect_log_head_txid"] != nil && in["expect_log_head_txid"] != b["checkpoint_txid"] {
		return "ASSERTION_FAILED"
	}
	if in["replay_restart_check"] == true {
		return "UNIMPLEMENTED_LOG_RESTART"
	}
	return "ADMIT"
}

// Rebuild the checkpoint root from a bottom-up RFC 9162 audit path.
func logRFCProof(proof obj, leaf []byte, index, n uint64, root string) bool {
	if num(proof["leaf_index"]) != index || num(proof["tree_size"]) != n || index >= n || n == 0 {
		return false
	}
	sn, fn := n-1, index
	cur := leaf
	for _, v := range list(proof["hashes"]) {
		s := wireHex(v)
		if len(s) != 32 || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			cur = wireTag(wireCkptNode, s, cur)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			cur = wireTag(wireCkptNode, cur, s)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(cur, wireHex(root))
}
