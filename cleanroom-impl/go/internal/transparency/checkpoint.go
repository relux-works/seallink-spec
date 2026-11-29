// Package transparency verifies checkpoint induction, log commitments and
// artifact policy. Facts absent from the snapshot are distinguished from refusal.
package transparency

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"

	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strconv"
	"strings"
)

type M = map[string]any

var m = protocol.Map
var a = protocol.Array
var s = protocol.String

func n(v any) int {
	u, ok := protocol.Uint(v)
	if !ok || u > 1<<53-1 {
		return -1
	}
	return int(u)
}
func hx(b []byte) string { return hex.EncodeToString(b) }
func raw(v any) []byte {
	b, e := hex.DecodeString(s(v))
	if e != nil {
		return nil
	}
	return b
}
func sha(b []byte) string { h := sha256.Sum256(b); return hx(h[:]) }
func jt(v any) []byte     { b, _ := wire.Canonical(v); return b }
func id(v any) string     { return sha(jt(v)) }
func eq(x, y any) bool {
	u, e := wire.Canonical(x)
	v, f := wire.Canonical(y)
	return e == nil && f == nil && bytes.Equal(u, v)
}
func tagged(t string, b ...[]byte) string { return hx(wire.CryptoDigest(t, bytes.Join(b, nil))) }
func point(tx any, vout any) M            { return M{"txid": tx, "vout": vout} }
func pt(v M) M                            { return point(v["txid"], v["vout"]) }
func out(tx M, v int) M                   { return m(m(tx["outputs"])[strconv.Itoa(v)]) }
func spend(tx, op M) bool {
	for _, v := range a(tx["inputs"]) {
		z := m(v)
		if z["prev_txid"] == op["txid"] && n(z["prev_vout"]) == n(op["vout"]) {
			return true
		}
	}
	return false
}
func marker(tx M) (M, bool) {
	f, e := ledger.Frame(raw(tx["opreturn_hex"]))
	if e == nil && f != nil {
		return f, true
	}
	for _, v := range a(tx["opreturns"]) {
		f, e = ledger.Frame(raw(m(v)["script_pubkey_hex"]))
		if e == nil && f != nil {
			return f, true
		}
	}
	f, e = ledger.Frame(raw(out(tx, 0)["script_pubkey_hex"]))
	return f, e == nil && f != nil
}

const invalid = "CHAIN_FRAME_INVALID"

type env struct {
	root                        string
	i, cfg, chain               M
	j                           *journal.Journal
	missing                     string
	steps, limit, depth, writes int
	closure, readonly           bool
	headID                      string
}

func (e *env) gap(s string) {
	if e.missing == "" {
		e.missing = s
	}
}
func (e *env) wire(v M) string {
	b, er := wire.Canonical(v)
	if er == nil {
		er = wire.Verify(e.root, b, e.cfg)
	}
	if er != nil {
		return er.Error()
	}
	return ""
}
func (e *env) closed(log, role string) bool {
	if e.j == nil {
		return false
	}
	return m(e.j.Snapshot()["closures"])["log:"+log+":"+role] != nil
}
func (e *env) head(log string) M {
	if e.j == nil {
		return nil
	}
	return m(m(e.j.Snapshot()["log_heads"])[log])
}
func (e *env) anchor(doc M, txid string) (M, string) {
	p := m(doc["payload"])
	if p["network"] != e.chain["network"] || p["genesis"] != e.chain["genesis"] {
		return nil, "CHAIN_MISMATCH"
	}
	if code := e.wire(doc); code != "" {
		return nil, code
	}
	tx := m(m(e.chain["txs"])[txid])
	if tx == nil || n(tx["confirmed_height"]) < 0 {
		return nil, "CRED_ANCHOR_MISSING"
	}
	if tx["block_hash"] == nil {
		return nil, "CHAIN_UNHEALTHY"
	}
	t, code := domain.Anchor(e.chain, txid, "0x14", id(doc), int64(e.depth))
	if code != "" {
		return nil, code
	}
	// Require actual output identity and amount. A bare script cannot prove either.
	indexed := false
	if z := out(t, 0); z != nil {
		f, er := ledger.Frame(raw(z["script_pubkey_hex"]))
		if er != nil || f == nil || f["action"] != "0x14" || f["commitment"] != id(doc) || n(z["value_sat"]) > 0 {
			return nil, invalid
		}
		indexed = n(z["value_sat"]) == 0
	}
	for _, q := range a(t["opreturns"]) {
		z := m(q)
		f, er := ledger.Frame(raw(z["script_pubkey_hex"]))
		if er == nil && f != nil && f["action"] == "0x14" {
			if n(z["vout"]) > 0 || n(z["value_sat"]) > 0 {
				return nil, invalid
			}
			indexed = indexed || n(z["vout"]) == 0 && n(z["value_sat"]) == 0
		}
	}
	if !indexed {
		e.gap("0x14 proof lacks indexed zero-value anchor output (SPEC-05 §6)")
	}
	issuer := m(p["issuer"])
	if !eq(m(doc["signatures"])["policy"], issuer["role_policy"]) {
		return nil, "WIRE_SIGNATURE"
	}
	o := domain.Run(e.root, "issuer_role", M{"chain": e.chain, "role": p["role"], "issuer_pin": issuer, "envelope": doc, "anchor_height": t["confirmed_height"]}, e.cfg)
	if o.Incomplete != "" {
		e.gap(o.Incomplete)
	} else if o.Code != "" {
		return nil, o.Code
	}
	return t, ""
}
func (e *env) shape(p, tx M, head bool, txid string) string {
	next := m(p["next_log_policy"])
	if p["terminal"] == true {
		next = m(p["handover_next_policy"])
	}
	if next != nil {
		spk, _, er := ledger.Compile(next)
		if er != nil || !bytes.Equal(spk, raw(out(tx, 1)["script_pubkey_hex"])) {
			return invalid
		}
		if head {
			q := out(tx, 1)
			sid := s(q["spent_by_txid"])
			var spender M
			for id, v := range m(e.chain["txs"]) {
				t := m(v)
				if spend(t, point(txid, 1)) {
					if sid != "" && sid != id {
						if _, ok := domain.Confirmed(e.chain, id); ok {
							return invalid
						}
						continue
					}
					spender = t
					sid = id
				}
			}
			if sid == "" {
				if q["absent_from_utxo"] == true {
					return invalid
				}
			} else {
				if spender == nil {
					return invalid
				}
				f, ok := marker(spender)
				if !ok || f["action"] != "0x14" {
					return invalid
				}
				if _, ok := domain.Confirmed(e.chain, sid); ok {
					if n(e.chain["tip_height"])-n(spender["confirmed_height"])+1 >= e.depth {
						return invalid
					}
				} else if spender["mempool"] != true && spender["in_mempool"] != true {
					return invalid
				}
			}
		}
	} else {
		outs := m(tx["outputs"])
		for idx := range outs {
			v, er := strconv.Atoi(idx)
			if er != nil || v < 0 || v > 2 || v == 2 && out(tx, 1) == nil {
				return invalid
			}
		}
		if v := out(tx, 1); v != nil && v["script_pubkey_hex"] != "51024e73" {
			return invalid
		}
	}
	return ""
}
func (e *env) walk(p, tx, ex M) string {
	first := m(p["genesis_seal_outpoint"])
	cur := m(p["prev_log_outpoint"])
	if !spend(tx, cur) {
		return invalid
	}
	seq := n(p["seq"])
	if seq < 1 {
		return invalid
	}
	for seq > 1 {
		e.steps++
		if e.steps > e.limit || n(cur["vout"]) != 1 {
			return invalid
		}
		if ex != nil && n(ex["max_seq"]) == seq-1 && eq(ex["next_log_outpoint"], cur) {
			return ""
		}
		t, ok := domain.Confirmed(e.chain, s(cur["txid"]))
		if !ok {
			return invalid
		}
		f, ok := marker(t)
		if !ok || f["action"] != "0x14" || out(t, 1) == nil || s(out(t, 1)["script_pubkey_hex"]) == "51024e73" {
			return invalid
		}
		var parents []M
		for _, v := range a(t["inputs"]) {
			in := m(v)
			q := point(in["prev_txid"], in["prev_vout"])
			pr := m(m(e.chain["txs"])[s(q["txid"])])
			mf, ok := marker(pr)
			if eq(q, first) || n(q["vout"]) == 1 && ok && mf["action"] == "0x14" {
				parents = append(parents, q)
			}
		}
		if len(parents) != 1 {
			return invalid
		}
		cur = parents[0]
		seq--
	}
	if !eq(cur, first) {
		return invalid
	}
	return ""
}
func (e *env) equivocation(log, role string) string {
	if e.missing != "" {
		return "?" + e.missing
	}
	if e.j != nil && !e.readonly {
		body := M{"cause": "LOG_COMPROMISED", "observed_at": e.chain["now"], "observed_height": e.chain["tip_height"], "subject": M{"subject_kind": "log", "log_id": log, "role": role}}
		if er := e.j.Append("closure", body); er != nil {
			return er.Error()
		}
		e.writes++
		e.closure = true
	}
	return "LOG_COMPROMISED"
}
func (e *env) cp(doc M, txid string, pre M, head bool, predDR string, record bool) (string, string) {
	p := m(doc["payload"])
	issuer := m(p["issuer"])
	seq := n(p["seq"])
	log, role := s(p["log_id"]), s(p["role"])
	if e.closed(log, role) {
		return "", "LOG_COMPROMISED"
	}
	if seq < 1 {
		return "", invalid
	}
	tx, code := e.anchor(doc, txid)
	if code != "" {
		return "", code
	}
	if code = e.shape(p, tx, head, txid); code != "" {
		return "", code
	}
	seed := M{"network": p["network"], "genesis": p["genesis"], "genesis_seal_outpoint": p["genesis_seal_outpoint"], "issuer_name": issuer["name"], "issuer_registration": issuer["registration"], "role": role}
	if p["predecessor_log_id"] != nil {
		if predDR == "" {
			return "", invalid
		}
		seed["predecessor_log_id"] = p["predecessor_log_id"]
		seed["predecessor_terminal_denials_root"] = predDR
		if seq == 1 && (p["denials_root"] != predDR || p["predecessor_terminal_denials_root"] != predDR) {
			return "", invalid
		}
	}
	if tagged("seallink-log-id/1", jt(seed)) != log {
		return "", invalid
	}
	if n(p["batch_count"]) == 0 && p["batch_root"] != tagged("seallink-batch-empty/1") {
		return "", invalid
	}
	if seq == 1 && (p["checkpoints_root"] != tagged("seallink-log-ckpt-empty/1") || n(p["batch_count"]) != n(p["cumulative_entries_count"])) {
		return "", invalid
	}
	if seal := m(e.i["genesis_seal"]); seal != nil && p["predecessor_log_id"] == nil && record {
		if !eq(pt(seal), p["genesis_seal_outpoint"]) {
			return "", invalid
		}
		b, _, er := ledger.Compile(m(seal["script_policy"]))
		t := m(m(e.chain["txs"])[s(seal["txid"])])
		if er != nil || hx(b) != s(out(t, n(seal["vout"]))["script_pubkey_hex"]) {
			return "", invalid
		}
	}
	ex := e.head(log)
	if ex != nil && (ex["issuer_name"] != nil && ex["issuer_name"] != issuer["name"] || ex["issuer_registration"] != nil && !eq(ex["issuer_registration"], issuer["registration"]) || n(ex["max_seq"]) > seq || ex["terminal"] == true && seq > n(ex["max_seq"])) {
		return "", invalid
	}
	state := M{}
	for k, v := range p {
		if k != "prev_log_outpoint" {
			state[k] = v
		}
	}
	st := id(state)
	if pre != nil {
		q := m(pre["payload"])
		if q["log_id"] != log || q["terminal"] == true || q["role"] != p["role"] || n(q["seq"])+1 != seq || p["prev_checkpoint_id"] != id(q) || n(q["cumulative_entries_count"])+n(p["batch_count"]) != n(p["cumulative_entries_count"]) {
			return "", invalid
		}
		if c := e.wire(pre); c != "" {
			return "", invalid
		}
		t, ok := domain.Confirmed(e.chain, s(m(p["prev_log_outpoint"])["txid"]))
		f, k := marker(t)
		if !ok || !k || f["commitment"] != id(pre) {
			return "", invalid
		}
	}
	if ex != nil && n(ex["max_seq"])+1 == seq {
		if ex["checkpoint_object_id"] != p["prev_checkpoint_id"] || !eq(ex["next_log_outpoint"], p["prev_log_outpoint"]) {
			return "", invalid
		}
	}
	if c := e.walk(p, tx, ex); c != "" {
		return "", c
	}
	if ex != nil && n(ex["max_seq"]) == seq {
		if prev := s(ex["checkpoint_state_id"]); prev != "" && prev != st {
			return "", e.equivocation(log, role)
		}
		if ex["checkpoint_state_id"] == nil && ex["checkpoint_object_id"] != nil && ex["checkpoint_object_id"] != id(p) {
			return "", e.equivocation(log, role)
		}
		if ex["checkpoint_txid"] == txid {
			e.headID = txid
			return s(p["denials_root"]), ""
		}
	}
	if record && !e.readonly && e.j != nil && e.missing == "" {
		b := M{"log_id": log, "role": role, "issuer_name": issuer["name"], "issuer_registration": issuer["registration"], "max_seq": p["seq"], "terminal": p["terminal"], "checkpoints_root": p["checkpoints_root"], "denials_root": p["denials_root"], "checkpoint_txid": txid, "checkpoint_id": id(doc), "checkpoint_object_id": id(p), "checkpoint_state_id": st, "block_hash": tx["block_hash"], "confirmed_height": tx["confirmed_height"]}
		if p["next_log_policy"] != nil {
			b["next_log_outpoint"] = point(txid, 1)
			b["next_log_policy"] = p["next_log_policy"]
		}
		if er := e.j.Append("log-head", b); er != nil {
			return "", er.Error()
		}
		e.writes++
		e.headID = txid
	}
	return s(p["denials_root"]), ""
}
func (e *env) checkpoint(doc M, txid string, head bool) string {
	p := m(doc["payload"])
	chain := a(e.i["predecessor_chain"])
	if len(chain) > 64 {
		return invalid
	}
	if pr := m(e.i["predecessor_terminal_checkpoint"]); pr != nil {
		if len(chain) != 0 {
			return invalid
		}
		chain = []any{pr}
	}
	expected := s(p["predecessor_log_id"])
	seen := map[string]bool{s(p["log_id"]): true}
	var order []M
	for _, z := range chain {
		pred := m(z)
		q := m(m(pred["checkpoint"])["payload"])
		if expected == "" || q["log_id"] != expected || seen[expected] || q["terminal"] != true || q["handover_next_policy"] == nil {
			return invalid
		}
		seen[expected] = true
		order = append(order, pred)
		expected = s(q["predecessor_log_id"])
	}
	var dr string
	if expected != "" {
		first := expected
		for expected != "" {
			if seen[expected] || len(seen) > 65 {
				return invalid
			}
			seen[expected] = true
			if e.closed(expected, s(p["role"])) {
				return "LOG_COMPROMISED"
			}
			h := e.head(expected)
			if h == nil || h["terminal"] != true {
				return invalid
			}
			if expected == first {
				dr = s(h["denials_root"])
			}
			expected = s(h["predecessor_log_id"])
		}
	}
	for j := len(order) - 1; j >= 0; j-- {
		q := order[j]
		doc := m(q["checkpoint"])
		id := s(q["checkpoint_txid"])
		if j == 0 {
			if !eq(p["genesis_seal_outpoint"], point(id, 1)) {
				return invalid
			}
		} else if !eq(m(m(order[j-1]["checkpoint"])["payload"])["genesis_seal_outpoint"], point(id, 1)) {
			return invalid
		}
		var code string
		dr, code = e.cp(doc, id, nil, false, dr, false)
		if code != "" {
			if code == "LOG_COMPROMISED" {
				return code
			}
			return invalid
		}
	}
	_, code := e.cp(doc, txid, m(e.i["prev_checkpoint"]), head, dr, true)
	return code
}
func Run(root, runner string, i, cfg M) protocol.Observation {
	e := env{root: root, i: i, cfg: cfg, chain: m(i["chain"]), limit: 16384, depth: 1}
	for _, k := range []string{"required_depth", "operator_min_depth"} {
		if v := n(i[k]); v > e.depth {
			e.depth = v
		}
	}
	if v := n(i["max_total_0x14_steps"]); v >= 0 {
		e.limit = v
	}
	if st := m(i["journal"]); st != nil {
		j, er := journal.Open(root, st, cfg)
		if er != nil {
			return protocol.Refuse(er.Error())
		}
		e.j = j
	}
	var c string
	switch runner {
	case "log_checkpoint":
		c = e.checkpoint(m(i["checkpoint"]), s(i["checkpoint_txid"]), i["is_head"] == true)
	case "log_fraud":
		c = e.fraud()
	case "artifact_ticket":
		e.readonly = true
		c = e.ticket()
	default:
		return protocol.Missing("unknown transparency runner")
	}
	if c == "" && e.j != nil && i["replay_restart_check"] == true {
		copy, er := e.j.Restart()
		if er != nil {
			return protocol.Refuse(er.Error())
		}
		if !journal.EquivalentState(e.j.Snapshot(), copy.Snapshot()) {
			return protocol.Missing("independent journal replay disagreed with live log state")
		}
	}
	if e.missing != "" && c == denied {
		return protocol.Missing(e.missing)
	}
	if strings.HasPrefix(c, "incomplete: ") {
		return protocol.Missing(c)
	}
	if e.missing != "" && (c == "" || c == "LOG_COMPROMISED" && !e.closed(s(m(m(i["checkpoint"])["payload"])["log_id"]), s(m(m(i["checkpoint"])["payload"])["role"]))) {
		return protocol.Missing(e.missing)
	}
	var o protocol.Observation
	if c == "" {
		o = protocol.Admit()
	} else if strings.HasPrefix(c, "?") {
		return protocol.Missing(c[1:])
	} else {
		o = protocol.Refuse(c)
	}
	o.Effects = M{"zero_closures": !e.closure, "zero_writes": e.writes == 0, "journal_writes": e.writes, "closure_written": e.closure, "log_head_txid": e.headID}
	return o
}
