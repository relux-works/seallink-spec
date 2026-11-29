package transparency

import (
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"strings"
)

// Item verifies the dedicated log-tracked continuation of a credential, release,
// or notary-act runner. Other lifecycles stay on the ordinary domain pipeline.
func Item(root, runner string, i, cfg M) protocol.Observation {
	field := runner
	role := "cred"
	prefix := "cred:"
	pinField := "issuer"
	switch runner {
	case "notary_act":
		field = "notary"
		if i[field] == nil {
			field = "notary_act"
		}
		role = "notary"
		prefix = "act:"
		pinField = "notary"
	case "release":
		role = "release"
		prefix = "rel:"
	case "credential":
	default:
		return protocol.Missing("unknown log item type")
	}
	doc := m(i[field])
	p := m(doc["payload"])
	if p["lifecycle"] != "log_tracked" {
		return domain.Run(root, runner, i, cfg)
	}
	early := domain.Run(root, runner, i, cfg)
	if early.Incomplete == "" {
		return early
	}
	if !strings.Contains(early.Incomplete, "authenticated log checkpoint") && !strings.Contains(early.Incomplete, "expected_log_id") {
		return early
	}
	e := env{root: root, i: i, cfg: cfg, chain: m(i["chain"]), limit: 16384, depth: 1}
	if u := n(i["operator_min_depth"]); u > 1 {
		e.depth = u
	}
	if st := m(i["journal"]); st != nil {
		j, err := journal.Open(root, st, cfg)
		if err != nil {
			return protocol.Refuse(err.Error())
		}
		e.j = j
	}
	ctx := m(i["log_ctx"])
	cp := m(ctx["checkpoint"])
	pc := m(cp["payload"])
	head := m(ctx["head_checkpoint"])
	ph := m(head["payload"])
	hid := s(ctx["head_checkpoint_txid"])
	cid := s(ctx["checkpoint_txid"])
	if head == nil {
		head = cp
		ph = pc
		hid = cid
	}
	if ctx == nil || cp == nil || cid == "" {
		return protocol.Refuse("CRED_ANCHOR_MISSING")
	}
	if projected := s(i["expected_log_id"]); projected != "" && projected != s(ph["log_id"]) && len(a(ctx["predecessor_chain"])) == 0 {
		return protocol.Refuse(invalid)
	}
	if p["log_id"] != pc["log_id"] || pc["role"] != role || ph["role"] != role || !sameIssuer(m(p[pinField]), m(pc["issuer"])) {
		return protocol.Refuse(invalid)
	}
	J := e.j
	e.readonly = true // item verification does not publish a new durable log head
	if J != nil {
		if m(J.Snapshot()["closures"])["log:"+s(p["log_id"])+":"+role] != nil {
			return protocol.Refuse("LOG_COMPROMISED")
		}
	}
	e.i = M{"predecessor_chain": ctx["predecessor_chain"]}
	if c := e.checkpoint(cp, cid, false); c != "" {
		return protocol.Refuse(c)
	}
	if c := e.checkpoint(head, hid, true); c != "" {
		return protocol.Refuse(c)
	}
	if !eq(cp, head) && !historyProof(m(ctx["checkpoints_proof"]), pc, ph) {
		return protocol.Refuse(invalid)
	}
	if !ledger.VerifyBatch(m(ctx["batch_proof"]), tagged("seallink-log-entry/1", []byte{1}, raw(id(doc))), s(pc["batch_root"])) {
		return protocol.Refuse(invalid)
	}
	q := m(ctx["smt_proof"])
	key := prefix + id(p) + "|*"
	if !ledger.VerifySMT(q, key, s(ph["denials_root"])) {
		return protocol.Refuse(invalid)
	}
	t, _ := domain.Confirmed(e.chain, cid)
	h := n(t["confirmed_height"])
	th, _ := domain.Confirmed(e.chain, hid)
	if max := n(i["heartbeat_max_blocks"]); max >= 0 && ph["terminal"] != true && n(e.chain["tip_height"])-n(th["confirmed_height"]) > max {
		return protocol.Missing("heartbeat expired: direct log-item refusal mapping unspecified")
	}
	if q["state"] == "included" {
		return protocol.Missing("historical state-record signature and reinstatement proof required")
	}
	if c := domain.RoleAt(root, e.chain, m(p[pinField]), role, h); c != "" {
		if strings.HasPrefix(c, "incomplete: ") {
			return protocol.Missing(c)
		}
		return protocol.Refuse(c)
	}
	if !eq(m(doc["signatures"])["policy"], m(p[pinField])["role_policy"]) {
		return protocol.Refuse("WIRE_SIGNATURE")
	}
	if runner == "credential" {
		sub := m(p["subject"])
		if sub["mode"] == "name" {
			pin := m(sub["name_pin"])
			o := domain.Run(root, "name_resolve", M{"chain": e.chain, "name": pin["name"], "expected_registration": pin["registration"], "expected_owner_policy": pin["owner_policy"], "at_height": h}, cfg)
			if o.Verdict != "ADMIT" {
				return o
			}
		} else if sub["mode"] == "origin" {
			o := domain.Run(root, "origin_status", M{"chain": e.chain, "origin_bundle": i["origin_bundle"], "at_height": h, "historical_existence_only": true}, cfg)
			if !strings.HasPrefix(o.Verdict, "ADMIT") {
				return o
			}
		}
	} else if role == "release" && target(m(p["artifact_identity"])) != s(p["target_sha256"]) {
		return protocol.Refuse(invalid)
	} else if role == "notary" && p["act_kind"] == "artifact-notarization" && target(m(m(p["details"])["artifact_identity"])) != s(p["target_sha256"]) {
		return protocol.Refuse(invalid)
	} else if role == "notary" && p["act_kind"] != "artifact-notarization" {
		return protocol.Missing("specific notary-act policy still requires verification")
	}
	tip, now := n(e.chain["tip_height"]), n(e.chain["now"])
	if tip < n(p["not_before_height"]) || p["not_after_height"] != nil && tip >= n(p["not_after_height"]) || p["not_after_unix"] != nil && now >= n(p["not_after_unix"]) {
		return protocol.Refuse("CRED_WINDOW_CLOSED")
	}
	if e.missing != "" {
		return protocol.Missing(e.missing)
	}
	o := protocol.Admit()
	o.Effects = M{"zero_writes": true, "zero_closures": true}
	return o
}
