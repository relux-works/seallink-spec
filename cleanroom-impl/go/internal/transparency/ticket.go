package transparency

import (
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/wire"
	"strings"
)

const denied = "ARTIFACT_POLICY_DENIED"
const ticketInvalid = "TICKET_PROOF_INVALID"

func target(v M) string {
	return tagged("seallink-artifact-id/1", jt(M{"digest": v["digest"], "scheme": v["scheme"]}))
}
func pinID(p M) string { return s(p["name"]) + ":" + id(p["registration"]) }
func enabled(v any, t string) bool {
	for _, q := range a(v) {
		if q == t {
			return true
		}
	}
	if ls, ok := v.([]string); ok {
		for _, q := range ls {
			if q == t {
				return true
			}
		}
	}
	return false
}
func asTicket(code string) string {
	switch code {
	case "", "CHAIN_MISMATCH", "LOG_COMPROMISED", "CRED_ISSUER_CLOSED":
		return code
	case "SEAL_SPENT", "LOG_ENTRY_REVOKED", "CRED_REVOKED_FOR_CAUSE":
		return denied
	}
	if strings.HasPrefix(code, "?") {
		return code
	}
	return ticketInvalid
}
func (e *env) heads(entry M, pin M, doc M, role, rolePrefix string) (M, string) {
	cp := m(entry["checkpoint"])
	head := m(entry["head_checkpoint"])
	cid := s(entry["checkpoint_txid"])
	hid := s(entry["head_checkpoint_txid"])
	if head == nil {
		head = cp
		hid = cid
	}
	ph := m(head["payload"])
	if !sameIssuer(m(pin[role+"_pin"]), m(ph["issuer"])) && !sameIssuer(m(pin["issuer_pin"]), m(ph["issuer"])) {
		return nil, ticketInvalid
	}
	if e.closed(s(ph["log_id"]), role) {
		return nil, "LOG_COMPROMISED"
	}
	if len(a(entry["predecessor_chain"])) == 0 && ph["log_id"] != pin["log_id"] {
		return nil, ticketInvalid
	}
	original := e.i
	e.i = M{"predecessor_chain": entry["predecessor_chain"]}
	defer func() { e.i = original }()
	if c := e.checkpoint(head, hid, true); c != "" {
		return nil, asTicket(c)
	}
	ht, _ := domain.Confirmed(e.chain, hid)
	if budget := n(pin["heartbeat_max_blocks"]); budget >= 0 && ph["terminal"] != true && n(e.chain["tip_height"])-n(ht["confirmed_height"]) > budget {
		return nil, denied
	}
	if doc != nil {
		pc := m(cp["payload"])
		if !eq(cp, head) {
			if c := e.checkpoint(cp, cid, false); c != "" {
				return nil, asTicket(c)
			}
			if !historyProof(m(entry["checkpoints_proof"]), pc, ph) {
				return nil, ticketInvalid
			}
		}
		p := m(doc["payload"])
		src := m(p[rolePrefix])
		if !sameIssuer(src, m(pc["issuer"])) || p["log_id"] != pc["log_id"] {
			return nil, ticketInvalid
		}
		if !ledger.VerifyBatch(m(entry["batch_proof"]), tagged("seallink-log-entry/1", []byte{1}, raw(id(doc))), s(pc["batch_root"])) {
			return nil, ticketInvalid
		}
		tt, _ := domain.Confirmed(e.chain, cid)
		if c := domain.RoleAt(e.root, e.chain, src, role, n(tt["confirmed_height"])); c != "" {
			return nil, asTicket(c)
		}
	}
	return ph, ""
}
func (e *env) denial(entry M, prefix, key string, head M, pol M) string {
	q := m(entry[prefix+"smt_proof"])
	if !ledger.VerifySMT(q, key, s(head["denials_root"])) {
		return ticketInvalid
	}
	if q["state"] == "absent" {
		return ""
	}
	rec := m(entry[prefix+"state_record"])
	rp := m(rec["payload"])
	if rec == nil || id(rec) != q["value"] || rp["denial_key"] != key || rp["log_id"] != head["log_id"] || rp["role"] != head["role"] || !sameIssuer(m(rp["issuer"]), m(head["issuer"])) || e.wire(rec) != "" {
		return ticketInvalid
	}
	// State-record inclusion is needed to establish which historical signer
	// and compromise fence to apply. An SMT value alone is not that evidence.
	e.gap("state-record signing-height and compromise proof is not fully resolved")
	if strings.Contains(s(rp["type"]), "revocation") || pol["allow_reinstatement"] == false {
		return denied
	}
	return ""
}
func (e *env) ticket() string {
	i, t, pol := e.i, m(e.i["ticket"]), m(e.i["policy"])
	mods := e.cfg["enabled_modules"]
	if v := i["enabled_modules"]; v != nil {
		mods = v
	}
	if !enabled(mods, "artifact-notarization") {
		return "ACTION_UNSUPPORTED"
	}
	if r := domain.Run(e.root, "chain_obs", M{"chain": e.chain}, e.cfg); r.Verdict != "ADMIT" {
		if r.Code != "" {
			return r.Code
		}
		return "?" + r.Incomplete
	}
	if er := wire.ValidateSchema(e.root, "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol); er != nil {
		return er.Error()
	}
	if e := wire.ValidateSchema(e.root, "schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", t); e != nil {
		return e.Error()
	}
	if t["network"] != e.chain["network"] || t["genesis"] != e.chain["genesis"] {
		return "CHAIN_MISMATCH"
	}
	if pol["bootstrap_expires_at"] != nil {
		if pol["mode"] == "hardened" {
			return "WIRE_MEMBER"
		}
		if n(e.chain["now"]) >= n(pol["bootstrap_expires_at"]) {
			return denied
		}
	}
	trusted := map[string]M{}
	byLog := map[string]M{}
	for _, v := range a(pol["trusted_notaries"]) {
		z := m(v)
		key := pinID(m(z["notary_pin"]))
		if trusted[key] != nil {
			return denied
		}
		trusted[key] = z
		if log := s(z["log_id"]); log != "" {
			byLog[log] = z
		}
	}
	targetID := target(m(t["artifact_identity"]))
	if targetID != s(t["target_sha256"]) {
		return ticketInvalid
	}
	gossip := map[string]bool{"target:" + targetID + "|*": true}
	release := m(t["release"])
	rp := m(release["payload"])
	if release != nil {
		gossip["rel:"+id(rp)+"|*"] = true
	}
	for _, v := range a(t["notarizations"]) {
		p := m(m(m(v)["notary_act"])["payload"])
		if trusted[pinID(m(p["notary"]))] != nil {
			gossip["act:"+id(p)+"|*"] = true
		}
	}
	for _, v := range a(i["provisional_revocations"]) {
		rec := m(v)
		p := m(rec["payload"])
		role := s(p["role"])
		iss := m(p["issuer"])
		if !gossip[s(p["denial_key"])] || p["network"] != t["network"] || p["genesis"] != t["genesis"] || e.wire(rec) != "" {
			continue
		}
		ok := role == "notary" && trusted[pinID(iss)] != nil
		if role == "release" {
			for _, v := range a(pol["trusted_release_issuers"]) {
				if sameIssuer(iss, m(m(v)["issuer_pin"])) {
					ok = true
				}
			}
		}
		if ok && domain.RoleAt(e.root, e.chain, iss, role, n(e.chain["tip_height"])) == "" {
			return denied
		}
	}
	if release == nil && pol["require_release"] == true {
		return denied
	}
	if release != nil {
		if rp["network"] != t["network"] || rp["genesis"] != t["genesis"] {
			return "CHAIN_MISMATCH"
		}
		if e.wire(release) != "" || rp["target_sha256"] != targetID || target(m(rp["artifact_identity"])) != targetID {
			return ticketInvalid
		}
		prod := s(rp["product_id"])
		if n(m(pol["release_floor"])[prod]) > n(rp["release_seq"]) {
			return denied
		}
		var trust M
		for _, v := range a(pol["trusted_release_issuers"]) {
			pin := m(v)
			if sameIssuer(m(rp["issuer"]), m(pin["issuer_pin"])) {
				for _, v := range a(pin["allowed_product_prefixes"]) {
					if strings.HasPrefix(prod, s(v)) {
						trust = pin
					}
				}
			}
		}
		if trust == nil {
			return denied
		}
		if rp["lifecycle"] == "log_tracked" {
			if trust["log_id"] == nil {
				return denied
			}
			entry := M{}
			for k, v := range t {
				if strings.HasPrefix(k, "release_") {
					entry[strings.TrimPrefix(k, "release_")] = v
				}
			}
			ph, c := e.heads(entry, trust, release, "release", "issuer")
			if c != "" {
				return c
			}
			if c = e.denial(entry, "", "rel:"+id(rp)+"|*", ph, pol); c != "" {
				return c
			}
		} else {
			txid := s(t["release_anchor_txid"])
			tx, c := domain.Anchor(e.chain, txid, "0x09", id(release), int64(e.depth))
			if c != "" {
				return asTicket(c)
			}
			if c := domain.RoleAt(e.root, e.chain, m(rp["issuer"]), "release", n(tx["confirmed_height"])); c != "" {
				return asTicket(c)
			}
			if !eq(m(release["signatures"])["policy"], m(rp["issuer"])["role_policy"]) {
				return ticketInvalid
			}
			e.checkAmount(tx)
		}
	}
	seen := map[string]bool{}
	votes := map[string]int{}
	anyPass := 0
	for _, v := range a(t["notarizations"]) {
		z := m(v)
		act := m(z["notary_act"])
		p := m(act["payload"])
		pin := m(p["notary"])
		key := pinID(pin)
		trust := trusted[key]
		if trust == nil {
			continue
		}
		if seen[key] {
			return ticketInvalid
		}
		seen[key] = true
		if p["network"] != t["network"] || p["genesis"] != t["genesis"] {
			return "CHAIN_MISMATCH"
		}
		if c := e.wire(act); c != "" {
			return ticketInvalid
		}
		details := m(p["details"])
		if p["act_kind"] != "artifact-notarization" || p["target_sha256"] != targetID || target(m(details["artifact_identity"])) != targetID {
			return ticketInvalid
		}
		if !eq(m(act["signatures"])["policy"], pin["role_policy"]) {
			return ticketInvalid
		}
		if p["lifecycle"] == "log_tracked" {
			ph, c := e.heads(z, trust, act, "notary", "notary")
			if c != "" {
				return c
			}
			if c = e.denial(z, "act_", "act:"+id(p)+"|*", ph, pol); c != "" {
				return c
			}
			if c = e.denial(z, "target_", "target:"+targetID+"|*", ph, pol); c != "" {
				return c
			}
		} else {
			r := domain.Run(e.root, "notary_act", M{"chain": e.chain, "notary_act": act, "anchor_txid": z["anchor_txid"]}, e.cfg)
			if r.Incomplete != "" {
				e.gap(r.Incomplete)
			} else if r.Code != "" {
				return asTicket(r.Code)
			}
		}
		passed := map[string]bool{}
		for _, v := range a(details["claims"]) {
			cl := m(v)
			if cl["verdict"] == "fail" {
				return denied
			}
			if cl["verdict"] == "pass" {
				passed[s(cl["claim_id"])] = true
			}
		}
		if len(passed) > 0 {
			anyPass++
		}
		for cl := range passed {
			votes[cl]++
		}
	}
	for _, v := range a(t["absent_notary_proofs"]) {
		z := m(v)
		trust := byLog[s(z["log_id"])]
		if trust == nil {
			continue
		}
		key := pinID(m(trust["notary_pin"]))
		if seen[key] {
			return ticketInvalid
		}
		seen[key] = true
		ph, c := e.heads(z, trust, nil, "notary", "notary")
		if c != "" {
			return c
		}
		if c = e.denial(z, "target_", "target:"+targetID+"|*", ph, pol); c != "" {
			return c
		}
	}
	if pol["mode"] == "hardened" {
		for key, t := range trusted {
			if t["log_id"] != nil && !seen[key] {
				return ticketInvalid
			}
		}
	}
	if anyPass < n(pol["quorum_m"]) {
		return denied
	}
	for _, k := range a(pol["required_claims"]) {
		if votes[s(k)] < n(pol["quorum_m"]) {
			return denied
		}
	}
	return ""
}
func (e *env) checkAmount(t M) {
	if len(a(t["opreturns"])) == 0 {
		for _, v := range m(t["outputs"]) {
			q := m(v)
			if strings.HasPrefix(s(q["script_pubkey_hex"]), "6a05534c4e4b") && n(q["value_sat"]) == 0 {
				return
			}
		}
		e.gap("anchor snapshot omits zero-value proof")
	}
}
