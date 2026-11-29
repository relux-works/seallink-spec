package domain

func (e env) parties(c M) (map[string]M, string) {
	seen := map[string]bool{}
	pids := map[string]M{}
	for _, v := range arr(c["parties"]) {
		p := obj(v)
		k := s(p["party_id"])
		if _, ok := pids[k]; ok {
			return nil, "WIRE_MEMBER"
		}
		pids[k] = p
		ids := []string{}
		if x := p["name_pin"]; x != nil {
			ids = append(ids, "n/"+ca(x))
		}
		if x := s(p["ward_origin_id"]); x != "" {
			ids = append(ids, "o/"+x)
		}
		if len(ids) == 0 {
			ids = append(ids, "k/"+ca(p["signing_policy"]))
		}
		for _, x := range ids {
			if seen[x] {
				return nil, "CONTRACT_TERMS_MISMATCH"
			}
			seen[x] = true
		}
	}
	return pids, ""
}
func (e env) assent(ct, doc M) string {
	if c := e.wire(doc, "seallink-assent/1"); c != "" {
		return c
	}
	p := obj(doc["payload"])
	if c := e.network(p); c != "" {
		return c
	}
	if p["target_type"] != "seallink-contract/1" || p["target_id"] != ca(ct) {
		return "CONTRACT_ASSENT_INVALID"
	}
	ps, c := e.parties(ct)
	if c != "" {
		return c
	}
	party := ps[s(p["party_id"])]
	if party == nil || p["party_role"] != party["role"] {
		return "CONTRACT_ASSENT_INVALID"
	}
	now := n(e.c["now"], -1)
	h := n(e.i["anchor_height"], -1)
	if id := s(e.i["contract_anchor_txid"]); id != "" {
		tx, c := Anchor(e.c, id, "0x07", ca(ct), e.depth())
		if c != "" {
			return "CHAIN_FRAME_INVALID"
		}
		if hh := n(tx["confirmed_height"], -1); h >= 0 && h != hh {
			return "CHAIN_FRAME_INVALID"
		} else {
			h = hh
		}
		now = n(tx["block_time"], -1)
		if now < 0 {
			return "CHAIN_FRAME_INVALID"
		}
	}
	if h >= 0 && e.i["contract_anchor_txid"] == nil {
		now = n(e.i["anchor_time"], -1)
		if now < 0 {
			return "CHAIN_FRAME_INVALID"
		}
	}
	ia, ex := n(p["issued_at"], -1), n(p["expires_at"], -1)
	if ia > now || now >= ex || ex-ia > 259200 || ex <= ia {
		return "CONTRACT_ASSENT_INVALID"
	}
	pin := obj(party["name_pin"])
	if name := s(p["party_name"]); name != "" && name != s(pin["name"]) {
		return "CONTRACT_ASSENT_INVALID"
	}
	if oid := s(party["ward_origin_id"]); oid != "" {
		if doc["guardian_approvals"] == nil {
			return "WARD_AUTONOMOUS_FORBIDDEN"
		}
		ctx := obj(p["guardian_context"])
		if ctx["origin_id"] != oid || ctx["ward_name"] != pin["name"] || ctx["event_class"] != "contract_assent" {
			return "GUARDIAN_QUORUM_UNMET"
		}
		scope := e
		scope.i = copyM(e.i)
		if h >= 0 {
			scope.i["at_height"] = h
			scope.i["at_time"] = now
		}
		_, c := scope.origin(e.originBundle(oid))
		if c != "" {
			return c
		}
		return incomplete + "historical guardian assent roster and approval threshold"
	}
	pol := obj(party["signing_policy"])
	if !eq(obj(doc["signatures"])["policy"], pol) {
		return "WIRE_SIGNATURE"
	}
	if pin != nil {
		st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), h)
		if c != "" {
			return c
		}
		if c = e.checkOriginFor(st, true); c != "" {
			return c
		}
		if _, c = e.role(st, "grant", pol, -1, h < 0); c != "" {
			return c
		}
		if c = e.breaks(st, "grant", pol, h); c != "" {
			return c
		}
		if st.missingEvidence {
			return "NAME_HISTORY_UNAVAILABLE"
		}
	}
	if sl := obj(ct["seal"]); sl != nil {
		c, _ := e.seal(sl, false)
		if c != "" {
			return c
		}
	} else if ct["profile"] == "framework" {
		return "CONTRACT_SEAL_MISSING"
	}
	if h >= 0 && e.i["contract_anchor_txid"] == nil {
		return incomplete + "explicit anchor time/height lack source transaction"
	}
	return ""
}
func (e env) contract(kind string) string {
	ct := obj(e.i["contract"])
	if c := e.wire(ct, "seallink-contract/1"); c != "" {
		return c
	}
	if c := e.observation(false); c != "" {
		return c
	}
	if c := e.network(ct); c != "" {
		return c
	}
	if _, c := e.parties(ct); c != "" {
		return c
	}
	if kind == "assent" {
		return e.assent(ct, obj(e.i["assent"]))
	}
	if kind == "contract_assents" {
		ms := arr(e.i["assents"])
		if len(ms) != len(arr(ct["parties"])) {
			return "CONTRACT_ASSENT_INVALID"
		}
		seen := map[string]bool{}
		for _, a := range ms {
			doc := obj(a)
			id := s(obj(doc["payload"])["party_id"])
			if seen[id] {
				return "CONTRACT_ASSENT_INVALID"
			}
			seen[id] = true
			if c := e.assent(ct, doc); c != "" {
				return c
			}
		}
		return ""
	}
	d := obj(e.i[kind])
	if c := e.wire(d, "seallink-"+kind+"/1"); c != "" {
		return c
	}
	p := obj(d["payload"])
	if c := e.network(p); c != "" {
		return c
	}
	if p["contract_id"] != ca(ct) {
		return "CONTRACT_ID_MISMATCH"
	}
	m := obj(ct["moderation"])
	pol := obj(obj(d["signatures"])["policy"])
	if kind == "verdict" {
		if m == nil || m["rules_sha256"] != p["rules_sha256"] {
			return "CONTRACT_TERMS_MISMATCH"
		}
		if !eq(pol, single(m["moderator_key"])) {
			return "WIRE_SIGNATURE"
		}
		ord := n(p["ordinal"], -1)
		pre := obj(e.i["prev_verdict"])
		if ord == 1 {
			if pre != nil || p["prev_verdict_id"] != nil {
				return "CONTRACT_TERMS_MISMATCH"
			}
		} else {
			if pre == nil {
				return "CONTRACT_TERMS_MISMATCH"
			}
			if c := e.wire(pre, "seallink-verdict/1"); c != "" {
				return c
			}
			prior := obj(pre["payload"])
			if ca(prior) != p["prev_verdict_id"] || prior["contract_id"] != p["contract_id"] || n(prior["ordinal"], 0) != ord-1 || !eq(obj(pre["signatures"])["policy"], pol) {
				return "CONTRACT_TERMS_MISMATCH"
			}
		}
		if id := s(e.i["anchor_txid"]); id != "" {
			_, c := Anchor(e.c, id, "0x03", tagObj(p), e.depth())
			if c != "" {
				return "CHAIN_FRAME_INVALID"
			}
		}
		return ""
	}
	seal := obj(ct["seal"])
	sp := obj(seal["script_policy"])
	tp := map[string]string{"either_of_2": "either_party", "both_of_2": "both_together", "arbiter_or_both": "arbiter"}[s(sp["template"])]
	if tp == "" {
		tp = "issuer_only"
	}
	branch := s(p["termination_branch"])
	if branch != tp && !(tp == "arbiter" && branch == "both_together") {
		return "CONTRACT_TERMS_MISMATCH"
	}
	var signerParty M
	if branch == "arbiter" {
		if d["guardian_approvals"] != nil {
			return "WARD_AUTONOMOUS_FORBIDDEN"
		}
		pp := obj(ct["arbiter_signing_policy"])
		if pp == nil && m["moderator_key"] != nil {
			pp = single(m["moderator_key"])
		}
		if pp == nil || !eq(pol, pp) {
			return "WIRE_SIGNATURE"
		}
	} else if d["guardian_approvals"] != nil {
		return incomplete + "ward termination guardian quorum"
	} else {
		ok := false
		for _, v := range arr(ct["parties"]) {
			party := obj(v)
			if pp := obj(party["signing_policy"]); pp != nil && eq(pp, pol) {
				if signerParty != nil {
					return incomplete + "several distinct contract parties share the terminating policy; no signer-party discriminator"
				}
				ok = true
				signerParty = party
			}
		}
		if !ok {
			return "WIRE_SIGNATURE"
		}
	}
	return e.authenticatedTermination(ct, p, signerParty)
}
