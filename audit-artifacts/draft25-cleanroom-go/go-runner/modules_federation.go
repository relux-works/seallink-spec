package seallink

import (
	"reflect"
)

func (v *moduleView) verifyLiveGrant(env, ctx M, recordedWithoutAnchor ...bool) Result {
	p := Obj(env["payload"])
	ch := v.chain
	issuer := Obj(p["issuer"])
	gid := objectSHA(p)
	grantSub := M{"subject_kind": "grant", "subject_id": gid}
	for _, cause := range []string{"SEAL_SPENT", "GRANT_CLOSED"} {
		if v.journal.Closure(cause, grantSub) != nil {
			return refused("GRANT_CLOSED")
		}
	}
	seal := Obj(Obj(p["revocation"])["seal"])
	sealSub := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
	if v.journal.Closure("SEAL_SPENT", sealSub) != nil {
		return refused("SEAL_SPENT")
	}

	s := moduleInputs(v.inputs)
	s["issuer_pin"] = issuer
	s["role"] = "grant"
	s["envelope"] = env
	s["anchor_height"] = ch["tip_height"]
	s["resolve_at_tip"] = true
	name := Str(issuer["name"])
	s["name"] = name
	s["expected_owner_policy"] = issuer["owner_policy"]
	s["expected_registration"] = issuer["registration"]
	recent, exists := Obj(ch["blocks"])[Str(p["recent_block"])]
	if !exists {
		return refused("CHAIN_RECENCY_INVALID")
	}
	if Int(recent) > Int(p["not_before_height"]) {
		return refused("GRANT_WINDOW_CLOSED")
	}
	s["recent_block_height"] = recent
	if Obj(v.inputs["peer_ctx"]) != nil {
		// The wire pipeline has checked the signature mathematics. Authenticate
		// its authorization against the pinned issuer and live roster before
		// letting nested origin checks write to the durable journal.
		preview, code := v.journal.commandPreview(v.scope)
		if code != "" {
			return refused(code)
		}
		check := *v
		check.journal = preview
		if r := check.verifyGrantIssuer(env, moduleInputs(s)); r.Verdict != "ADMIT" {
			return r
		}
	}
	if r := v.verifyGrantIssuer(env, s); r.Verdict != "ADMIT" {
		return r
	}
	if Obj(v.inputs["peer_ctx"]) != nil {
		if ctx["issuance_txid"] == nil {
			return refused("CHAIN_FRAME_INVALID")
		}
		if r := issuanceChecks(s, env, ctx, Obj(Obj(ch["names"])[name]), issuancePolicy{}); r.Verdict != "ADMIT" {
			return v.durableRevocableSpend(p, r)
		}
	}
	rec := Obj(p["recipient"])
	if rec["mode"] == "name" {
		recipientView := *v
		if Obj(v.inputs["peer_ctx"]) != nil {
			recipientView.inputs = moduleInputs(v.inputs)
			recipientView.inputs["origin_bundle"] = ctx["recipient_origin_bundle"]
		}
		_, _, r := recipientView.participant(rec, false, ctx["recipient_origin_bundle"] != nil, false)
		if r.Verdict != "" {
			return r
		}
	}
	if p["contract_id"] != nil {
		if v.journal.Closure("SEAL_SPENT", M{"subject_kind": "contract", "subject_id": p["contract_id"]}) != nil {
			return refused("SEAL_SPENT")
		}
		bundle := moduleInputs(ctx)
		if bundle["contract"] == nil {
			bundle["contract"] = ctx["contract_env"]
		}
		if bundle["framework_contract"] == nil {
			bundle["framework_contract"] = ctx["framework_contract_env"]
		}
		for _, k := range []string{"contract", "framework_contract"} {
			if obj := bundle[k]; obj != nil {
				m, c := checkedDoc(v.root, obj, "seallink-contract/1", v.modules, v.inputs)
				if c != "" {
					return refused(c)
				}
				if !scoped(m, v.scope) {
					if v.inputs["token"] != nil {
						return refused("SESSION_INVALID")
					}
					return refused("CHAIN_MISMATCH")
				}
				bundle[k] = m
			}
		}
		if v.inputs["token"] != nil {
			if r := v.sessionContract(p, bundle); r.Verdict != "ADMIT" {
				return r
			}
		} else {
			if Obj(v.inputs["policy"])["runtime_config_sha256"] != nil {
				s["executor_cfg"] = moduleInputs(Obj(s["executor_cfg"]))
				Obj(s["executor_cfg"])["runtime_config_sha256"] = Obj(v.inputs["policy"])["runtime_config_sha256"]
			}
			bundle["grants"] = []any{env}
			assents := append([]any{}, Arr(bundle["contract_assents"])...)
			bundle["assents"] = append(assents, Arr(bundle["framework_assents"])...)
			if r := invocationContract(s, bundle, p, ctx, v.modules, v.root, v.journal); r.Verdict != "ADMIT" {
				return r
			}
		}
	}
	if len(recordedWithoutAnchor) == 1 && recordedWithoutAnchor[0] {
		// SPEC-06 §5 rechecks the live seal and current window on every use.
		// A session opened by a previous version may lack its optional proof path.
		tip, now := Int(ch["tip_height"]), sessionNow(ch)
		if tip < Int(p["not_before_height"]) || tip >= Int(p["not_after_height"]) || p["not_after_unix"] != nil && now >= Int(p["not_after_unix"]) {
			return refused("GRANT_WINDOW_CLOSED")
		}
		if Int(recent) > Int(p["not_before_height"]) {
			return refused("GRANT_WINDOW_CLOSED")
		}
		opt := moduleInputs(s)
		opt["seal"] = seal
		opt["required_depth"] = max(int64(1), Int(p["min_depth"]))
		return v.durableRevocableSpend(p, ledgerVerdict(sealCode(opt, false)))
	}
	if ctx["issuance_txid"] == nil {
		return refused("CHAIN_FRAME_INVALID")
	}
	if Obj(v.inputs["peer_ctx"]) != nil {
		return admitted()
	}
	line := Obj(Obj(ch["names"])[name])
	return v.durableRevocableSpend(p, issuanceChecks(s, env, ctx, line, issuancePolicy{}))
}

func (v *moduleView) durableRevocableSpend(grant M, r Result) Result {
	rev := Obj(grant["revocation"])
	if r.Refusal != "SEAL_SPENT" || rev["kind"] != "revocable" {
		return r
	}
	seal := Obj(rev["seal"])
	sub := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
	if code := v.journal.RecordClosure(v.scope, M{"subject": sub, "cause": "SEAL_SPENT", "observed_at": v.chain["now"], "observed_height": v.chain["tip_height"]}, v.root); code != "" {
		return refused(code)
	}
	return r
}

func (v *moduleView) verifyGrantIssuer(env, s M) Result {
	p := docPayload(env)
	issuer := Obj(p["issuer"])
	name := Str(issuer["name"])
	ch := v.chain
	if env["guardian_approvals"] != nil {
		if Obj(v.inputs["peer_ctx"])["phase"] == "pii_disclosure" {
			return refused("WARD_AUTONOMOUS_FORBIDDEN")
		}
		wardPin := M{"name": issuer["name"], "registration": issuer["registration"], "owner_policy": issuer["owner_policy"]}
		if _, _, r := v.participant(wardPin, false, true, true); r.Verdict != "" {
			return r
		}
		cc := contractCheck{scope: v.scope, chain: ch, in: s, height: Int(ch["tip_height"]), clock: Int(ch["now"]), modules: v.modules, root: v.root, journal: v.journal}
		party := M{"name_pin": wardPin, "ward_origin_id": Obj(p["guardian_context"])["origin_id"]}
		if r := cc.verifyParty(env, party, true); r.Verdict != "ADMIT" {
			return r
		}
	} else {
		if !sameDoc(Obj(Obj(env["signatures"])["policy"]), issuer["role_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		if r := originGate(s, name, false, v.modules, v.root, v.journal); r.Verdict != "ADMIT" {
			return r
		}
		if r := verifyHistoricalIssuer(s, v.modules, v.root, v.journal, true); r.Verdict != "ADMIT" {
			return r
		}
		s["check_role"] = "grant"
		s["presented_role_policy"] = issuer["role_policy"]
		if c := resolveNameWithRole(s, v.modules, v.root, v.journal, true); c != "" {
			return refused(c)
		}
		if bundle := Obj(s["origin_bundle"]); bundle != nil {
			r, bound := VerifyOriginJournal(s, v.modules, v.root, v.journal)
			if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
				return r
			}
			if !sameNamePolicy(bound, issuer) {
				return refused(bindingInvalid)
			}
			if r.Verdict == "ADMIT_WARD" {
				return refused("WARD_AUTONOMOUS_FORBIDDEN")
			}
		}
	}
	return admitted()
}

func (v *moduleView) federationCapabilities(p, policy M, screening bool) Result {
	w, err := loadWire(v.root)
	if err != nil {
		return incomplete(err.Error())
	}
	caps := Arr(p["capabilities"])
	if len(caps) == 0 {
		return refused(policyDenied)
	}
	for _, item := range caps {
		cap := Obj(item)
		act := w.actions[Str(cap["action"])]
		if act["external_mutation"] != false {
			return refused(policyDenied)
		}
		if p["terms_text"] != nil && act["mechanical"] == true {
			return refused("GRANT_TEXT_FORBIDDEN")
		}
		if screening {
			quotas := Arr(cap["quotas"])
			if len(quotas) == 0 {
				return refused(policyDenied)
			}
			if limit, supplied := policy["max_screening_cap"]; supplied {
				for _, quota := range quotas {
					n, ok := quotaMeterInt(Obj(quota)["max"])
					if !ok || n > uint64(Int(limit)) {
						return refused(policyDenied)
					}
				}
			}
		}
	}
	return admitted()
}

func (v *moduleView) federation() Result {
	in := v.inputs
	ch, seed := v.chain, Obj(in["journal"])
	if ch == nil {
		return refused("CHAIN_UNHEALTHY")
	}
	policy, ctx := Obj(in["policy"]), Obj(in["peer_ctx"])
	phase := Str(ctx["phase"])
	if phase != "screening" && phase != "pii_disclosure" {
		return refused(policyDenied)
	}
	env := Obj(in["grant"])
	p := Obj(env["payload"])
	if c := moduleWire(env, "seallink-grant/1", v.modules, v.root); c != "" {
		return refused(c)
	}
	if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	if c := ObserveChain(ch, in); c != "" {
		return refused(c)
	}
	if seed == nil && v.journal == nil {
		return refused("JOURNAL_LOST")
	}
	if c := v.journalCheck(); c != "" {
		return refused(c)
	}
	executor := Obj(p["executor"])
	rev := Obj(p["revocation"])
	rec := Obj(p["recipient"])
	pin := Obj(policy["trust_root_pin"])
	issuer := Obj(p["issuer"])
	if pin == nil || !lEqual(pin, M{"name": issuer["name"], "owner_policy": issuer["owner_policy"], "registration": issuer["registration"]}) || phase == "pii_disclosure" && Str(policy["local_executor_name"]) == "" {
		return refused(policyDenied)
	}
	if executor == nil || p["delegate"] != nil || p["issuer"] == nil || rev["mode"] != "seal" || rev["kind"] != "revocable" {
		return refused(policyDenied)
	}
	if local := Obj(policy["local_executor"]); local != nil {
		for _, field := range []string{"name", "registration", "owner_policy", "key"} {
			if val, present := local[field]; present && !sameDoc(val, executor[field]) {
				return refused("GRANT_EXECUTOR_MISMATCH")
			}
		}
	}
	for _, field := range []string{"name", "key"} {
		if required := Obj(policy["executor_cfg"])[field]; required != nil && required != executor[field] {
			return refused("GRANT_EXECUTOR_MISMATCH")
		}
	}
	if local := policy["local_executor_name"]; local != nil && local != executor["name"] {
		return refused("GRANT_EXECUTOR_MISMATCH")
	}
	for _, k := range []string{"manifests", "origin_bundle", "origin_bundles_by_oid"} {
		if x, ok := ctx[k]; ok {
			v.inputs = moduleInputs(v.inputs)
			v.inputs[k] = x
		}
	}
	v.inputs = moduleInputs(v.inputs)
	v.inputs["origin_bundle"] = ctx["issuer_origin_bundle"]
	// The closed peer ABI also accepts the singular historical field. Bind
	// it by its authenticated origin ID, never by its position in a request.
	if v.inputs["origin_bundle"] == nil {
		if legacy := Obj(ctx["origin_bundle"]); legacy != nil {
			if explicit, ok := ctx["issuer_origin_bundle"]; !ok || explicit != nil {
				byID := moduleInputs(Obj(v.inputs["origin_bundles_by_oid"]))
				byID[contentID(docPayload(Obj(legacy["origin"])))] = legacy
				v.inputs["origin_bundles_by_oid"] = byID
				if Obj(p["guardian_context"])["origin_id"] == contentID(docPayload(Obj(legacy["origin"]))) {
					v.inputs["origin_bundle"] = legacy
				}
			}
		}
	}
	if phase == "pii_disclosure" && env["guardian_approvals"] != nil {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	if phase == "screening" {
		if _, ok := env["signatures"]; ok && !sameDoc(Obj(env["signatures"])["policy"], Obj(p["issuer"])["role_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		subject := M{"subject_kind": "grant", "subject_id": objectSHA(p)}
		for _, c := range []string{"GRANT_CLOSED", "SEAL_SPENT"} {
			if v.journal.Closure(c, subject) != nil {
				return refused("GRANT_CLOSED")
			}
		}
		now, tip := Int(ch["now"]), Int(ch["tip_height"])
		if tip < Int(p["not_before_height"]) || tip >= Int(p["not_after_height"]) || p["not_after_unix"] != nil && now >= Int(p["not_after_unix"]) {
			return refused("GRANT_WINDOW_CLOSED")
		}

		peer := Str(ctx["peer_id"])
		if !containsString(Arr(policy["trusted_peers"]), peer) {
			return refused(policyDenied)
		}
		liveGrant := v.verifyLiveGrant(env, ctx)
		if liveGrant.Verdict != "ADMIT" {
			return liveGrant
		}
		if r := v.federationCapabilities(p, policy, true); r.Verdict != "ADMIT" {
			return r
		}

		switch rec["mode"] {
		case "name":
			if rec["name"] != peer {
				return refused(policyDenied)
			}
		case "key", "group":
			bound := Obj(Obj(policy["trusted_peer_keys"])[peer])
			rp := Obj(rec["threshold"])
			if rec["mode"] == "key" {
				rp = expectedSigner(defaultString(rec["alg"], "bip340"), Str(rec["key"]), Str(rec["rp_id"]))
			}
			if bound == nil || !sameDoc(rp, bound) {
				return refused(policyDenied)
			}
		default:
			return refused(policyDenied)
		}
		if credential := Obj(ctx["credential"]); credential != nil {
			proof := moduleInputs(v.inputs)
			proof["credential"] = credential
			if context := ctx["log_ctx"]; context != nil {
				proof["log_ctx"] = context
			}
			cp := Obj(credential["payload"])
			subject := Obj(cp["subject"])
			switch subject["mode"] {
			case "name":
				pin := Obj(subject["name_pin"])
				if pin["name"] != peer || rec["mode"] == "name" && !sameNamePolicy(pin, rec) {
					return refused(policyDenied)
				}
			case "key":
				if rec["mode"] != "key" || rec["alg"] != nil || subject["key"] != rec["key"] {
					return refused(policyDenied)
				}
			case "origin":
				id := Str(subject["origin_id"])
				bundle := Obj(Obj(v.inputs["origin_bundles_by_oid"])[id])
				if bundle == nil {
					bundle = Obj(v.inputs["origin_bundle"])
				}
				if bundle == nil || objectSHA(docPayload(Obj(bundle["origin"]))) != id {
					return refused("ORIGIN_UNVERIFIED")
				}
				proof["origin_bundle"] = bundle
				r, pin := VerifyOriginJournal(proof, v.modules, v.root, v.journal)
				if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
					return r
				}
				if rec["mode"] != "name" || pin["name"] != peer || !sameNamePolicy(pin, rec) {
					return refused(policyDenied)
				}
			default:
				return refused(policyDenied)
			}
			digest := objectSHA(credential)
			for _, txid := range orderedKeys(Obj(ch["txs"])) {
				tx := Obj(Obj(ch["txs"])[txid])
				if !activeRecord(ch, tx) {
					continue
				}
				frame, code := txFrame(tx)
				if code == "" && frame["action"] == "0x09" && frame["commitment"] == digest {
					proof["anchor_txid"] = txid
					break
				}
			}
			return logDocumentRun(logDocuments["credential"], proof, v.modules, v.root, v.journal)
		}
		return liveGrant
	}
	// An autonomous holder is required before checking the Phase 2 route.
	// Use a disposable journal until the holder's L2 command authenticates.
	preview, c := v.journal.commandPreview(v.scope)
	if c != "" {
		return refused(c)
	}
	if gate := originGate(v.inputs, Str(issuer["name"]), false, v.modules, v.root, preview); gate.Verdict != "ADMIT" {
		return gate
	}
	if rec["mode"] != "name" {
		return refused(policyDenied)
	}
	hop := Arr(ctx["route_hops"])
	cmd := Obj(ctx["approval_command"])
	q := Obj(cmd["payload"])
	args := Obj(q["arguments"])
	if peerFields, provided := ctx["disclosure_fields"]; provided && !sameDoc(peerFields, policy["disclosure_fields"]) {
		return refused(policyDenied)
	}
	if ctx["peer_id"] != rec["name"] {
		return refused(policyDenied)
	}
	digest := piiFieldsDigest(Obj(policy["disclosure_fields"]), Str(pin["name"]), Str(rec["name"]), Str(policy["local_executor_name"]))
	if digest == "" || ctx["fields_sha256"] != nil && ctx["fields_sha256"] != digest {
		return refused(policyDenied)
	}
	if cmd != nil {
		if c := moduleWire(cmd, "seallink-owner-command/1", v.modules, v.root); c != "" {
			return refused(c)
		}
	}
	if len(hop) != 1 || Obj(hop[0])["actor"] != rec["name"] || (Obj(hop[0])["role"] != "counterparty" && Obj(hop[0])["role"] != "recipient") || q["command"] != "approve-pii-disclosure" || Int(q["level"]) != 2 || args["route_mode"] != "direct" || args["recipient_name"] != rec["name"] || args["grant_id"] != objectSHA(p) || args["fields_sha256"] != digest || !hex32(digest) {
		return refused(policyDenied)
	}
	if ctx["expected_target_executor"] != nil && ctx["expected_target_executor"] != executor["name"] || q["target_executor"] != executor["name"] {
		return refused("DEVICE_UNAUTHORIZED")
	}
	argsIn := moduleInputs(v.inputs)
	argsIn["command"] = cmd
	argsIn["owner_command"] = cmd
	argsIn["device_proof"] = ctx["device_proof"]
	argsIn["expected_target_executor"] = policy["local_executor_name"]
	argsIn["trust_root_pin"] = pin
	if !reflect.DeepEqual(q["owner"], Obj(p["issuer"])["name"]) {
		return refused("DEVICE_UNAUTHORIZED")
	}
	// Verify L2 authority without committing its nonce or incidental manifest /
	// closure updates while the grant is still being checked. Final admission
	// uses the real journal and repeats the anti-replay/authority checks.
	check, code := v.journal.commandPreview(v.scope)
	if code != "" {
		return refused(code)
	}
	if r := identityEnvelope("owner_command", argsIn, v.modules, v.root, check); r.Verdict != "ADMIT" {
		return r
	}
	if r := v.verifyLiveGrant(env, ctx); r.Verdict != "ADMIT" {
		return r
	}
	if r := v.federationCapabilities(p, policy, false); r.Verdict != "ADMIT" {
		return r
	}
	return identityEnvelope("owner_command", argsIn, v.modules, v.root, v.journal)
}
