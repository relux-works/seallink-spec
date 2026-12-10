package seallink

import (
	"encoding/hex"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func verifierInputs(in, bundle M) M {
	i := maps.Clone(in)
	if anchor := Obj(in["executor_cfg"])["trusted_epoch_anchor"]; anchor != nil {
		i["trusted_epoch_anchor"] = anchor
	}
	for _, k := range []string{"manifests", "origin_bundle", "origin_bundles_by_oid"} {
		if v, ok := bundle[k]; ok {
			i[k] = v
		}
	}
	return i
}
func grantIndex(root string, bundle M, mods []string, in M) (map[string]M, string) {
	var gs []any
	if m := Obj(bundle["grants"]); m != nil {
		for _, k := range orderedKeys(m) {
			gs = append(gs, m[k])
		}
	} else {
		gs = Arr(bundle["grants"])
	}
	idx := map[string]M{}
	for _, v := range gs {
		env, c := checkedDoc(root, v, "seallink-grant/1", mods, in)
		if c != "" {
			return nil, c
		}
		p := docPayload(env)
		if !scoped(p, journalRunnerScope(in)) {
			return nil, "CHAIN_MISMATCH"
		}
		idx[contentID(p)] = env
	}
	return idx, ""
}
func recipientCheck(env, recipient, bundle, i M, mods []string, root string, j *FencedJournal) Result {
	opts := signatureOptions(i, mods)
	opts.AllowedOrigins = stringsIn(i["allowed_fido2_origins"])
	opts.Presence = Str(recipient["presence"])
	switch recipient["mode"] {
	case "key":
		opts.ExpectedPolicy = expectedSigner(defaultString(recipient["alg"], "bip340"), Str(recipient["key"]), Str(recipient["rp_id"]))
	case "group":
		opts.ExpectedPolicy = Obj(recipient["threshold"])
		if opts.ExpectedPolicy == nil {
			return refused("WIRE_SIGNATURE")
		}
	case "name":
		signer := Obj(Obj(env["signatures"])["policy"])
		if Int(signer["m"]) != 1 || len(Arr(signer["pks"])) != 1 {
			return refused("WIRE_SIGNATURE")
		}
		s := actorOriginOptions(i)
		s["record_head"] = false
		s["expected_owner_policy"] = recipient["owner_policy"]
		s["expected_registration"] = recipient["registration"]
		name := Str(recipient["name"])
		authenticate := func(entry M) string {
			opts.ExpectedPolicy = expectedSigner(defaultString(entry["alg"], "bip340"), Str(entry["key"]), Str(entry["rp_id"]))
			opts.Presence = Str(entry["presence"])
			ranks := map[string]int{"": 0, "none": 0, "declared": 1, "up": 2, "uv": 3}
			if ranks[opts.Presence] < ranks[Str(recipient["min_presence"])] {
				return "WIRE_SIGNATURE"
			}
			return CryptoEnvelope(env, opts)
		}
		if _, r := verifyLiveSetContext(s, mods, root, j, "auth", name, Obj(bundle["recipient_auth_proof"]), Obj(bundle["recipient_manifest"]), false, false, authenticate); r.Verdict != "ADMIT" {
			return r
		}
	default:
		return refused("WIRE_MEMBER")
	}
	if recipient["mode"] == "name" {
		s := maps.Clone(i)
		s["expected_owner_policy"] = recipient["owner_policy"]
		s["expected_registration"] = recipient["registration"]
		return postAuthManifest(s, Str(recipient["name"]), Obj(bundle["recipient_manifest"]), mods, root, j)
	}
	return ledgerVerdict(CryptoEnvelope(env, opts))
}
func issuerExpiryAt(chain, line M, height int64) (int64, bool) {
	expiry := int64(36000)
	if chain["network"] == "regtest" {
		expiry = 30
	}
	var last int64 = -1
	for _, raw := range Arr(line["updates"]) {
		u := Obj(raw)
		if u["confirmed_height"] != nil {
			h := Int(u["confirmed_height"])
			if h <= height && h > last {
				last = h
			}
		}
	}
	return last + expiry, last >= 0
}

type issuancePolicy struct {
	parent           M // The authenticated row owner when checking a delegated grant.
	requireSeal      bool
	executorMismatch bool
}

func issuanceChecks(i, env, hop, rootIssuerLine M, policy issuancePolicy) Result {
	child := policy.parent != nil
	ch := Obj(i["chain"])
	p := docPayload(env)
	rev := Obj(p["revocation"])
	seal := Obj(rev["seal"])
	tip, now := Int(ch["tip_height"]), Int(ch["now"])
	recent, ok := Obj(ch["blocks"])[Str(p["recent_block"])]
	if !ok {
		return refused("CHAIN_RECENCY_INVALID")
	}
	if Int(recent) > Int(p["not_before_height"]) {
		return refused("GRANT_WINDOW_CLOSED")
	}
	if tip < Int(p["not_before_height"]) || tip >= Int(p["not_after_height"]) || p["not_after_unix"] != nil && now >= Int(p["not_after_unix"]) {
		return refused("GRANT_WINDOW_CLOSED")
	}
	if rev["mode"] == "window_only" {
		if hop["issuance_txid"] != nil {
			return refused("WIRE_MEMBER")
		}
		if policy.requireSeal || child || p["delegate"] != nil || i["allow_window_only"] != true || Int(p["not_after_height"])-Int(p["not_before_height"]) > 12 {
			return refused("GRANT_SEAL_REQUIRED")
		}
		if Int(p["not_before_height"])-Int(recent) > 432 {
			return refused("CHAIN_RECENCY_INVALID")
		}
		if expiry, ok := issuerExpiryAt(ch, rootIssuerLine, tip); !ok || Int(p["not_after_height"]) > expiry {
			return refused("GRANT_WINDOW_CLOSED")
		}
		if policy.executorMismatch {
			return refused("GRANT_EXECUTOR_MISMATCH")
		}
		return ledgerVerdict("")
	}
	if policy.executorMismatch {
		return refused("GRANT_EXECUTOR_MISMATCH")
	}
	txs := Obj(ch["txs"])
	anchor := Obj(txs[Str(hop["issuance_txid"])])
	if anchor == nil {
		return refused("CHAIN_FRAME_INVALID")
	}
	if anchor["confirmed_height"] == nil {
		return refused("CHAIN_DEPTH_INSUFFICIENT")
	}
	h := Int(anchor["confirmed_height"])
	frame, c := txFrame(anchor)
	if c != "" || frame == nil {
		return refused("CHAIN_FRAME_INVALID")
	}
	prep := M{"type": "seallink-issuance/1", "genesis": p["genesis"], "grant_id": contentID(p), "grant_content_addr": contentID(env)}
	if v, ok := p["contract_id"]; ok {
		prep["contract_id"] = v
	}
	b, _ := Canonical(prep)
	digest := hex.EncodeToString(taggedBytes("seallink-issuance/1", b))
	switch frame["action"] {
	case "0x01":
		if frame["commitment"] != digest {
			return refused("CHAIN_FRAME_INVALID")
		}
	case "0x02":
		proof := Obj(hop["batch_proof"])
		if child || proof["leaf_digest"] != digest || !validBatchProof(proof, Str(frame["commitment"])) {
			return refused("CHAIN_FRAME_INVALID")
		}
	default:
		return refused("CHAIN_FRAME_INVALID")
	}
	if h <= Int(recent) || h-Int(recent) > 432 {
		return refused("CHAIN_RECENCY_INVALID")
	}
	tx := Obj(txs[Str(seal["txid"])])
	if !activeRecord(ch, tx) || Int(tx["confirmed_height"]) > h {
		return refused(badConstruction)
	}
	for _, item := range Arr(tx["inputs"]) {
		if !confirmedFundingBefore(ch, Obj(item), Int(tx["confirmed_height"])) {
			return refused(badConstruction)
		}
	}
	linked := false
	link := Int(seal["vout"]) + 1
	var rowPoint M
	if child {
		parent := policy.parent
		ref := Obj(p["parent"])
		if ref["grant_id"] == contentID(parent) {
			_, row, offset := findRow(Obj(parent["delegate"]), lNum(ref["ordinal"]))
			if row != nil {
				rowPoint = M{"txid": row["txid"], "vout": lNum(row["first"]) + offset}
			}
		}
	}

	for _, v := range Arr(anchor["inputs"]) {
		input := Obj(v)
		if input["prev_txid"] == seal["txid"] {
			if lNum(input["prev_vout"]) == link && !linked {
				spk, ok := lBytes(lOut(tx, link)["script_pubkey_hex"])
				if !ok || !v0Program(spk) {
					return refused(badConstruction)
				}
				linked = true
				continue
			}
			return refused(badConstruction)
		}
		bound := h
		if rowPoint != nil && input["prev_txid"] == rowPoint["txid"] && lNum(input["prev_vout"]) == lNum(rowPoint["vout"]) {
			bound++ // Only the parent's exact, independently authenticated row coin may confirm at h.
		}
		if !confirmedFundingBefore(ch, input, bound) {
			return refused(badConstruction)
		}
	}
	if !linked {
		return refused("CHAIN_TX_CONSTRUCTION")
	}
	if expiry, ok := issuerExpiryAt(ch, rootIssuerLine, h); !ok || Int(p["not_after_height"]) > expiry {
		return refused("GRANT_WINDOW_CLOSED")
	}
	if rev["construction"] != "W" {
		return refused("CHAIN_TX_CONSTRUCTION")
	}
	if c = witnessStack(ch, tx); c != "" {
		return refused(c)
	}
	if c = witnessStack(ch, anchor); c != "" {
		return refused(c)
	}
	depth := max(int64(1), Int(i["operator_min_depth"]), Int(p["min_depth"]))
	if tip-h+1 < depth {
		return refused("CHAIN_DEPTH_INSUFFICIENT")
	}
	s := maps.Clone(i)
	s["seal"] = seal
	s["required_depth"] = depth
	s["invocation_content_addr"] = contentID(i["invocation"])
	return ledgerVerdict(sealCodeAt(s, rev["kind"] == "single_use", h))
}
func invocation(in M, mods []string, root string, j *FencedJournal) (result Result) {
	ch := Obj(in["chain"])
	bundle := Obj(in["bundle"])
	cfg := Obj(in["executor_cfg"])
	i := verifierInputs(in, bundle)
	scope := journalRunnerScope(i)
	env, code := checkedDoc(root, in["invocation"], "seallink-invocation/1", mods, i)
	if code != "" {
		return refused(code)
	}
	p := docPayload(env)
	action := Str(p["action"])
	profile, err := actionProfile(root, action)
	if local := Obj(Obj(cfg["action_profiles"])[action]); local != nil {
		profile = local
	}
	if err != nil {
		return incomplete(err.Error())
	}
	if profile != nil {
		if code = validateActionArguments(root, profile, p["arguments"]); code != "" {
			return refused(code)
		}
	}
	if !scoped(p, scope) {
		return refused("CHAIN_MISMATCH")
	}
	now := Int(ch["now"])
	if now < Int(p["iat"]) || now >= Int(p["exp"]) {
		return refused("INVOKE_TIME_INVALID")
	}
	executor := Obj(p["executor"])
	if executor["name"] != cfg["name"] || executor["key"] != cfg["key"] {
		return refused("GRANT_EXECUTOR_MISMATCH")
	}
	grants, code := grantIndex(root, bundle, mods, i)
	if code != "" {
		return refused(code)
	}
	for _, k := range []string{"contract", "framework_contract", "recipient_manifest"} {
		if v, ok := bundle[k]; ok {
			typ := "seallink-contract/1"
			if k == "recipient_manifest" {
				typ = "seallink-manifest/1"
			}
			obj, c := checkedDoc(root, v, typ, mods, i)
			if c != "" {
				return refused(c)
			}
			if !scoped(docPayload(obj), scope) {
				return refused("CHAIN_MISMATCH")
			}
		}
	}
	if v, ok := bundle["manifests"]; ok && Obj(v) == nil {
		return refused("WIRE_JSON")
	}
	for _, k := range orderedKeys(Obj(bundle["manifests"])) {
		v := Obj(bundle["manifests"])[k]
		m, c := checkedDoc(root, v, "seallink-manifest/1", mods, i)
		if c != "" {
			return refused(c)
		}
		if !scoped(m, scope) {
			return refused("CHAIN_MISMATCH")
		}
	}
	path := Arr(p["proof_path"])
	if len(path) == 0 {
		return refused("WIRE_MEMBER")
	}
	gs := make([]M, len(path))
	for n, v := range path {
		g := grants[Str(Obj(v)["grant_id"])]
		if g == nil {
			return refused("WIRE_MEMBER")
		}
		gs[n] = g
	}
	grant := docPayload(gs[0])
	issuer := Obj(grant["issuer"])
	if issuer == nil {
		return refused("GRANT_NOT_DELEGABLE")
	}
	if profile != nil {
		i["risk_class"] = lNum(profile["risk_class"])
	}
	if c := ObserveChain(ch, i); c != "" {
		return refused(c)
	}
	if j == nil {
		seed := Obj(i["journal"])
		if seed == nil && i["journal_id"] != nil {
			seed = M{"journal_id": i["journal_id"]}
		}
		j, code = JournalFromSeed(seed, scope, root, mods...)
	} else {
		code = j.Check(scope)
	}
	if code != "" {
		return refused(code)
	}
	after := observeJournal(j, in)
	defer func() { result = after(result) }()
	fault := Str(i["write_race"])
	if fault == "fence" || fault == "drift" {
		j.mu.Lock()
		w, ok := j.witness.(*CASWitness)
		if !ok {
			j.mu.Unlock()
			return refused("JOURNAL_LOST")
		}
		j.witness = &journalRaceWitness{CASWitness: w, fault: fault}
		j.mu.Unlock()
		defer func() { j.mu.Lock(); j.witness = w; j.mu.Unlock() }()
		delete(i, "write_race")
	}
	leaf := docPayload(gs[len(gs)-1])
	evaluate := func(j *FencedJournal) Result {
		if rev := Obj(leaf["revocation"]); rev["kind"] == "single_use" && i["use_txid"] == nil {
			seal := Obj(rev["seal"])
			parent := Obj(Obj(ch["txs"])[Str(seal["txid"])])
			if output := lOut(parent, seal["vout"]); output != nil {
				i["use_txid"] = output["spent_by_txid"]
			}
		}
		leafID := contentID(leaf)
		invID := contentID(p)
		if r := recipientCheck(env, Obj(leaf["recipient"]), bundle, i, mods, root, j); r.Verdict != "ADMIT" {
			return r
		}
		if r, found := j.InvocationReplay(leafID, invID, Str(p["nonce"]), true); found {
			return r
		}
		if j.BeforeRecoveryTime(Int(p["iat"])) {
			return refused("INVOKE_REPLAY")
		}
		for _, g := range gs {
			subject := M{"subject_kind": "grant", "subject_id": contentID(docPayload(g))}
			for _, cause := range []string{"GRANT_CLOSED", "SEAL_SPENT"} {
				if j.Closure(cause, subject) != nil {
					return refused("GRANT_CLOSED")
				}
			}
		}
		if ref := Obj(leaf["parent"]); ref != nil && j.Closure("GRANT_ROW_STOPPED", M{"subject_kind": "row", "grant_id": ref["grant_id"], "ordinal": ref["ordinal"]}) != nil {
			return refused("GRANT_ROW_STOPPED")
		}
		if rolePolicy := Obj(issuer["role_policy"]); rolePolicy != nil {
			subject := M{"subject_kind": "role", "name": issuer["name"], "registration": issuer["registration"], "role": "grant", "policy_sha256": objectSHA(rolePolicy)}
			if close := j.Closure("CRED_ISSUER_CLOSED", subject); close != nil && lNum(ch["tip_height"]) >= lNum(Obj(close["subject"])["cutoff_height"]) {
				return refused("CRED_ISSUER_CLOSED")
			}
			if close := j.Closure("NAME_ROLE_CHANGED", subject); close != nil {
				recent := lNum(Obj(ch["blocks"])[Str(grant["recent_block"])])
				cut := lNum(Obj(close["subject"])["retired_before_height"])
				if cut < 0 {
					return refused("JOURNAL_LOST")
				}
				if recent >= 0 && recent < cut {
					return refused("NAME_ROLE_CHANGED")
				}
			}
		}
		for _, env := range gs {
			g := docPayload(env)
			if id := Str(g["contract_id"]); id != "" && j.Closure("SEAL_SPENT", M{"subject_kind": "contract", "subject_id": id}) != nil {
				return refused("SEAL_SPENT")
			}
			rev := Obj(g["revocation"])
			seal := Obj(rev["seal"])
			if rev["kind"] != "single_use" && seal != nil && j.Closure("SEAL_SPENT", M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}) != nil {
				return refused("SEAL_SPENT")
			}
		}
		name := Str(issuer["name"])
		s := maps.Clone(i)
		s["name"] = name
		s["expected_registration"] = issuer["registration"]
		s["expected_owner_policy"] = issuer["owner_policy"]
		if grant["guardian_context"] == nil && gs[0]["guardian_approvals"] == nil && !sameDoc(Obj(Obj(gs[0]["signatures"])["policy"]), issuer["role_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		n := resolvePresentedBinding(s, issuer, Obj(i["origin_bundle"]), mods, root, j)
		if n.Verdict != "ADMIT" {
			return n
		}
		if grant["guardian_context"] != nil || gs[0]["guardian_approvals"] != nil {
			if r := wardGrantAuthority(s, gs[0], issuer, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
		} else {
			sig := Obj(Obj(gs[0]["signatures"])["policy"])
			if !sameDoc(sig, issuer["role_policy"]) {
				return refused("WIRE_SIGNATURE")
			}
			if r := originGate(s, name, false, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
			s["issuer_pin"] = issuer
			s["role"] = "grant"
			s["envelope"] = gs[0]
			s["anchor_height"] = ch["tip_height"]
			s["resolve_at_tip"] = true
			if r := verifyHistoricalIssuer(s, mods, root, j, true); r.Verdict != "ADMIT" {
				return r
			}
			s["check_role"] = "grant"
			s["presented_role_policy"] = sig
			s["recent_block_height"] = Obj(ch["blocks"])[Str(grant["recent_block"])]
			if c := resolveNameWithRole(s, mods, root, j, true); c != "" {
				return refused(c)
			}
		}
		if len(path) == 2 {
			if c := authenticateDelegate(grant, gs[1]); c != "" {
				return refused(c)
			}
		}
		if profile["requires_contract"] == true && grant["contract_id"] == nil {
			return refused("GRANT_CONTRACT_REQUIRED")
		}
		if grant["contract_id"] != nil {
			// SPEC-05 §2.2 selects the root issuance first.
			anchorIdx := 0
			if Obj(path[0])["issuance_txid"] == nil && len(path) == 2 && Obj(path[1])["issuance_txid"] != nil {
				anchorIdx = 1
			}
			if r := invocationContract(i, bundle, grant, Obj(path[anchorIdx]), mods, root, j, docPayload(gs[anchorIdx])); r.Verdict != "ADMIT" {
				return r
			}
		}
		if action == "agent/session" {
			contractHash := Str(Obj(bundle["contract"])["config_sha256"])
			args := Obj(p["arguments"])
			if contractHash == "" || args["config_sha256"] != contractHash || cfg["runtime_config_sha256"] != contractHash {
				return refused("CONTRACT_CONFIG_MISMATCH")
			}
		}
		var parent, tm M
		if grant["delegate"] != nil {
			if leaf["executor"] != nil && !sameDoc(leaf["executor"], executor) {
				return refused("GRANT_EXECUTOR_MISMATCH")
			}
			if c := DelegationBudget(grant); c != "" {
				return refused(c)
			}
		}
		if len(path) > 1 {
			parent = grant
			var r Result
			tm, r = rowGrant(i, parent, gs[1], Obj(path[1]), mods, root, j)
			if r.Verdict != "ADMIT" {
				return r
			}
		}
		policy := issuancePolicy{executorMismatch: leaf["executor"] != nil && !sameDoc(leaf["executor"], executor), requireSeal: profile["require_seal"] == true}
		line, _, _ := liveLine(s, name)
		for idx, g := range gs {
			if idx > 0 {
				policy.parent = parent
			}
			if r := issuanceChecks(i, g, Obj(path[idx]), line, policy); r.Verdict != "ADMIT" {
				gp := docPayload(g)
				if r.Refusal == "SEAL_SPENT" {
					rev := Obj(gp["revocation"])
					seal := Obj(rev["seal"])
					txs := Obj(ch["txs"])
					output := lOut(Obj(txs[Str(seal["txid"])]), seal["vout"])
					spendID := Str(output["spent_by_txid"])
					if rev["kind"] == "single_use" && spendID != "" {
						spend := Obj(txs[spendID])
						frame, _ := txFrame(spend)
						for _, item := range Arr(spend["inputs"]) {
							input := Obj(item)
							witness := Arr(input["witness"])
							if input["prev_txid"] == seal["txid"] && lNum(input["prev_vout"]) == lNum(seal["vout"]) && len(witness) == 3 && selectorIs(witness[1], false) && frame["action"] == "0x11" {
								return r // A foreign grantee attempt cannot close the backing grant.
							}
						}
					}
					body := M{"subject": M{"subject_kind": "grant", "subject_id": contentID(gp)}, "cause": "SEAL_SPENT", "observed_at": ch["now"], "observed_height": ch["tip_height"]}
					if rev["kind"] == "revocable" {
						body["subject"] = M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
					}
					if spendID != "" {
						body["spend_txid"] = spendID
					}
					if c := j.RecordClosure(scope, body, root); c != "" {
						return refused(c)
					}
				}
				return r
			}
			// This guard applies only once the issuance and authenticated
			// grantee 0x11 spend have passed Step 10c.
			if Obj(docPayload(g)["revocation"])["kind"] == "single_use" && j.consumedBeforeRecovery(Obj(Obj(ch["txs"])[Str(i["use_txid"])])) {
				return refused("INVOKE_REPLAY")
			}
		}
		if ref := Obj(grant["executor_ref"]); ref != nil {
			target := strings.Split(Str(p["target"]), ":")
			if ref["provider_of"] != name || len(target) == 3 && target[0] == "mailbox" && ref["label"] != target[2] {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
			for _, v := range Arr(grant["capabilities"]) {
				cap := Obj(v)
				a, _ := actionProfile(root, Str(cap["action"]))
				if a["allows_executor_ref"] != true || a["external_mutation"] == true || len(Arr(cap["quotas"])) > 0 || grant["delegate"] != nil || Obj(grant["revocation"])["kind"] == "single_use" {
					return refused("GRANT_EXECUTOR_REF_FORBIDDEN")
				}
			}
		}
		if ref := Obj(grant["executor_ref"]); ref != nil {
			if r := verifyProvider(i, issuer, executor, Str(ref["service_type"]), Str(ref["label"]), mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
		}
		if profile == nil || cfg["actions"] != nil && !slices.Contains(stringsIn(cfg["actions"]), action) {
			return refused("INVOKE_ACTION_DENIED")
		}
		target := Str(p["target"])
		caps, actionFound := targetCapabilities(leaf, action, target)
		if !actionFound {
			return refused("INVOKE_ACTION_DENIED")
		}
		for _, g := range gs {
			if profile["mechanical"] == true && docPayload(g)["terms_text"] != nil {
				return refused("GRANT_TEXT_FORBIDDEN")
			}
		}
		pattern := defaultString(profile["target_pattern"], Str(profile["target_regex"]))
		matched, e := regexp.MatchString(pattern, target)
		if pattern == "" || e != nil || !matched {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		parts := strings.Split(target, ":")
		pin := Obj(cfg["pin"])
		if pin == nil {
			pin = Obj(cfg["executor_pin"])
		}
		switch profile["target_authority"] {
		case "none":
			// A locally configured extension may define a non-authoritative target.
			if Obj(Obj(cfg["action_profiles"])[action]) == nil {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
		case "mailbox_owner":
			if len(parts) != 3 || parts[1] != name {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
			if _, present := cfg["mailbox_bindings"]; present {
				binding := Obj(Obj(cfg["mailbox_bindings"])[target])
				if binding == nil {
					return refused("GRANT_TARGET_UNAUTHORIZED")
				}
				if oid := Str(binding["origin_id"]); oid != "" {
					b := Obj(i["origin_bundle"])
					if contentID(docPayload(Obj(b["origin"]))) != oid {
						b = Obj(Obj(i["origin_bundles_by_oid"])[oid])
					}
					if b == nil || contentID(docPayload(Obj(b["origin"]))) != oid {
						return refused("GRANT_TARGET_UNAUTHORIZED")
					}
					live := maps.Clone(i)
					live["origin_bundle"] = b
					delete(live, "historical_existence_only")
					delete(live, "at_height")
					r, active := VerifyOriginJournal(live, mods, root, j)
					if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
						return r
					}
					if !sameNamePolicy(issuer, active) {
						return refused("GRANT_TARGET_UNAUTHORIZED")
					}
				} else if binding["name"] != name || !samePoint(Obj(binding["registration"]), Obj(issuer["registration"])) {
					return refused("GRANT_TARGET_UNAUTHORIZED")
				}
			} else if !sameNamePolicy(pin, issuer) {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
			if ref := Obj(grant["executor_ref"]); ref != nil {
				if ref["label"] != parts[2] || ref["service_type"] != "mail" {
					return refused("SERVICE_PROVIDER_UNBOUND")
				}
			} else if r := verifyProvider(i, issuer, executor, "mail", parts[2], mods, root, j, true); r.Verdict != "ADMIT" {
				return r
			}
		case "station_host":
			if len(parts) != 3 || parts[1] != Str(executor["name"]) {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
			authorized := sameNamePolicy(pin, issuer)
			for _, item := range Arr(Obj(cfg["station_slot_bindings"])[target]) {
				if sameNamePolicy(Obj(item), issuer) {
					authorized = true
					break
				}
			}
			if !authorized {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
		case "pinned_ward":
			if r := wardMessage(i, grant, cfg, p); r.Verdict != "ADMIT" {
				return r
			}
		default:
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		if len(caps) == 0 {
			return refused("INVOKE_ACTION_DENIED")
		}
		if code := hostPayloadCheck(action, Obj(p["arguments"]), i); code != "" {
			return refused(code)
		}
		caps = matchingCapabilities(caps, action, Obj(p["arguments"]), Obj(i["actual_message_meta"]))
		if len(caps) == 0 {
			return refused("INVOKE_CONSTRAINT_FAILED")
		}
		recheck := maps.Clone(i)
		recheck["rebracket"] = true
		if c := ObserveChain(ch, recheck); c != "" {
			return refused(c)
		}
		decision := maps.Clone(ch)
		if t := Obj(ch["rebracket_tip"]); t != nil {
			decision["now"] = defaultNum(t, "now", lNum(ch["now"]))
		}
		dnow := lNum(decision["now"])
		if dnow < lNum(p["iat"]) || dnow >= lNum(p["exp"]) {
			return refused("INVOKE_TIME_INVALID")
		}
		for _, g := range gs {
			gp := docPayload(g)
			if gp["not_after_unix"] != nil && dnow >= lNum(gp["not_after_unix"]) {
				return refused("GRANT_WINDOW_CLOSED")
			}
		}
		for _, key := range []string{"contract", "framework_contract"} {
			w := Obj(Obj(bundle[key])["window"])
			if w["not_after_unix"] != nil && dnow >= lNum(w["not_after_unix"]) {
				return refused("GRANT_WINDOW_CLOSED")
			}
		}
		for _, cap := range caps {
			rowCap := sessionRowCap(tm, cap)
			if parent != nil && rowCap == nil {
				return refused("GRANT_CHILD_WIDER")
			}
			r := j.ReserveInvocation(scope, p, leaf, parent, cap, rowCap, profile, decision, i, root)
			if r.Refusal != "QUOTA_EXCEEDED" {
				return r
			}
		}
		return refused("QUOTA_EXCEEDED")
	}
	// The ordered pipeline selects the observable refusal. Publish the overlay
	// only for a request cryptographically bound to the local target and grants.
	for {
		stage, code := j.commandPreview(scope)
		if code != "" {
			return refused(code)
		}
		base := stage.Coordinate()
		r := evaluate(stage)
		if len(stage.entries) == 0 {
			return r
		}
		if r.Verdict != "ADMIT" {
			pre, code := j.commandPreview(scope)
			if code != "" {
				return refused(code)
			}
			if !grantClosureAuthorized(i, gs, p, mods, root, pre) {
				return r
			}
		}
		retry, code := j.commitSessionPreview(base, stage, r, root)
		if code != "" {
			return refused(code)
		}
		if !retry {
			return r
		}
	}
}

// The pre-authentication check runs on a private view. Failure discards writes
// while retaining the earlier ordered failure from the semantic pipeline.
func grantClosureAuthorized(in M, gs []M, inv M, mods []string, root string, preview *FencedJournal) bool {
	g, leaf := docPayload(gs[0]), docPayload(gs[len(gs)-1])
	if len(gs) == 2 && authenticateDelegate(g, gs[1]) != "" {
		return false
	}
	issuer := Obj(g["issuer"])
	ex := Obj(inv["executor"])
	pin := maps.Clone(issuer)
	delete(pin, "role_policy")
	if leaf["executor"] != nil {
		if !sameDoc(leaf["executor"], ex) {
			return false
		}
	} else {
		ref := Obj(leaf["executor_ref"])
		if ref == nil || ref["provider_of"] != issuer["name"] {
			return false
		}
		parts := strings.Split(Str(inv["target"]), ":")
		if len(parts) == 3 && parts[0] == "mailbox" && parts[2] != ref["label"] {
			return false
		}
		if r := verifyProvider(in, issuer, ex, Str(ref["service_type"]), Str(ref["label"]), mods, root, preview); r.Verdict != "ADMIT" {
			return false
		}
	}
	if g["guardian_context"] != nil {
		r := wardGrantAuthority(in, gs[0], issuer, mods, root, preview)
		if r.Verdict == "ADMIT" {
			return true
		}
		if r.Refusal != "CRED_ISSUER_CLOSED" {
			return false
		}
		ch := Obj(in["chain"])
		check := contractCheck{in: in, chain: ch, scope: journalRunnerScope(in), height: Int(ch["tip_height"]), clock: Int(ch["now"]), journal: preview, root: root, modules: mods}
		return check.approversBound(gs[0])
	}
	signer := Obj(issuer["role_policy"])
	if signer == nil || CryptoEnvelope(gs[0], CryptoOptions{ExpectedPolicy: signer}) != "" {
		return false
	}
	chain := Obj(in["chain"])
	for _, h := range []int64{Int(chain["tip_height"]), lNum(Obj(chain["blocks"])[Str(g["recent_block"])])} {
		if h < 0 {
			continue
		}
		opt := actorOriginOptions(in)
		opt["name"] = issuer["name"]
		opt["expected_registration"] = issuer["registration"]
		opt["expected_owner_policy"] = issuer["owner_policy"]
		opt["require_writer"] = true
		opt["at_height"] = h
		if r := resolvePresentedBinding(opt, pin, Obj(in["origin_bundle"]), mods, root, preview); r.Verdict == "ADMIT" && sameDoc(pinnedRolePolicy(chain, pin, "grant", h, signer), signer) {
			return true
		}
	}
	return false
}

func targetCapabilities(grant M, action, target string) ([]M, bool) {
	var caps []M
	foundAction := false
	for _, x := range Arr(grant["capabilities"]) {
		cap := Obj(x)
		if cap["action"] == action {
			foundAction = true
			if cap["target"] == target {
				caps = append(caps, cap)
			}
		}
	}
	return caps, foundAction
}

func matchingCapabilities(caps []M, action string, args, meta M) []M {
	var matches []M
	for _, cap := range caps {
		if matchedPredicates(action, Obj(cap["where"]), args, meta) == "" {
			matches = append(matches, cap)
		}
	}
	return matches
}

func matchedPredicates(action string, where, args, meta M) string {
	for k, p := range where {
		pred := Obj(p)
		value, exists := args[k]
		if action == "mail/read" && (k == "max_bytes" || k == "folder" || k == "sender_domain") {
			field := k
			if k == "max_bytes" {
				field = "size_bytes"
			}
			if !PredicateMatch(pred, meta[field]) || (exists || k == "folder") && !PredicateMatch(pred, value) {
				return "INVOKE_CONSTRAINT_FAILED"
			}
		} else if !exists || !PredicateMatch(pred, value) {
			return "INVOKE_CONSTRAINT_FAILED"
		}
	}
	if action == "mail/read" {
		if folder, observed := meta["folder"]; !observed || args["folder"] != folder {
			return "INVOKE_CONSTRAINT_FAILED"
		}
		if id, ok := meta["message_id"]; ok && id != args["message_id"] {
			return "INVOKE_CONSTRAINT_FAILED"
		}
		if sender, ok := args["sender_domain"]; ok && sender != meta["sender_domain"] {
			return "INVOKE_CONSTRAINT_FAILED"
		}
		if max, ok := args["max_bytes"]; ok {
			limit, limitOK := quotaMeterInt(max)
			n, metaOK := quotaMeterInt(meta["size_bytes"])
			if !limitOK || !metaOK || n > limit {
				return "INVOKE_CONSTRAINT_FAILED"
			}
		}
	}
	return ""
}
func hostPayloadCheck(action string, args, in M) string {
	items := map[string]struct{ raw, hash string }{
		"mail/send":              {"raw_body_hex", "body_sha256"},
		"agent/brief":            {"raw_brief_hex", "brief_sha256"},
		"agent/tool":             {"raw_input_hex", "input_sha256"},
		"agent/guardian-message": {"raw_message_hex", "message_sha256"},
	}
	if f, ok := items[action]; ok {
		encoded, supplied := in[f.raw].(string)
		raw, err := hex.DecodeString(encoded)
		if !supplied || err != nil || lHex(compactHash(raw)) != args[f.hash] || action == "mail/send" && Str(args["size_bytes"]) != strconv.Itoa(len(raw)) {
			return "INVOKE_CONSTRAINT_FAILED"
		}
	}
	if _, signed := args["resource_path"]; action == "agent/tool" && signed {
		path, supplied := in["executed_resource_path"].(string)
		if !supplied || path != args["resource_path"] {
			return "INVOKE_CONSTRAINT_FAILED"
		}
	}
	return ""
}

// A name-only resolver cannot decide a pending/rejected 0x13 transaction.
// Retry only after authenticating the presented origin and exact active pin.
func resolvePresentedBinding(opts, pin, bundle M, mods []string, root string, j *FencedJournal) Result {
	r, _ := ResolveName(opts, mods, root, j)
	if r.Refusal != "ORIGIN_STATUS_INCOMPLETE" || bundle == nil {
		return r
	}
	verify := maps.Clone(opts)
	verify["origin_bundle"] = bundle
	status, active := VerifyOriginJournal(verify, mods, root, j)
	if status.Verdict != "ADMIT_WARD" && status.Verdict != "ADMIT_AUTONOMOUS" {
		return status
	}
	if !sameNamePolicy(active, pin) {
		return refused(bindingInvalid)
	}
	opts["_verified_rebind"] = verifiedOriginBinding{}
	r, _ = ResolveName(opts, mods, root, j)
	return r
}
