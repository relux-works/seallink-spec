package seallink

import (
	"bytes"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// capNarrows pairs quotas by their four signed fields. Every inherited ceiling
// and predicate must still constrain the child capability.
func (rules actionRules) capNarrows(child, parent M) bool {
	if child["action"] != lStr(parent["action"]) || child["target"] != lStr(parent["target"]) {
		return false
	}
	argTypes := rules.argumentTypes(Str(child["action"]))
	cw := Obj(child["where"])
	for field, p := range Obj(parent["where"]) {
		if cw[field] == nil || !predicateNarrows(Obj(cw[field]), Obj(p), Str(argTypes[field])) {
			return false
		}
	}
	cq, pq := map[QuotaKey]uint64{}, map[QuotaKey]uint64{}
	for idx, a := range []M{parent, child} {
		qmap := pq
		if idx == 1 {
			qmap = cq
		}
		for _, v := range Arr(a["quotas"]) {
			q := Obj(v)
			k := signedQuotaKey(q)
			n, e := strconv.ParseUint(Str(q["max"]), 10, 64)
			if _, dup := qmap[k]; dup || e != nil {
				return false
			}
			qmap[k] = n
		}
	}
	for k, n := range pq {
		v, ok := cq[k]
		if !ok || v > n {
			return false
		}
	}
	return true
}
func sameNamePolicy(a, b M) bool {
	return lStr(a["name"]) != "" && a["name"] == lStr(b["name"]) && samePoint(Obj(a["registration"]), Obj(b["registration"])) && equalSPK(a["owner_policy"], b["owner_policy"])
}
func fitRecipient(rule, recipient M) bool {
	rank := map[string]int{"": 0, "up": 2, "uv": 3}
	switch rule["mode"] {
	case "exact_key":
		return recipient["mode"] == "key" && defaultStr(recipient, "alg", "bip340") == defaultStr(rule, "alg", "bip340") && recipient["key"] == Str(rule["key"]) && Str(rule["rp_id"]) == Str(recipient["rp_id"]) && rank[Str(recipient["presence"])] >= rank[Str(rule["presence"])]
	case "exact_name":
		return recipient["mode"] == "name" && sameNamePolicy(rule, recipient) && rank[Str(recipient["min_presence"])] >= rank[Str(rule["min_presence"])]
	}
	return false
}
func findRow(delegate M, ordinal int64) (M, M, int64) {
	if ordinal < 1 {
		return nil, nil, 0
	}
	for _, g := range Arr(delegate["groups"]) {
		group := Obj(g)
		for _, raw := range Arr(group["ranges"]) {
			r := Obj(raw)
			if ordinal <= lNum(r["count"]) {
				return Obj(group["template"]), r, ordinal - 1
			}
			ordinal -= lNum(r["count"])
		}
	}
	return nil, nil, 0
}

// authenticateDelegate binds the child before any contract or stop-coin side effects.
func authenticateDelegate(parent, childEnv M) string {
	child := docPayload(childEnv)
	delegate := Obj(parent["delegate"])
	if delegate == nil || Obj(child["parent"])["grant_id"] != contentID(parent) || child["delegate"] != nil || child["issuer"] != nil {
		return "GRANT_NOT_DELEGABLE"
	}
	return CryptoEnvelope(childEnv, CryptoOptions{ExpectedPolicy: M{"m": 1, "pks": []any{delegate["key"]}}})
}

func rowGrant(in, parent, childEnv, hop M, mods []string, root string, j *FencedJournal) (M, Result) {
	delegate := Obj(parent["delegate"])
	child := docPayload(childEnv)
	ref := Obj(child["parent"])
	ord := lNum(ref["ordinal"])
	if c := authenticateDelegate(parent, childEnv); c != "" {
		return nil, refused(c)
	}
	tm, row, offset := findRow(delegate, ord)
	if row == nil {
		return nil, refused("GRANT_ROW_INVALID")
	}
	ch := Obj(in["chain"])
	txs := Obj(ch["txs"])
	coinTx := Obj(txs[Str(row["txid"])])
	vout := lNum(row["first"]) + offset
	out := lOut(coinTx, vout)
	spk, _, c := CompilePolicy(Obj(row["script_policy"]))
	recent := lNum(Obj(ch["blocks"])[Str(parent["recent_block"])])
	h := lNum(coinTx["confirmed_height"])
	if c != "" || h < 0 || h > recent || len(spk) != 22 || out["script_pubkey_hex"] != lHex(spk) {
		return nil, refused("GRANT_ROW_INVALID")
	}
	anchorID := Str(hop["issuance_txid"])
	anchor := Obj(txs[anchorID])
	spent := false
	for _, v := range Arr(anchor["inputs"]) {
		input := Obj(v)
		if input["prev_txid"] == Str(row["txid"]) && lNum(input["prev_vout"]) == vout {
			if spent {
				return nil, refused("GRANT_ROW_INVALID")
			}
			spent = true
		}
	}
	if !spent || lNum(anchor["confirmed_height"]) < 0 || (out["spent_by_txid"] != nil && out["spent_by_txid"] != anchorID) {
		return nil, refused("GRANT_ROW_INVALID")
	}
	frame, c := txFrame(anchor)
	if c != "" || frame["action"] != "0x01" {
		return nil, refused("CHAIN_FRAME_INVALID")
	}
	if tm["notary_mode"] != "none" {
		if row["stop_txid"] != nil {
			stop := M{"txid": row["stop_txid"], "vout": lNum(row["stop_first"]) + offset, "script_policy": row["stop_script_policy"]}
			s := maps.Clone(in)
			s["seal"] = stop
			s["required_depth"] = max(int64(1), lNum(parent["min_depth"]), lNum(in["operator_min_depth"]))
			if code := sealCode(s, false); code != "" {
				if code == "SEAL_SPENT" {
					scope := journalRunnerScope(in)
					body := M{"cause": "GRANT_ROW_STOPPED", "subject": M{"subject_kind": "row", "grant_id": contentID(parent), "ordinal": ord}, "observed_at": ch["now"], "observed_height": ch["tip_height"]}
					if e := j.RecordClosure(scope, body, root); e != "" {
						return nil, refused(e)
					}
					return nil, refused("GRANT_ROW_STOPPED")
				}
				return nil, refused(code)
			}
		}
		if tm["notary_mode"] == "required_act" {
			bundle := Obj(in["bundle"])
			acts := Arr(bundle["notary_acts"])
			if len(acts) == 0 && bundle["notary_act"] != nil {
				acts = []any{bundle["notary_act"]}
			}
			match := false
			for _, v := range acts {
				act := Obj(v)
				if Obj(docPayload(act)["notary"])["name"] != tm["notary_name"] {
					continue
				}
				s := maps.Clone(in)
				s["notary"] = act
				s["anchor_txid"] = bundle["notary_anchor_txid"]
				s["allowed_notaries"] = delegate["notaries"]
				s["expected_notary_name"] = tm["notary_name"]
				s["expected_child_binding"] = M{"parent_grant_id": contentID(parent), "child_grant_id": contentID(child), "ordinal": ord}
				if ctx := bundle["notary_log_ctx"]; ctx != nil {
					s["log_ctx"] = ctx
				}
				r := logDocumentRun(logDocuments["notary_act"], s, mods, root, j)
				if r.Verdict == "ADMIT" {
					match = true
					break
				}
				if r.Verdict == "UNIMPLEMENTED" || strings.HasPrefix(r.Refusal, "CHAIN_") || strings.HasPrefix(r.Refusal, "JOURNAL_") || slices.Contains([]string{"LOG_COMPROMISED", "LOG_ENTRY_REVOKED", "SEAL_SPENT", "CRED_ISSUER_CLOSED", "CRED_REVOKED_FOR_CAUSE"}, r.Refusal) {
					return nil, r
				}
			}
			if !match {
				return nil, refused("NOTARY_REQUIRED")
			}
		}
	}
	rev := Obj(child["revocation"])
	seal := Obj(Obj(rev["seal"])["script_policy"])
	key := seal["pk"]
	if rev["kind"] == "single_use" {
		if seal["template"] != "single_use_1_of_2" {
			return nil, refused("GRANT_CHILD_WIDER")
		}
		key = Obj(seal["keys"])["issuer"]
	}
	if rev["mode"] != "seal" || key != Str(delegate["child_seal_key"]) || !sameDoc(child["executor"], tm["executor"]) || !lEqual(parent["contract_id"], child["contract_id"]) || lNum(child["not_before_height"]) < lNum(parent["not_before_height"]) || lNum(child["not_after_height"]) > lNum(parent["not_after_height"]) || defaultNum(child, "min_depth", 1) < defaultNum(parent, "min_depth", 1) {
		return nil, refused("GRANT_CHILD_WIDER")
	}
	if stop := lNum(parent["not_after_unix"]); stop >= 0 && (lNum(child["not_after_unix"]) < 0 || lNum(child["not_after_unix"]) > stop) {
		return nil, refused("GRANT_CHILD_WIDER")
	}
	rule := Obj(tm["recipient_rule"])
	recipient := Obj(child["recipient"])
	if rule["mode"] == "member_class" {
		if recipient["mode"] != "name" || !presenceAtLeast(Str(recipient["min_presence"]), Str(rule["min_presence"])) {
			return nil, refused("GRANT_CHILD_WIDER")
		}
		bundle := Obj(in["bundle"])
		candidates := []any{}
		if p := bundle["member_proof"]; p != nil {
			candidates = append(candidates, p)
		}
		for _, key := range orderedKeys(Obj(bundle["member_proofs"])) {
			candidates = append(candidates, Obj(bundle["member_proofs"])[key])
		}
		found := false
		for _, v := range Arr(rule["operators"]) {
			oper := Obj(v)
			s := actorOriginOptions(in)
			s["record_head"] = false
			s["expected_owner_policy"] = oper["owner_policy"]
			s["expected_registration"] = oper["registration"]
			for _, w := range candidates {
				proof := Obj(w)
				if Obj(proof["entry"])["owner"] != Str(oper["name"]) {
					continue
				}
				entry, r := verifyLiveSet(s, mods, root, j, "members", Str(oper["name"]), proof, nil)
				if r.Verdict != "ADMIT" {
					return nil, r
				}
				if !sameNamePolicy(entry, recipient) {
					continue
				}
				if r := originGate(s, Str(oper["name"]), false, mods, root, j); r.Verdict != "ADMIT" {
					return nil, r
				}
				s["record_head"] = in["record_head"]
				if r := postAuthManifest(s, Str(oper["name"]), nil, mods, root, j); r.Verdict != "ADMIT" {
					return nil, r
				}
				if entry["seal"] != nil {
					tm = maps.Clone(tm)
					tm["verified_member_entry_seal"] = entry["seal"]
				}
				found = true
				break
			}
			if found {
				break
			}
		}
		if !found {
			return nil, refused("GRANT_CHILD_WIDER")
		}
	} else if !fitRecipient(rule, recipient) {
		return nil, refused("GRANT_CHILD_WIDER")
	}

	for _, raw := range Arr(child["capabilities"]) {
		cap := Obj(raw)
		ok := false
		for _, t := range Arr(tm["capabilities"]) {
			if (actionRules{root, Obj(in["executor_cfg"])}).capNarrows(cap, Obj(t)) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, refused("GRANT_CHILD_WIDER")
		}
	}
	return tm, ledgerVerdict("")
}

// Bundle.origin_bundle describes the root issuer. Additional actors select
// origin evidence by their own confirmed origin ID.
func actorOriginOptions(in M) M {
	s := maps.Clone(in)
	if bundle := Obj(s["origin_bundle"]); bundle != nil {
		byID := maps.Clone(Obj(s["origin_bundles_by_oid"]))
		if byID == nil {
			byID = M{}
		}
		if origin := Obj(Obj(bundle["origin"])["payload"]); origin != nil {
			id := contentID(origin)
			if _, exists := byID[id]; !exists {
				byID[id] = bundle
			}
		}
		s["origin_bundles_by_oid"] = byID
		delete(s, "origin_bundle")
	}
	return s
}

func providerManifest(in M, pin M, mods []string, root string, j *FencedJournal, authenticatedHolder bool) (M, Result) {
	s := actorOriginOptions(in)
	name := Str(pin["name"])
	s["name"] = name
	s["expected_owner_policy"] = pin["owner_policy"]
	s["expected_registration"] = pin["registration"]
	s["check_manifest"] = true
	if n := resolvePresentedBinding(s, pin, Obj(in["origin_bundle"]), mods, root, j); n.Verdict != "ADMIT" {
		return nil, n
	}
	if r := originGate(s, name, authenticatedHolder, mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	_, _, value := liveLine(s, name)
	digest := Str(Obj(value["m"])["h"])
	var found M
	for _, mm := range []M{Obj(in["manifests"]), Obj(Obj(in["chain"])["manifests"])} {
		found = Obj(mm[digest])
		if found == nil {
			found = Obj(mm[name])
		}
		if found != nil {
			break
		}
	}
	if found == nil || contentID(found) != digest {
		return nil, refused("MANIFEST_MISMATCH")
	}
	return found, ledgerVerdict("")
}
func verifyProvider(in, issuer, executor M, kind, label string, mods []string, root string, j *FencedJournal, concrete ...bool) Result {
	cfg := Obj(in["executor_cfg"])
	if len(concrete) > 0 && concrete[0] && cfg["self_hosted"] == true && sameNamePolicy(Obj(cfg["pin"]), issuer) {
		return ledgerVerdict("")
	}
	m, r := providerManifest(in, issuer, mods, root, j, true)
	if r.Verdict != "ADMIT" {
		if len(concrete) > 0 && concrete[0] && r.Refusal == "MANIFEST_UNAVAILABLE" {
			return refused("SERVICE_PROVIDER_UNBOUND")
		}
		return r
	}
	var provider M
	for _, v := range Arr(m["providers"]) {
		p := Obj(v)
		if p["label"] == label && p["service_type"] == kind {
			if provider != nil {
				return refused("SERVICE_PROVIDER_UNBOUND")
			}
			provider = Obj(p["provider"])
		}
	}
	local := Obj(cfg["pin"])
	if local == nil {
		local = Obj(cfg["executor_pin"])
	}
	if provider == nil || !sameNamePolicy(provider, local) {
		return refused("SERVICE_PROVIDER_UNBOUND")
	}
	if len(concrete) > 0 && concrete[0] {
		if executor["name"] != provider["name"] {
			return refused("GRANT_EXECUTOR_MISMATCH")
		}
		return originGate(actorOriginOptions(in), Str(provider["name"]), false, mods, root, j)
	}
	m, r = providerManifest(in, provider, mods, root, j, false)
	if r.Verdict != "ADMIT" {
		return r
	}
	svc := Obj(m["service"])
	if svc["service_type"] != kind || svc["receipt_key"] != Str(executor["key"]) || provider["name"] != Str(executor["name"]) {
		return refused("GRANT_EXECUTOR_MISMATCH")
	}
	return ledgerVerdict("")
}
func grantParticipant(party, actor M, isIssuer bool, activeWard M) bool {
	if party["ward_origin_id"] != nil {
		if actor["name"] == nil || activeWard == nil {
			return false
		}
		return sameNamePolicy(activeWard, actor)
	}
	if sameNamePolicy(Obj(party["name_pin"]), actor) {
		return true
	}
	policy := Obj(party["signing_policy"])
	if policy == nil {
		return false
	}
	if isIssuer {
		return party["name_pin"] == nil && sameDoc(policy, actor["role_policy"])
	}
	if actor["mode"] == "key" && defaultStr(actor, "alg", "bip340") == "bip340" {
		return sameDoc(policy, M{"m": 1, "pks": []any{actor["key"]}})
	}
	return actor["mode"] == "group" && sameDoc(policy, actor["threshold"])
}
func evaluateContractTerms(in, bundle, contract, grant M, root string, bound bool, mods []string, j *FencedJournal) string {
	var issuerID, recipientID string
	for _, v := range Arr(contract["parties"]) {
		party := Obj(v)
		var activeWard M
		if oid := Str(party["ward_origin_id"]); oid != "" && bound {
			opts := maps.Clone(in)
			b := Obj(Obj(bundle["origin_bundles_by_oid"])[oid])
			if b == nil {
				b = Obj(Obj(in["origin_bundles_by_oid"])[oid])
			}
			if b == nil {
				b = Obj(bundle["origin_bundle"])
			}
			if b == nil {
				b = Obj(in["origin_bundle"])
			}
			if b != nil && contentID(docPayload(Obj(b["origin"]))) == oid {
				opts["origin_bundle"] = b
				decision, active := VerifyOriginJournal(opts, mods, root, j)
				if decision.Verdict == "ADMIT_AUTONOMOUS" || decision.Verdict == "ADMIT_WARD" {
					activeWard = active
				} else {
					return decision.Refusal
				}
			}
		}
		if grantParticipant(party, Obj(grant["issuer"]), true, activeWard) {
			issuerID = Str(party["party_id"])
		}
		if grantParticipant(party, Obj(grant["recipient"]), false, activeWard) {
			recipientID = Str(party["party_id"])
		}
	}
	if bound && (issuerID == "" || recipientID == "" || issuerID == recipientID) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	w := Obj(contract["window"])
	lo, hi := lNum(grant["not_before_height"]), lNum(grant["not_after_height"])
	if lo < lNum(w["not_before_height"]) || w["not_after_height"] != nil && hi > lNum(w["not_after_height"]) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	now := lNum(Obj(in["chain"])["now"])
	if w["not_after_unix"] != nil && now >= lNum(w["not_after_unix"]) {
		return "GRANT_WINDOW_CLOSED"
	}
	cfg := Obj(in["executor_cfg"])
	runtime := Str(cfg["runtime_config_sha256"])
	if s := Str(contract["config_sha256"]); s != "" && runtime != s {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	commits := Arr(contract["clause_commitments"])
	indices := Arr(contract["machine_clause_indices"])
	var caps, allCaps []any
	for _, idx := range indices {
		n := lNum(idx)
		if n < 0 || n >= int64(len(commits)) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		disc := Obj(Obj(bundle["disclosed_clauses"])[strconv.FormatInt(n, 10)])
		salt, ok := lBytes(disc["salt_hex"])
		clause := Obj(disc["clause"])
		if !ok || len(salt) != 32 || ValidateSchema(root, "schemas/contract.schema.json#/$defs/ClauseObject", clause) != "" {
			return "CONTRACT_TERMS_MISMATCH"
		}
		b, e := Canonical(clause)
		if e != nil || len(b) > 65536 || !bytes.Equal(lTag("seallink-clause/1", salt, b), mustLedgerBytes(commits[n])) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		terms := Obj(clause["machine_terms"])
		start, end := lNum(terms["not_before_height"]), lNum(terms["not_after_height"])
		if terms == nil || start >= 0 && end >= 0 && start >= end {
			return "CONTRACT_TERMS_MISMATCH"
		}
		if s := Str(terms["config_sha256"]); s != "" && (s != Str(contract["config_sha256"]) || runtime != s) {
			return "CONTRACT_CONFIG_MISMATCH"
		}
		for _, v := range Arr(terms["capabilities"]) {
			cap := Obj(v)
			if !quotaDistinct(cap["quotas"]) {
				return "CONTRACT_TERMS_MISMATCH"
			}
			rules, err := loadWire(root)
			if err != nil {
				return "CONTRACT_TERMS_MISMATCH"
			}
			action := rules.actions[Str(cap["action"])]
			for key, pred := range Obj(cap["where"]) {
				op, _ := predicateParts(Obj(pred))
				if !validPredicate(Obj(pred)) || action != nil && !containsString(Arr(Obj(action["allowed_where_predicates"])[key]), op) {
					return "CONTRACT_TERMS_MISMATCH"
				}
			}
			allCaps = append(allCaps, cap)
			if start <= lo && (end < 0 || hi <= end) {
				caps = append(caps, cap)
			}
		}
	}
	if len(indices) > 0 {
		rules := actionRules{root, Obj(in["executor_cfg"])}
		requested := slices.Clone(Arr(grant["capabilities"]))
		if delegate := Obj(grant["delegate"]); delegate != nil {
			if rules.delegationBudget(grant) != "" || !rules.conservesQuotaWindows(delegate, allCaps) {
				return "CONTRACT_TERMS_MISMATCH"
			}
			for _, group := range Arr(delegate["groups"]) {
				requested = append(requested, Arr(Obj(Obj(group)["template"])["capabilities"])...)
			}
		}
		for _, v := range requested {
			narrow := false
			for _, parent := range caps {
				if rules.capNarrows(Obj(v), Obj(parent)) {
					narrow = true
					break
				}
			}
			if !narrow {
				return "CONTRACT_TERMS_MISMATCH"
			}
		}
	}
	return ""
}
func mustLedgerBytes(v any) []byte { b, _ := lBytes(v); return b }

func invocationContract(in, bundle, grant M, hop M, mods []string, root string, j *FencedJournal, conclusionGrant ...M) Result {
	contract := Obj(bundle["contract"])
	if contract == nil {
		return refused("CONTRACT_NOT_PRESENTED")
	}
	if contentID(contract) != grant["contract_id"] {
		return refused("CONTRACT_ID_MISMATCH")
	}
	documents := []M{contract}
	if fid := Str(contract["framework_id"]); fid != "" {
		if j.Closure("SEAL_SPENT", M{"subject_kind": "contract", "subject_id": fid}) != nil {
			return refused("SEAL_SPENT")
		}
		framework := Obj(bundle["framework_contract"])
		if framework == nil {
			return refused("CONTRACT_NOT_PRESENTED")
		}
		if contentID(framework) != fid {
			return refused("CONTRACT_ID_MISMATCH")
		}
		if framework["framework_id"] != nil {
			return refused("CONTRACT_TERMS_MISMATCH")
		}
		windows := Obj(contract["window"])
		outer := Obj(framework["window"])
		if lNum(windows["not_before_height"]) < lNum(outer["not_before_height"]) || outer["not_after_height"] != nil && (windows["not_after_height"] == nil || lNum(windows["not_after_height"]) > lNum(outer["not_after_height"])) {
			return refused("CONTRACT_TERMS_MISMATCH")
		}
		documents = append(documents, framework)
	}
	list := Arr(bundle["assents"])
	if list == nil {
		list = append(append([]any{}, Arr(bundle["contract_assents"])...), Arr(bundle["framework_assents"])...)
	}
	partitions := map[string][]any{}
	for _, v := range list {
		assent := Obj(v)
		target := Str(docPayload(assent)["target_id"])
		if target != Str(grant["contract_id"]) && target != Str(contract["framework_id"]) {
			return refused("CONTRACT_ASSENT_INVALID")
		}
		partitions[target] = append(partitions[target], v)
	}
	for _, doc := range documents {
		if len(partitions[contentID(doc)]) == 0 {
			return refused("CONTRACT_ASSENT_INVALID")
		}
	}
	ch := Obj(in["chain"])
	txs := Obj(ch["txs"])
	anchor := Obj(txs[Str(hop["issuance_txid"])])
	f, code := txFrame(anchor)
	selected := grant
	if len(conclusionGrant) == 1 {
		selected = conclusionGrant[0]
	}
	prep := M{"type": "seallink-issuance/1", "genesis": selected["genesis"], "grant_id": contentID(selected)}
	if cid, ok := selected["contract_id"]; ok {
		prep["contract_id"] = cid
	}
	var grantEnv M
	for _, v := range Arr(bundle["grants"]) {
		e := Obj(v)
		if contentID(docPayload(e)) == prep["grant_id"] {
			grantEnv = e
			break
		}
	}
	if grantEnv == nil {
		for _, v := range Obj(bundle["grants"]) {
			e := Obj(v)
			if contentID(docPayload(e)) == prep["grant_id"] {
				grantEnv = e
				break
			}
		}
	}
	if grantEnv == nil {
		return refused("WIRE_MEMBER")
	}
	prep["grant_content_addr"] = contentID(grantEnv)
	encoded, e := Canonical(prep)
	digest := lHex(lTag("seallink-issuance/1", encoded))
	checkGrantAnchor := func() bool {
		if Obj(selected["revocation"])["mode"] == "window_only" || e != nil || code != "" || f["action"] != "0x01" && f["action"] != "0x02" {
			return false
		}
		if f["action"] == "0x01" && f["commitment"] != digest || f["action"] == "0x02" && (Obj(hop["batch_proof"])["leaf_digest"] != digest || !validBatchProof(Obj(hop["batch_proof"]), Str(f["commitment"]))) {
			return false
		}
		return true
	}
	s := maps.Clone(in)
	for _, k := range []string{"assent_anchors", "contract_anchor_txid"} {
		if v, ok := bundle[k]; ok {
			s[k] = v
		}
	}
	for idx, doc := range documents {
		assents := partitions[contentID(doc)]
		anchorField := "contract_anchor_txid"
		if idx == 1 {
			anchorField = "framework_anchor_txid"
			if bundle[anchorField] == nil {
				anchorField = "contract_anchor_txid"
			}
		}
		opt := maps.Clone(s)
		if idx == 1 {
			opt["assent_anchors"] = bundle["framework_assent_anchors"]
		}
		confirmedAnchor := anchor
		if id := Str(bundle[anchorField]); id != "" {
			check := contractCheck{chain: ch, in: opt}
			anchoredDoc := doc
			if idx == 1 && anchorField == "contract_anchor_txid" {
				anchoredDoc = contract
			}
			tx, c := check.anchor(id, "0x07", contentID(anchoredDoc))
			if c != "" {
				return refused(c)
			}
			confirmedAnchor = tx
			if idx == 1 && anchorField == "contract_anchor_txid" {
				// The child anchor supplies a verified conclusion height for
				// framework assents. It commits the child document only.
				delete(opt, "contract_anchor_txid")
			} else {
				opt["contract_anchor_txid"] = id
			}
		} else if !checkGrantAnchor() {
			return refused("CHAIN_FRAME_INVALID")
		}
		if r := verifyGrantAssents(opt, doc, assents, confirmedAnchor, mods, root, j); r.Verdict != "ADMIT" {
			return r
		}

		seal := Obj(doc["seal"])
		if seal == nil {
			return refused("CONTRACT_SEAL_MISSING")
		}
		fund := Obj(txs[Str(seal["txid"])])
		if !activeRecord(ch, fund) {
			return refused("CONTRACT_SEAL_MISSING")
		}
		for _, v := range assents {
			a := docPayload(Obj(v))
			if lNum(fund["block_time"]) < 0 || lNum(a["issued_at"]) < lNum(fund["block_time"]) {
				return refused("CONTRACT_SEAL_MISSING")
			}
		}
		s["seal"] = seal
		s["required_depth"] = max(lNum(in["operator_min_depth"]), int64(1))
		if c := sealCode(s, false); c != "" {
			if c == badScript {
				return refused("CONTRACT_SEAL_MISSING")
			}
			if c == "SEAL_SPENT" {
				if e := j.RecordClosure(journalRunnerScope(in), M{"cause": "SEAL_SPENT", "subject": M{"subject_kind": "contract", "subject_id": contentID(doc)}, "observed_at": ch["now"], "observed_height": ch["tip_height"]}, root); e != "" {
					return refused(e)
				}
			}
			return refused(c)
		}
	}
	// SPEC-06 §4 Step 8 gives both contract seals precedence over terms.
	for idx, doc := range documents {
		disclosures := "disclosed_clauses"
		if idx == 1 && bundle["framework_disclosed_clauses"] != nil {
			disclosures = "framework_disclosed_clauses"
		}
		terms := maps.Clone(bundle)
		terms["disclosed_clauses"] = bundle[disclosures]
		if c := evaluateContractTerms(in, terms, doc, grant, root, idx == 0, mods, j); c != "" {
			return refused(c)
		}
	}
	return ledgerVerdict("")
}

func presenceAtLeast(actual, required string) bool {
	rank := map[string]int{"": 0, "up": 2, "uv": 3}
	a, ok := rank[actual]
	r, ok2 := rank[required]
	return ok && ok2 && a >= r
}
