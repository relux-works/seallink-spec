package seallink

import (
	"encoding/hex"
	"maps"
	"strings"
)

func liveLine(in M, name string) (M, M, M) {
	ch := Obj(in["chain"])
	line := Obj(Obj(ch["names"])[name])
	if reg := Obj(in["expected_registration"]); reg != nil && !samePoint(reg, Obj(line["registration"])) {
		for _, v := range Arr(Obj(ch["name_registrations"])[name]) {
			candidate := Obj(v)
			if samePoint(reg, Obj(candidate["registration"])) {
				line = candidate
				break
			}
		}
	}
	var last M
	h := defaultNum(in, "at_height", Int(ch["tip_height"]))
	for _, raw := range Arr(line["updates"]) {
		u := Obj(raw)
		if Int(u["confirmed_height"]) > h {
			break
		}
		last = u
	}
	if last == nil {
		return line, nil, nil
	}
	script, c := originHistoryScript(last)
	if c != "" {
		return line, last, nil
	}
	raw := Str(script["value"])
	if raw == "" {
		return line, last, M{}
	}
	value, _ := ParseJCS([]byte(raw))
	return line, last, value
}
func originGate(in M, name string, wardAllowed bool, mods []string, root string, j *FencedJournal) Result {
	line, last, _ := liveLine(in, name)
	eval := defaultNum(in, "at_height", Int(Obj(in["chain"])["tip_height"]))
	oid := ""
	required := false
	var prev M
	for _, u := range Arr(line["updates"]) {
		update := Obj(u)
		if Int(update["confirmed_height"]) > eval {
			break
		}
		auth := originAuthor(update, prev)
		prev = update
		if !auth {
			continue
		}
		link, _ := originLink(update)
		if id := Str(link["origin"]); id != "" {
			if oid != "" && oid != id {
				return refused("ORIGIN_UNVERIFIED")
			}
			oid = id
			required = true
		}
		f, c := nameFrame(Obj(in["chain"]), update)
		if c != "" {
			return refused(c)
		}
		if f["action"] == "0x13" {
			required = true
		}
	}
	bundle := Obj(in["origin_bundle"])
	if byID := Obj(Obj(in["origin_bundles_by_oid"])[oid]); byID != nil {
		bundle = byID
	}
	if !required && bundle == nil {
		return ledgerVerdict("")
	}
	if bundle == nil || oid != "" && contentID(docPayload(Obj(bundle["origin"]))) != oid {
		return refused("ORIGIN_UNVERIFIED")
	}
	i := maps.Clone(in)
	i["origin_bundle"] = bundle
	r, b := VerifyOriginJournal(i, mods, root, j)
	if r.Verdict == "ADMIT_WARD" && !wardAllowed {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
		return r
	}
	if b["name"] != name || !samePoint(Obj(b["registration"]), Obj(line["registration"])) || !equalSPK(b["owner_policy"], last["owner_policy"]) {
		return refused("ORIGIN_BINDING_INVALID")
	}
	return ledgerVerdict("")
}
func verifyLiveSet(in M, mods []string, root string, j *FencedJournal, kind, name string, proof, manifest M) (M, Result) {
	types := map[string]string{"auth": "auth", "devices": "device", "certs": "cert", "members": "member"}
	bad := map[string]string{"auth": "AUTH_KEY_UNPINNED", "devices": "DEVICE_UNAUTHORIZED", "certs": "MANIFEST_MISMATCH", "members": "MANIFEST_MISMATCH"}[kind]
	if bad == "" {
		return nil, refused("WIRE_MEMBER")
	}
	i := maps.Clone(in)
	i["name"] = name
	if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	if r := originGate(i, name, kind == "certs", mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	_, last, value := liveLine(in, name)
	digest := Str(Obj(value["m"])["h"])
	if manifest != nil {
		i["manifests"] = M{name: manifest}
	} else {
		store := Obj(in["manifests"])
		if store == nil {
			store = Obj(Obj(in["chain"])["manifests"])
		}
		manifest = Obj(store[digest])
		if manifest == nil {
			manifest = Obj(store[name])
		}
	}
	i["check_manifest"] = true
	if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	if proof == nil {
		return nil, refused(bad)
	}
	head, entry, branch := Obj(proof["head"]), Obj(proof["entry"]), Obj(proof["proof"])
	if len(proof) != 3 {
		return nil, refused("WIRE_MEMBER")
	}
	if _, c := checkedDoc(root, head, "seallink-set-head/1", mods, in); c != "" {
		return nil, refused(c)
	}
	typ := "seallink-" + types[kind] + "-entry/1"
	if _, c := checkedDoc(root, entry, typ, mods, in); c != "" {
		return nil, refused(c)
	}
	if c := ValidateSchema(root, "schemas/common.schema.json#/$defs/SetEntryMerkleProof", branch); c != "" {
		return nil, refused(c)
	}
	pin := Obj(Obj(manifest["sets"])[kind])
	rootHash := Str(head["merkle_root"])
	b, _ := Canonical(entry)
	leaf := taggedBytes(typ, b)
	if head["set_kind"] != kind || head["owner"] != name || head["network"] != manifest["network"] || entry["owner"] != name || entry["network"] != head["network"] || pin["sha256"] != contentID(head) || Int(pin["seq"]) != Int(head["seq"]) || branch["root"] != rootHash || branch["leaf_digest"] != hex.EncodeToString(leaf) {
		return nil, refused(bad)
	}
	depth := map[string]int{"auth": 16, "devices": 16, "certs": 20, "members": 34}[kind]
	if !VerifySetInclusion(leaf, Arr(branch["steps"]), depth, strictHex(rootHash, 32)) {
		return nil, refused(bad)
	}
	if (kind == "auth" || kind == "devices") && defaultString(entry["alg"], "bip340") == "bip340" {
		key := Str(entry["key"])
		var owner []string
		ownerKeys(last["owner_policy"], &owner)
		for _, k := range owner {
			if k == key || len(k) == 66 && k[2:] == key {
				return nil, refused("NAME_VALUE_INVALID")
			}
		}
		for _, role := range []string{"cred", "grant", "notary", "release"} {
			v := Obj(value["link"])[role]
			if v == key || Obj(v)["p"] == roleID(key) {
				return nil, refused("NAME_VALUE_INVALID")
			}
			for _, v := range Arr(Obj(Obj(manifest["role_policies"])[role])["pks"]) {
				if v == key {
					return nil, refused("NAME_VALUE_INVALID")
				}
			}
		}
	}
	if seal := Obj(entry["seal"]); seal != nil {
		sub := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
		if j != nil && j.Closure("SEAL_SPENT", sub) != nil {
			return nil, refused("SEAL_SPENT")
		}
		i["seal"] = seal
		c := sealCode(i, false)
		if c == "SEAL_SPENT" && j != nil {
			body := M{"subject": sub, "cause": c, "observed_at": Obj(in["chain"])["now"]}
			if e := j.RecordClosure(journalRunnerScope(in), body, root); e != "" {
				return nil, refused(e)
			}
		}
		if c != "" {
			return nil, refused(c)
		}
	}
	return entry, ledgerVerdict("")
}
func identityRun(runner string, in M, mods []string, root string) Result {
	var j *FencedJournal
	var code string
	if seed := Obj(in["journal"]); seed != nil {
		j, code = JournalFromSeed(seed, journalRunnerScope(in), root)
		if code != "" {
			return refused(code)
		}
	}
	switch runner {
	case "set_entry", "member_entry_proof", "cert_entry_proof":
		kind, name, proof, manifest := Str(in["set_kind"]), Str(in["owner_name"]), Obj(in["entry_proof"]), Obj(in["owner_manifest"])
		switch runner {
		case "member_entry_proof":
			kind, name, proof, manifest = "members", Str(in["operator_name"]), Obj(in["member_proof"]), Obj(in["operator_manifest"])
		case "cert_entry_proof":
			if _, code := checkedDoc(root, in["statement"], "seallink-statement/1", mods, in); code != "" {
				return refused(code)
			}
			kind, proof = "certs", Obj(in["cert_proof"])
			name = Str(Obj(docPayload(Obj(in["statement"]))["issuer"])["name"])
		}
		pre := maps.Clone(in)
		pre["record_head"] = false
		entry, r := verifyLiveSet(pre, mods, root, j, kind, name, proof, manifest)
		if r.Verdict != "ADMIT" {
			return r
		}
		if runner == "member_entry_proof" {
			pin := Obj(in["member_pin"])
			if pin["name"] != entry["name"] || !samePoint(Obj(pin["registration"]), Obj(entry["registration"])) || !equalSPK(pin["owner_policy"], entry["owner_policy"]) {
				return refused("MANIFEST_MISMATCH")
			}
		}
		if runner == "cert_entry_proof" {
			env := Obj(in["statement"])
			p := docPayload(env)
			if entry["statement_content_addr"] != contentID(env) || entry["statement_id"] != contentID(p) || entry["statement_kind"] != p["statement_kind"] || Int(entry["seq"]) != Int(p["seq"]) {
				return refused("MANIFEST_MISMATCH")
			}
			if r := identityEnvelope("statement", pre, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
		}
		return postAuthManifest(in, name, manifest, mods, root, j)
	default:
		return identityEnvelope(runner, in, mods, root, j)
	}
}
func equalSPK(a, b any) bool {
	pa, _, ca := CompilePolicy(Obj(a))
	pb, _, cb := CompilePolicy(Obj(b))
	return ca == "" && cb == "" && len(pa) > 0 && string(pa) == string(pb)
}
func identityEnvelope(runner string, in M, mods []string, root string, j *FencedJournal) Result {
	return verifyIdentityEnvelope(runner, in, mods, root, j, true)
}

// Migration checks signatures and watermarks here before persisting its heads.
func identityEnvelopeCheckOnly(runner string, in M, mods []string, root string, j *FencedJournal) Result {
	if runner != "statement" {
		return refused("ACTION_UNSUPPORTED")
	}
	return verifyIdentityEnvelope(runner, in, mods, root, j, false)
}

func verifyIdentityEnvelope(runner string, in M, mods []string, root string, j *FencedJournal, record bool) Result {
	field, typ := "statement", "seallink-statement/1"
	command := runner == "owner_command"
	if command {
		field, typ = "command", "seallink-owner-command/1"
	}
	env, code := checkedDoc(root, in[field], typ, mods, in)
	if code != "" {
		return refused(code)
	}
	p := docPayload(env)
	scope := journalRunnerScope(in)
	if !scoped(p, scope) {
		return refused("CHAIN_MISMATCH")
	}
	ch := Obj(in["chain"])
	if c := ObserveChain(ch, in); c != "" {
		return refused(c)
	}
	now := Int(ch["now"])
	owner := Str(p["owner"])
	pin := Obj(in["trust_root_pin"])
	kind := Str(p["statement_kind"])
	opts := signatureOptions(in, mods)
	signer := Obj(Obj(env["signatures"])["policy"])
	if opts.ExpectedRP == "" {
		opts.ExpectedRP = Str(Obj(in["executor_cfg"])["expected_rp_id"])
	}
	if len(opts.ExpectedHosts) == 0 {
		opts.ExpectedHosts = stringsIn(Obj(in["executor_cfg"])["expected_hosts"])
	}
	if strings.HasPrefix(Str(signer["alg"]), "fido2-") && (opts.ExpectedRP == "" || opts.ExpectedRP != Str(signer["rp_id"])) {
		return refused("WIRE_SIGNATURE")
	}
	device := command || in["device_proof"] != nil || signer["alg"] != nil
	if command {
		if Int(p["iat"]) > now || Int(p["exp"]) <= now {
			return refused("INVOKE_TIME_INVALID")
		}
		if in["is_foreign_service"] == true || pin == nil || in["expected_target_executor"] == nil {
			return refused("DEVICE_UNAUTHORIZED")
		}
		if j == nil {
			return refused("JOURNAL_LOST")
		}
		if j.BeforeRecoveryTime(Int(p["iat"])) {
			return refused("INVOKE_REPLAY")
		}
		if p["target_executor"] != in["expected_target_executor"] || in["expected_target_executor"] == nil {
			return refused("DEVICE_UNAUTHORIZED")
		}
	} else {
		if now < Int(p["not_before"]) || now >= Int(p["not_after"]) {
			return refused("INVOKE_TIME_INVALID")
		}
		owner = Str(Obj(p["issuer"])["name"])
	}
	localOnly := kind == "root-rotate" || kind == "root-cancel" || kind == "config-section"
	if in["is_foreign_service"] == true && (device || localOnly) {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if device && (strings.HasPrefix(kind, "root-") || strings.HasPrefix(kind, "migration-")) {
		return refused("DEVICE_UNAUTHORIZED")
	}
	i := maps.Clone(in)
	i["name"] = owner
	i["record_head"] = false
	if pin == nil && !command && !device {
		pin = Obj(p["issuer"])
	}
	if pin == nil {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if pin["name"] != owner {
		return refused("NAME_OWNER_MISMATCH")
	}
	if !command && !equalSPK(Obj(p["issuer"])["owner_policy"], pin["owner_policy"]) {
		return refused("NAME_OWNER_MISMATCH")
	}
	i["expected_registration"] = pin["registration"]
	i["expected_owner_policy"] = pin["owner_policy"]
	if !command && !samePoint(Obj(Obj(p["issuer"])["registration"]), Obj(pin["registration"])) {
		return refused("NAME_OWNER_MISMATCH")
	}
	n, _ := ResolveName(i, mods, root, j)
	if n.Verdict != "ADMIT" {
		return n
	}
	hasApprovals := env["guardian_approvals"] != nil
	if r := originGate(i, owner, hasApprovals && kind == "identity-link", mods, root, j); r.Verdict != "ADMIT" {
		return r
	}
	if hasApprovals {
		ctx := Obj(p["guardian_context"])
		if command || kind != "identity-link" || ctx["ward_name"] != owner || ctx["event_class"] != "contract_assent" {
			return refused("ORIGIN_UNVERIFIED")
		}
		bundle := Obj(Obj(in["origin_bundles_by_oid"])[Str(ctx["origin_id"])])
		if bundle == nil {
			bundle = Obj(in["origin_bundle"])
		}
		probe := maps.Clone(i)
		probe["origin_bundle"] = bundle
		actor, bound := VerifyOriginJournal(probe, mods, root, j)
		if actor.Verdict == "ADMIT_AUTONOMOUS" {
			return refused("GUARDIAN_QUORUM_UNMET")
		}
		if actor.Verdict != "ADMIT_WARD" {
			return actor
		}
		if bound["name"] != owner || originPoint(bound["registration"]) != originPoint(pin["registration"]) || !equalSPK(bound["owner_policy"], pin["owner_policy"]) {
			return refused("ORIGIN_UNVERIFIED")
		}
		if in["expected_policy"] != nil {
			return refused("WIRE_SIGNATURE")
		}
		c := &contractCheck{in: i, chain: ch, scope: scope, journal: j, root: root, modules: mods, height: Int(ch["tip_height"]), clock: now}
		roster, code := loadRoster(c, bundle)
		if code != "" {
			return refused(code)
		}
		if r := roster.approvals(env, owner); r.Verdict != "ADMIT" {
			return r
		}
	} else if device {
		if !command && in["expected_policy"] != nil && !sameDoc(signer, in["expected_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		if strings.HasPrefix(Str(signer["alg"]), "fido2-") && opts.ExpectedRP != Str(signer["rp_id"]) {
			return refused("WIRE_SIGNATURE")
		}
		if in["owner_manifest"] == nil && in["manifests"] == nil {
			return refused("DEVICE_UNAUTHORIZED")
		}
		entry, r := verifyLiveSet(i, mods, root, j, "devices", owner, Obj(in["device_proof"]), Obj(in["owner_manifest"]))
		if r.Verdict != "ADMIT" {
			return r
		}
		level := int64(1)
		if command {
			level = Int(p["level"])
		} else if kind == "config-section" {
			level = 2
		}
		if Int(entry["ceiling"]) < level || level == 2 && entry["presence"] == "none" {
			return refused("DEVICE_UNAUTHORIZED")
		}
		opts.ExpectedPolicy = expectedSigner(defaultString(entry["alg"], "bip340"), Str(entry["key"]), Str(entry["rp_id"]))
		opts.Presence = Str(entry["presence"])
		if !sameDoc(signer, opts.ExpectedPolicy) {
			return refused("DEVICE_UNAUTHORIZED")
		}
	} else {
		if strings.HasPrefix(kind, "migration-") {
			i["check_manifest"] = true
			if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
			_, _, value := liveLine(i, owner)
			digest := Str(Obj(value["m"])["h"])
			store := Obj(i["manifests"])
			if store == nil {
				store = Obj(ch["manifests"])
			}
			manifest := Obj(store[digest])
			if manifest == nil {
				manifest = Obj(store[owner])
			}
			key := Str(Obj(manifest["service"])["receipt_key"])
			if key == "" {
				return refused("SERVICE_MIGRATION_INVALID")
			}
			opts.ExpectedPolicy = expectedSigner("bip340", key, "")
		} else {
			i["check_role"] = "grant"
			i["presented_role_policy"] = signer
			n, _ = ResolveName(i, mods, root, j)
			if n.Verdict != "ADMIT" {
				return n
			}
			if v, ok := in["expected_policy"]; ok && !sameDoc(v, signer) {
				return refused("WIRE_SIGNATURE")
			}
			if _, c := authorityHistory(ch, i, pin, signer, "grant", Int(ch["tip_height"]), j, mods, root); c != "" {
				return refused(c)
			}
			opts.ExpectedPolicy = signer
		}
	}
	if strings.HasPrefix(Str(signer["alg"]), "fido2-") && opts.ExpectedRP != Str(signer["rp_id"]) {
		return refused("WIRE_SIGNATURE")
	}
	if !hasApprovals {
		if code := CryptoEnvelope(env, opts); code != "" {
			return refused(code)
		}
	}
	commit := func() Result {
		if device || strings.HasPrefix(kind, "migration-") {
			return postAuthManifest(in, owner, Obj(in["owner_manifest"]), mods, root, j)
		}
		return ledgerVerdict("")
	}
	if command {
		if p["command"] == "policy-apply" {
			paired := Obj(in["l2_statement"])
			if paired == nil {
				paired = Obj(in["paired_statement"])
			} // also defined by the closed runner schema
			a := Obj(p["arguments"])
			sp := docPayload(paired)
			if paired == nil || sp["statement_kind"] != "config-section" {
				return refused("DEVICE_UNAUTHORIZED")
			}
			if !sameDoc(sp["issuer"], pin) {
				return refused("NAME_OWNER_MISMATCH")
			}
			// The closed config-section schema places the signed body hash on
			// the payload; SPEC-03 §3.5's reference to subject is inconsistent.
			if Obj(sp["subject"])["host_id"] != p["target_executor"] || contentID(sp) != a["statement_id"] || sp["body_sha256"] != a["config_sha256"] {
				return refused("DEVICE_UNAUTHORIZED")
			}
			i["statement"] = paired
			if !sameDoc(Obj(paired["signatures"])["policy"], signer) {
				delete(i, "device_proof")
			}
			if r := identityEnvelope("statement", i, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
		}
		if j.Nonce("owner-command", Str(p["nonce"])) != nil {
			return refused("INVOKE_REPLAY")
		}
		if r := commit(); r.Verdict != "ADMIT" {
			return r
		}
		return ledgerVerdict(j.Append(scope, "nonce", M{"scope": "owner-command", "nonce": p["nonce"], "expires_at": p["exp"], "invocation_id": contentID(p)}, root))
	}
	if seal := Obj(p["seal"]); seal != nil {
		subject := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
		if j != nil && j.Closure("SEAL_SPENT", subject) != nil {
			return refused("SEAL_SPENT")
		}
		i["seal"] = seal
		if code := sealCode(i, false); code != "" {
			if j != nil && code == "SEAL_SPENT" {
				closure := M{"subject": subject, "cause": code, "observed_at": ch["now"], "observed_height": ch["tip_height"]}
				if spender := observedSpender(ch, Str(seal["txid"]), Int(seal["vout"])); spender != "" {
					closure["spend_txid"] = spender
				}
				if c := j.RecordClosure(scope, closure, root); c != "" {
					return refused(c)
				}
			}
			return refused(code)
		}
	}
	if kind == "profile-section" && in["private_body_hex"] != nil {
		salt := strictHex(Str(in["private_body_salt_hex"]), 32)
		b := strictHex(Str(in["private_body_hex"]), -1)
		if salt == nil || b == nil || hex.EncodeToString(taggedBytes("seallink-clause/1", salt, b)) != p["body_sha256"] {
			return refused("MANIFEST_MISMATCH")
		}
	}
	if j != nil {
		j.statementMu.Lock()
		defer j.statementMu.Unlock()
		body := statementBody(env)
		if device {
			body["signer_class"] = "device"
		}
		if c := j.checkStatementHead(scope, body); c != "" {
			return refused(c)
		}
		if !record {
			return ledgerVerdict("")
		}
		if r := commit(); r.Verdict != "ADMIT" {
			return r
		}
		return ledgerVerdict(j.recordStatementHead(scope, body, root))
	}
	return commit()
}
