package seallink

import (
	"encoding/hex"
	"maps"
	"strings"
)

func liveLine(in M, name string) (M, M, M) {
	line := Obj(Obj(Obj(in["chain"])["names"])[name])
	us := Arr(line["updates"])
	if len(us) == 0 {
		return line, nil, nil
	}
	last := Obj(us[len(us)-1])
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
func originGate(in M, name string, wardAllowed bool, mods []string, root string) Result {
	line, _, _ := liveLine(in, name)
	oid := ""
	var prev M
	for _, u := range Arr(line["updates"]) {
		update := Obj(u)
		auth := originAuthor(update, prev)
		prev = update
		if !auth {
			continue
		}
		link, _ := originLink(update)
		if s := Str(link["origin"]); s != "" {
			if oid != "" && oid != s {
				return refused("ORIGIN_UNVERIFIED")
			}
			oid = s
		}
	}
	if oid == "" {
		return ledgerVerdict("")
	}
	bundle := Obj(in["origin_bundle"])
	if bundle == nil {
		bundle = Obj(Obj(in["origin_bundles_by_oid"])[oid])
	}
	if bundle == nil || contentID(docPayload(Obj(bundle["origin"]))) != oid {
		return refused("ORIGIN_UNVERIFIED")
	}
	i := maps.Clone(in)
	i["origin_bundle"] = bundle
	r, b := VerifyOrigin(i, mods, root)
	if r.Verdict == "ADMIT_WARD" && !wardAllowed {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
		return r
	}
	if b["name"] != name || !samePoint(Obj(b["registration"]), Obj(line["registration"])) {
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
	if r := originGate(i, name, true, mods, root); r.Verdict != "ADMIT" {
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
		entry, r := verifyLiveSet(in, mods, root, j, kind, name, proof, manifest)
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
			return identityEnvelope("statement", in, mods, root, j)
		}
		return r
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
	if device {
		if pin == nil {
			return refused("DEVICE_UNAUTHORIZED")
		}
		if pin["name"] != owner {
			return refused("NAME_OWNER_MISMATCH")
		}
	} else {
		pin = Obj(p["issuer"])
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
	if r := originGate(i, owner, false, mods, root); r.Verdict != "ADMIT" {
		return r
	}
	if device {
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
			opts.ExpectedPolicy = signer
		}
	}
	if strings.HasPrefix(Str(signer["alg"]), "fido2-") && opts.ExpectedRP == "" {
		return refused("WIRE_SIGNATURE")
	}
	if code := CryptoEnvelope(env, opts); code != "" {
		return refused(code)
	}
	if command {
		if p["command"] == "policy-apply" {
			return stageMissing("policy-apply signed L2 statement")
		}
		if j.Nonce("owner-command", Str(p["nonce"])) != nil {
			return refused("INVOKE_REPLAY")
		}
		return ledgerVerdict(j.Append(scope, "nonce", M{"scope": "owner-command", "nonce": p["nonce"], "expires_at": p["exp"], "invocation_id": contentID(p)}, root))
	}
	if p["seal"] != nil {
		i["seal"] = p["seal"]
		if code := sealCode(i, false); code != "" {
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
	if in["statement_cache"] != nil || in["previous_seq"] != nil {
		return stageMissing("statement sequence cache")
	}
	return ledgerVerdict("")
}
