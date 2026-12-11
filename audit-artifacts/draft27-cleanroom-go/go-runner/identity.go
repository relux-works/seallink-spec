package seallink

import (
	"encoding/hex"
	"maps"
	"strconv"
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
	hasRebind := false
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
			hasRebind = true
		}
	}
	bundle := Obj(in["origin_bundle"])
	if byID := Obj(Obj(in["origin_bundles_by_oid"])[oid]); byID != nil {
		bundle = byID
	}
	if bundle == nil && oid == "" {
		for _, k := range orderedKeys(Obj(in["origin_bundles_by_oid"])) {
			b := Obj(Obj(in["origin_bundles_by_oid"])[k])
			if bundleReferences(Obj(in["chain"]), b, originPoint(line["registration"]), eval) {
				if bundle != nil || k != contentID(docPayload(Obj(b["origin"]))) {
					return refused("ORIGIN_UNVERIFIED")
				}
				bundle = b
			}
		}
	}
	if !required && bundle == nil {
		return ledgerVerdict("")
	}
	if bundle == nil && hasRebind {
		return refused(originIncomplete)
	}
	if bundle == nil || oid != "" && contentID(docPayload(Obj(bundle["origin"]))) != oid {
		return refused("ORIGIN_UNVERIFIED")
	}
	i := maps.Clone(in)
	i["origin_bundle"] = bundle
	r, b := VerifyOriginJournal(i, mods, root, j)

	if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
		return r
	}
	if b["name"] != name || !samePoint(Obj(b["registration"]), Obj(line["registration"])) || !equalSPK(b["owner_policy"], last["owner_policy"]) {
		return refused("ORIGIN_BINDING_INVALID")
	}
	if r.Verdict == "ADMIT_WARD" && !wardAllowed {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	return ledgerVerdict("")
}

// A disclosed successor can name a different registration before writing
// link.origin. Use references only to select the bundle; the origin walk
// still must authenticate its anchors and exact active NamePin.
func bundleReferences(chain, bundle M, point bindingPoint, h int64) bool {
	if point.Tx == "" || bundle == nil {
		return false
	}
	regs := map[bindingPoint]bool{}
	add := func(p bindingPoint) {
		if p.Tx != "" {
			regs[p] = true
		}
	}
	initial := Obj(bundle["name_binding"])
	add(originPoint(initial["registration"]))
	for _, k := range []string{"recovery_bindings", "voluntary_rebind_bindings"} {
		for _, b := range Arr(bundle[k]) {
			add(originPoint(Obj(b)["registration"]))
		}
	}
	txs := Obj(chain["txs"])
	anchor := Obj(txs[Str(bundle["name_binding_txid"])])
	if f, c := txFrame(anchor); c == "" && f["action"] == "0x0c" {
		add(bindingPoint{Str(f["reg_txid"]), Int(f["reg_vout"])})
	}
	if regs[point] {
		return true
	}
	// The initial and continued 0x0c seal spends bind target registration
	// independently of JSON disclosure.
	nr := Obj(docPayload(Obj(bundle["origin"]))["name_recovery"])
	seal := Obj(nr["recovery_seal"])
	current := originPoint(seal)
	policy := originScriptHex(seal["script_policy"])
	for n := 0; n < 256 && current.Tx != ""; n++ {
		id := Str(originOutput(chain, current)["spent_by_txid"])
		tx := Obj(txs[id])
		if !activeRecord(chain, tx) || Int(tx["confirmed_height"]) > h {
			break
		}
		f, c := txFrame(tx)
		if c != "" || f["action"] != "0x0c" || !originSpends(tx, current) {
			break
		}
		add(bindingPoint{Str(f["reg_txid"]), Int(f["reg_vout"])})
		current = bindingPoint{}
		for k, raw := range Obj(tx["outputs"]) {
			if Obj(raw)["script_pubkey_hex"] == policy {
				v, e := strconv.ParseInt(k, 10, 64)
				if e == nil {
					current = bindingPoint{id, v}
				}
			}
		}
	}
	if regs[point] {
		return true
	}
	lines := originLines(chain)
	for p := range regs {
		var prev M
		for _, x := range lines[p].updates() {
			u := Obj(x)
			if Int(u["confirmed_height"]) > h {
				break
			}
			if originAuthor(u, prev) {
				f, c := nameFrame(chain, u)
				if c == "" && f["action"] == "0x13" && (bindingPoint{Str(f["b2_reg_txid"]), Int(f["b2_reg_vout"])}) == point {
					return true
				}
			}
			prev = u
		}
	}
	return false
}
func verifyLiveSet(in M, mods []string, root string, j *FencedJournal, kind, name string, proof, manifest M) (M, Result) {
	return verifyLiveSetContext(in, mods, root, j, kind, name, proof, manifest, false, false)
}
func verifyLiveSetContext(in M, mods []string, root string, j *FencedJournal, kind, name string, proof, manifest M, standalone, foreignAuth bool, authenticate ...func(M) string) (M, Result) {
	types := map[string]string{"auth": "auth", "devices": "device", "certs": "cert", "members": "member"}
	bad := map[string]string{"auth": "AUTH_KEY_UNPINNED", "devices": "DEVICE_UNAUTHORIZED", "certs": "MANIFEST_MISMATCH", "members": "MANIFEST_MISMATCH"}[kind]
	if bad == "" {
		return nil, refused("WIRE_MEMBER")
	}
	if standalone {
		bad = "MANIFEST_MISMATCH"
	}
	mismatch := "MANIFEST_MISMATCH"
	if foreignAuth {
		mismatch = "AUTH_KEY_UNPINNED"
	}
	i := maps.Clone(in)
	i["name"] = name
	if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	// Entry-authorized callers must authenticate the enrolled signer and
	// presence before the universal origin gate. Standalone lookups retain
	// their read-only origin check before evaluating the disclosed proof.
	if len(authenticate) == 0 {
		if r := originGate(i, name, kind == "certs", mods, root, nil); r.Verdict != "ADMIT" {
			return nil, r
		}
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
	if pin == nil {
		return nil, refused(bad)
	}
	if head["set_kind"] != kind || head["owner"] != name || head["network"] != manifest["network"] || entry["owner"] != name || entry["network"] != head["network"] || pin["sha256"] != contentID(head) || Int(pin["seq"]) != Int(head["seq"]) || branch["root"] != rootHash || branch["leaf_digest"] != hex.EncodeToString(leaf) {
		return nil, refused(mismatch)
	}
	depth := map[string]int{"auth": 16, "devices": 16, "certs": 20, "members": 34}[kind]
	if !VerifySetInclusion(leaf, Arr(branch["steps"]), depth, strictHex(rootHash, 32)) {
		return nil, refused(mismatch)
	}
	if !foreignAuth && !disjointSetEntry(kind, entry, value, last, manifest) {
		return nil, refused("NAME_VALUE_INVALID")
	}
	if len(authenticate) != 0 {
		if c := authenticate[0](entry); c != "" {
			return nil, refused(c)
		}
	}
	// Foreign challenge and upgrade bind the disclosed key before either
	// the identity disjointness check or the universal origin gate.
	deferDisjoint := foreignAuth && in["challenge"] != nil
	if foreignAuth && !deferDisjoint && !disjointSetEntry(kind, entry, value, last, manifest) {
		return nil, refused("NAME_VALUE_INVALID")
	}
	// A proof that fails its set membership or caller-key binding cannot
	// authorize a durable origin or seal closure.
	if r := originGate(i, name, kind == "certs", mods, root, j); r.Verdict != "ADMIT" {
		return nil, r
	}
	if deferDisjoint && !disjointSetEntry(kind, entry, value, last, manifest) {
		return nil, refused("NAME_VALUE_INVALID")
	}
	if seal := Obj(entry["seal"]); seal != nil {
		sub := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
		if j != nil && j.Closure("SEAL_SPENT", sub) != nil {
			return nil, refused("SEAL_SPENT")
		}
		i["seal"] = seal
		c := sealCode(i, false)
		if c == "SEAL_SPENT" && j != nil {
			body := M{"subject": sub, "cause": c, "observed_at": Obj(in["chain"])["now"], "observed_height": Obj(in["chain"])["tip_height"]}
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
func disjointSetEntry(kind string, entry, value, last, manifest M) bool {
	if (kind == "auth" || kind == "devices") && defaultString(entry["alg"], "bip340") == "bip340" {
		key := Str(entry["key"])
		if nostrKeySet(value)[key] || Obj(manifest["service"])["receipt_key"] == key {
			return false
		}
		var owner []string
		ownerKeys(last["owner_policy"], &owner)
		for _, k := range owner {
			if k == key || len(k) == 66 && k[2:] == key {
				return false
			}
		}
		for _, role := range []string{"cred", "grant", "notary", "release"} {
			v := Obj(value["link"])[role]
			if v == key || Obj(v)["p"] == roleID(key) {
				return false
			}
			for _, v := range Arr(Obj(Obj(manifest["role_policies"])[role])["pks"]) {
				if v == key {
					return false
				}
			}
		}
	}
	return true
}

func identityRun(runner string, in M, mods []string, root string) (result Result) {
	if runner == "statement" || runner == "owner_command" {
		return identityEnvelope(runner, in, mods, root, nil)
	}
	var j *FencedJournal
	var code string
	if seed := Obj(in["journal"]); seed != nil {
		j, code = JournalFromSeed(seed, journalRunnerScope(in), root, mods...)
		if code != "" {
			return refused(code)
		}
	}
	after := observeJournal(j, in)
	defer func() { result = after(result) }()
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
		var authenticate []func(M) string
		if runner == "member_entry_proof" {
			pin := Obj(in["member_pin"])
			authenticate = append(authenticate, func(entry M) string {
				if pin["name"] != entry["name"] || !samePoint(Obj(pin["registration"]), Obj(entry["registration"])) || !equalSPK(pin["owner_policy"], entry["owner_policy"]) {
					return "MANIFEST_MISMATCH"
				}
				return ""
			})
		}
		entry, r := verifyLiveSetContext(pre, mods, root, j, kind, name, proof, manifest, true, false, authenticate...)
		if r.Verdict != "ADMIT" {
			return r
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

func verifyIdentityEnvelope(runner string, in M, mods []string, root string, j *FencedJournal, record bool) (result Result) {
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
	if in["is_foreign_service"] == true && command {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if !scoped(p, scope) {
		return refused("CHAIN_MISMATCH")
	}
	if command && (in["expected_target_executor"] == nil || p["target_executor"] != in["expected_target_executor"]) {
		return refused("DEVICE_UNAUTHORIZED")
	}
	ch := Obj(in["chain"])
	if c := ObserveChain(ch, in); c != "" {
		return refused(c)
	}
	if j == nil && Obj(in["journal"]) != nil {
		var c string
		j, c = JournalFromSeed(Obj(in["journal"]), scope, root, mods...)
		if c != "" {
			return refused(c)
		}
	}
	after := observeJournal(j, in)
	defer func() { result = after(result) }()
	if j != nil {
		if c := j.Check(scope); c != "" {
			return refused(c)
		}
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
	if opts.ExpectedHosts == nil {
		opts.ExpectedHosts = stringsIn(Obj(in["executor_cfg"])["expected_hosts"])
	}
	device := command || in["device_proof"] != nil
	if command {
		if j == nil {
			return refused("JOURNAL_LOST")
		}
		if j.BeforeRecoveryTime(Int(p["iat"])) || j.Nonce("owner-command", Str(p["nonce"])) != nil {
			return refused("INVOKE_REPLAY")
		}
		if Int(p["iat"]) > now || Int(p["exp"]) <= now {
			return refused("INVOKE_TIME_INVALID")
		}
		if pin == nil {
			return refused("NAME_OWNER_MISMATCH")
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
	if localOnly {
		host := defaultString(in["local_host_id"], defaultString(in["expected_host_id"], Str(Obj(in["executor_cfg"])["host_id"])))
		if host == "" || Obj(p["subject"])["host_id"] != host {
			return refused("DEVICE_UNAUTHORIZED")
		}
	}
	if !command && in["device_proof"] != nil && in["expected_policy"] != nil {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if device && (strings.HasPrefix(kind, "root-") || strings.HasPrefix(kind, "migration-") || env["guardian_approvals"] != nil || p["guardian_context"] != nil) {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if !device && in["expected_policy"] == nil && signer["alg"] != nil && signer["alg"] != "bip340" {
		return refused("DEVICE_UNAUTHORIZED")
	}
	if !command && strings.HasPrefix(Str(signer["alg"]), "fido2-") && (opts.ExpectedRP == "" || opts.ExpectedRP != Str(signer["rp_id"])) {
		return refused("WIRE_SIGNATURE")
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
	if command && (Int(signer["m"]) != 1 || len(Arr(signer["pks"])) != 1) {
		return refused("DEVICE_UNAUTHORIZED")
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
	if !hasApprovals && !device && in["expected_policy"] == nil {
		// Explicitly pinned callers authenticate before the universal origin gate.
		if r := originGate(i, owner, false, mods, root, nil); r.Verdict != "ADMIT" {
			return r
		}
	}
	verifiedClass := "role"
	if hasApprovals {
		// Guardian slot-bound signatures never satisfy an explicit single
		// signer policy. Check that authority before evaluating its quorum.
		if in["expected_policy"] != nil {
			return refused("WIRE_SIGNATURE")
		}
		// Validate the slot-bound authority using a private witness first. A
		// request with a valid signature from an ineligible guardian cannot
		// commit origin or guardian-slot closures during roster reconstruction.
		if j != nil {
			preview, code := j.commandPreview(scope)
			if code != "" {
				return refused(code)
			}
			if r := guardianStatement(i, env, owner, pin, mods, root, preview); r.Verdict != "ADMIT" {
				return r
			}
		}
		if r := guardianStatement(i, env, owner, pin, mods, root, j); r.Verdict != "ADMIT" {
			return r
		}
	} else if device {
		verifiedClass = "device"
		if !command && in["expected_policy"] != nil && !sameDoc(signer, in["expected_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		if in["owner_manifest"] == nil && in["manifests"] == nil && Obj(ch["manifests"]) == nil {
			return refused("MANIFEST_UNAVAILABLE")
		}
		authenticate := func(entry M) string {
			level := int64(1)
			if command {
				level = Int(p["level"])
			} else if kind == "config-section" {
				level = 2
			}
			if Int(entry["ceiling"]) < level || level == 2 && entry["presence"] == "none" {
				return "DEVICE_UNAUTHORIZED"
			}
			opts.ExpectedPolicy = expectedSigner(defaultString(entry["alg"], "bip340"), Str(entry["key"]), Str(entry["rp_id"]))
			opts.Presence = Str(entry["presence"])
			if !sameDoc(signer, opts.ExpectedPolicy) {
				return "DEVICE_UNAUTHORIZED"
			}
			return CryptoEnvelope(env, opts)
		}
		if _, r := verifyLiveSetContext(i, mods, root, j, "devices", owner, Obj(in["device_proof"]), Obj(in["owner_manifest"]), false, false, authenticate); r.Verdict != "ADMIT" {
			return r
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
		} else if expected := Obj(in["expected_policy"]); expected != nil {
			// An explicit BIP-340 algorithm names the same threshold policy as its wire shorthand.
			expected = maps.Clone(expected)
			if expected["alg"] == "bip340" {
				delete(expected, "alg")
			}
			if !sameDoc(signer, expected) {
				if (kind != "root-rotate" && kind != "root-cancel") || expected["alg"] != nil {
					return refused("WIRE_SIGNATURE")
				}
				// Check with a private snapshot until the candidate successor authenticates.
				preview := j
				if j != nil {
					var c string
					preview, c = j.commandPreview(scope)
					if c != "" {
						return refused(c)
					}
				}
				_, c := scanAuthorityHistory(ch, i, i, pin, expected, "grant", Int(ch["tip_height"]), preview, root, false)
				if c != "CRED_ISSUER_CLOSED" {
					if c == "" {
						c = "WIRE_SIGNATURE"
					}
					return refused(c)
				}
				i["check_role"], i["presented_role_policy"] = "grant", signer
				if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
					return r
				}
			}
			opts.ExpectedPolicy = signer
		} else {
			i["check_role"], i["presented_role_policy"] = "grant", signer
			if r, _ := ResolveName(i, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
			opts.ExpectedPolicy = signer
		}
	}
	if !hasApprovals && !device {
		if code := CryptoEnvelope(env, opts); code != "" {
			return refused(code)
		}
		if !strings.HasPrefix(kind, "migration-") {
			if r := originGate(i, owner, false, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
			if signer["alg"] == nil {
				if _, c := scanAuthorityHistory(ch, i, i, pin, signer, "grant", Int(ch["tip_height"]), j, root, false); c != "" {
					return refused(c)
				}
			}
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
			paired := Obj(in["paired_statement"])
			if paired == nil {
				return refused("MANIFEST_UNAVAILABLE")
			}
			a := Obj(p["arguments"])
			sp := docPayload(paired)
			if !sameDoc(sp["issuer"], pin) {
				return refused("NAME_OWNER_MISMATCH")
			}
			// Select the required statement variant before reading its host binding.
			if sp["statement_kind"] != "config-section" {
				return refused("MANIFEST_MISMATCH")
			}
			if Obj(sp["subject"])["host_id"] != p["target_executor"] {
				return refused("DEVICE_UNAUTHORIZED")
			}
			if contentID(sp) != a["statement_id"] || sp["body_sha256"] != a["config_sha256"] {
				return refused("MANIFEST_MISMATCH")
			}
			if raw, ok := in["expected_config_bytes"].(string); ok && lHex(compactHash([]byte(raw))) != a["config_sha256"] {
				return refused("MANIFEST_MISMATCH")
			}
			i["statement"] = paired
			i["local_host_id"] = p["target_executor"]
			delete(i, "device_proof")
			if proof := in["paired_statement_device_proof"]; proof != nil {
				i["device_proof"] = proof
			}
			if r := identityEnvelope("statement", i, mods, root, j); r.Verdict != "ADMIT" {
				return r
			}
		}
		if j.Nonce("owner-command", Str(p["nonce"])) != nil {
			return refused("INVOKE_REPLAY")
		}
		if p["command"] == "session-terminate" {
			sid := Str(Obj(p["arguments"])["session_id"])
			j.mu.Lock()
			_, session := j.sessionEntry(sid)
			old := journalClone(session)
			j.mu.Unlock()
			if old == nil || old["closed"] == true || old["op"] == "close" {
				return refused("SESSION_INVALID")
			}
			close := M{"request_id": contentID(p), "session_id": sid, "grant_id": old["grant_id"], "slot_binding": old["slot_binding"], "op": "close", "expires_at": p["exp"], "recorded_at": now, "nonce": p["nonce"]}
			if c := j.AppendSessionState(scope, close, old, root, Int(p["iat"])); c != "" {
				return refused(c)
			}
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
	if kind == "root-cancel" {
		sub := Obj(p["subject"])
		ov := Obj(in["pending_override"])
		start := lNum(ov["started_height"])
		state, hasState := ov["state"]
		if ov == nil || start < 0 || start > Int(ch["tip_height"]) || hasState && state != "pending" || sub["override_id"] != ov["override_id"] || sub["host_id"] != ov["host_id"] || ov["effective_height"] != nil && lNum(ov["effective_height"]) != start+1008 {
			return refused("MANIFEST_MISMATCH")
		}
		if Int(ch["tip_height"]) >= start+1008 {
			return refused("INVOKE_TIME_INVALID")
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
		body["signer_class"] = verifiedClass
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

func guardianStatement(i, env M, owner string, pin M, mods []string, root string, j *FencedJournal) Result {
	p := docPayload(env)
	ch := Obj(i["chain"])
	ctx := Obj(p["guardian_context"])
	if p["statement_kind"] != "identity-link" || ctx["ward_name"] != owner {
		return refused("ORIGIN_UNVERIFIED")
	}
	bundle := Obj(Obj(i["origin_bundles_by_oid"])[Str(ctx["origin_id"])])
	if bundle == nil {
		bundle = Obj(i["origin_bundle"])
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

	c := &contractCheck{in: i, chain: ch, scope: journalRunnerScope(i), journal: j, root: root, modules: mods, height: Int(ch["tip_height"]), clock: Int(ch["now"])}
	roster, code := loadRoster(c, bundle)
	if code != "" {
		return refused(code)
	}
	return roster.approvals(env, owner)
}
