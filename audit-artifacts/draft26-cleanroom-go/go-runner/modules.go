package seallink

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"path"
	"reflect"
	"slices"
	"strings"
	"unicode"
)

const badMigration = "SERVICE_MIGRATION_INVALID"
const policyDenied = "FEDERATION_POLICY_DENIED"

func moduleWire(v any, typ string, modules []string, root string) string {
	b, e := Canonical(v)
	if e != nil {
		return "WIRE_NUMBER"
	}
	return ValidateWire(root, b, typ, modules)
}
func moduleInputs(in M) M {
	copy := M{}
	for k, v := range in {
		copy[k] = v
	}
	return copy
}

type moduleView struct {
	observe       func(Result) Result
	inputs, chain M
	modules       []string
	root          string
	journal       *FencedJournal
	scope         ChainScope
}

func (v *moduleView) journalCheck() string {
	scope := journalRunnerScope(v.inputs)
	if v.journal != nil {
		return v.journal.Check(scope)
	}
	j, r := JournalFromSeed(Obj(v.inputs["journal"]), scope, v.root, v.modules...)
	if r != "" {
		return r
	}
	v.scope = scope
	v.journal = j
	v.observe = observeJournal(j, v.inputs)
	return j.Check(scope)
}
func (v *moduleView) participant(pin M, manifest, principal, allowWard bool) (M, M, Result) {
	in := moduleInputs(v.inputs)
	name := Str(pin["name"])
	in["name"] = name
	in["expected_owner_policy"] = pin["owner_policy"]
	in["expected_registration"] = pin["registration"]
	in["check_manifest"] = manifest
	in["record_head"] = false
	if !principal {
		in = actorOriginOptions(in)
	}
	bundle := Obj(in["origin_bundle"])
	if bundle == nil {
		for _, k := range orderedKeys(Obj(in["origin_bundles_by_oid"])) {
			b := Obj(Obj(in["origin_bundles_by_oid"])[k])
			if bundleReferences(v.chain, b, originPoint(pin["registration"]), Int(v.chain["tip_height"])) {
				if bundle != nil || k != contentID(docPayload(Obj(b["origin"]))) {
					return nil, nil, refused("ORIGIN_UNVERIFIED")
				}
				bundle = b
			}
		}
	}
	if r := resolvePresentedBinding(in, pin, bundle, v.modules, v.root, v.journal); r.Verdict != "ADMIT" {
		return nil, nil, r
	}
	hist := Obj(Obj(v.chain["names"])[name])
	if !samePoint(Obj(hist["registration"]), Obj(pin["registration"])) {
		return nil, nil, refused("NAME_OWNER_MISMATCH")
	}
	var last M
	var prev *historyEntry
	for _, x := range Arr(hist["updates"]) {
		u := Obj(x)
		if Int(u["confirmed_height"]) > Int(v.chain["tip_height"]) {
			break
		}
		e, r := readHistoryEntry(name, u, prev, false, v.root)
		if r != "" {
			return nil, nil, refused(r)
		}
		prev = &e
		last = e.value
	}
	if r := originGate(in, name, allowWard, v.modules, v.root, v.journal); r.Verdict != "ADMIT" {
		return nil, nil, r
	}
	var m M
	if manifest {
		ms := Obj(in["manifests"])
		if ms == nil {
			ms = Obj(v.chain["manifests"])
		}
		m = Obj(ms[Str(Obj(last["m"])["h"])])
		if m == nil {
			m = Obj(ms[name])
		}
	}
	return last, m, Result{}
}
func receiptPolicy(manifest M) M {
	key := Str(Obj(manifest["service"])["receipt_key"])
	if key == "" {
		return nil
	}
	return M{"m": 1, "pks": []any{key}}
}
func safeInventoryItem(m M) bool {
	rawPath, mediaType := Str(m["path"]), Str(m["media_type"])
	for _, value := range []string{rawPath, mediaType} {
		for _, r := range value {
			if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || r != ' ' && unicode.Is(unicode.Zs, r) {
				return false
			}
		}
	}
	if strings.Contains(rawPath, ":") {
		return false
	}
	lowerASCII := func(value string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + ('a' - 'A')
			}
			return r
		}, value)
	}
	media, _, _ := strings.Cut(mediaType, ";")
	switch lowerASCII(strings.Trim(media, " \t")) {
	case "application/x-pem-file", "application/pkcs8", "application/pkcs8-encrypted", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret":
		return false
	}
	var parts []string
	normalized := strings.ReplaceAll(strings.Trim(rawPath, " \t"), "\\", "/")
	for _, segment := range strings.Split(normalized, "/") {
		segment = strings.Trim(segment, " \t")
		if segment == "" || segment == "." {
			continue
		}
		if segment == ".." {
			return false
		}
		part := lowerASCII(strings.TrimRight(segment, ". \t"))
		switch part {
		case "", ".seallink", "seallink-secrets", "secrets", "keys", ".ssh", ".gnupg", ".env":
			return false
		}
		if strings.HasPrefix(part, ".env.") {
			return false
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return false
	}
	file := parts[len(parts)-1]
	switch file {
	case ".env", "wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa":
		return false
	}
	if strings.HasPrefix(file, ".env.") || strings.HasSuffix(file, "_sk") {
		return false
	}
	switch path.Ext(file) {
	case ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env", ".pk8", ".ppk":
		return false
	}
	return true
}

// SPEC-07 §2.2 limits the refusal codes that cross the destination
// manifest, fencing-statement, and acceptance-statement boundaries.
func migrationSubresult(r Result) Result {
	if strings.HasPrefix(r.Refusal, "JOURNAL_") || strings.HasPrefix(r.Refusal, "CHAIN_") ||
		r.Refusal == "MANIFEST_ROLLBACK" || r.Refusal == "CRED_ISSUER_CLOSED" || r.Refusal == "SUBJECT_ENDED" {
		return r
	}
	return refused(badMigration)
}

func (v *moduleView) migration() Result {
	in, ch := v.inputs, v.chain
	env := Obj(in["migration"])
	p := Obj(env["payload"])
	if mode, exists := in["mode"]; exists && mode != "stage" && mode != "activate" {
		return refused(badMigration)
	}
	if ch == nil {
		return refused(badMigration)
	}
	stage := in["mode"] == "stage"
	if r := moduleWire(env, "seallink-migration/1", v.modules, v.root); r != "" {
		return refused(r)
	}
	source, dest, holder := Obj(p["source_executor"]), Obj(p["dest_executor"]), Obj(p["holder"])
	if !stage || in["local_executor_pin"] != nil {
		if !reflect.DeepEqual(dest, Obj(in["local_executor_pin"])) {
			return refused("GRANT_EXECUTOR_MISMATCH")
		}
	}
	if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	if r := ObserveChain(ch, in); r != "" {
		return refused(r)
	}
	if r := v.journalCheck(); r != "" {
		return refused(r)
	}
	for {
		workJournal, c := v.journal.sessionPreview(v.scope)
		if c != "" {
			return refused(c)
		}
		base := workJournal.Coordinate()
		work := *v
		work.journal = workJournal
		authenticated := false
		result := work.verifyMigration(env, source, dest, holder, stage, &authenticated)
		if stage || !authenticated {
			return result
		}
		retry, code := v.journal.commitSessionPreview(base, workJournal, result, v.root)
		if code != "" {
			return refused(code)
		}
		if !retry {
			return result
		}
	}
}

func (v *moduleView) verifyMigration(env, source, dest, holder M, stage bool, authenticated *bool) Result {
	in, ch, p := v.inputs, v.chain, Obj(env["payload"])
	export := Obj(in["export_bundle"])
	if ValidateSchema(v.root, "schemas/invocation.schema.json#/$defs/MigrationExportBundle", export) != "" {
		return refused(badMigration)
	}
	sourceInput := moduleInputs(in)
	preview := v.journal
	check := *v
	sourceValue, sm, r := check.participant(source, true, false, false)
	if r.Verdict != "" {
		return r
	}
	sp := receiptPolicy(sm)
	if sp == nil {
		return refused(badMigration)
	}
	if c := CryptoEnvelope(env, CryptoOptions{ExpectedPolicy: sp}); c != "" {
		return refused(c)
	}

	destValue, _, r := check.participant(dest, false, false, false)
	if r.Verdict != "" {
		return r
	}
	// A single origin bundle may authenticate either service. Once bound to a
	// service, it is no longer a candidate for an independent holder's assent.
	if presented := Obj(in["origin_bundle"]); presented != nil {
		id := objectSHA(docPayload(Obj(presented["origin"])))
		for _, actor := range []struct{ pin, value M }{{source, sourceValue}, {dest, destValue}} {
			if actor.pin["name"] != holder["name"] && Obj(actor.value["link"])["origin"] == id {
				in = actorOriginOptions(in)
				check.inputs = in
				break
			}
		}
	}
	inv := Obj(export["inventory"])
	if inv["migration_id"] != p["migration_id"] || inv["holder_name"] != holder["name"] || inv["service_type"] != p["service_type"] || inv["label"] != p["label"] || objectSHA(inv) != p["inventory_sha256"] || p["journal_pos"] != export["source_journal_pos"] || p["journal_commitment"] != export["source_journal_commitment"] {
		return refused(badMigration)
	}
	for _, x := range Arr(inv["items"]) {
		if !safeInventoryItem(Obj(x)) {
			return refused(badMigration)
		}
	}
	body := M{"migration_id": p["migration_id"], "holder_name": holder["name"], "holder_registration": holder["registration"], "source_name": source["name"], "source_registration": source["registration"], "service_type": p["service_type"], "label": p["label"], "source_journal_pos": export["source_journal_pos"], "inventory_sha256": p["inventory_sha256"], "recorded_at": ch["now"]}
	if stage {
		return Result{Verdict: "ADMIT"}
	}
	now := Int(ch["now"])
	stmt := func(env M, kind string, who, policy M) M {
		q := Obj(env["payload"])
		if policy == nil || q["statement_kind"] != kind || !reflect.DeepEqual(q["issuer"], who) || q["network"] != ch["network"] || q["genesis"] != ch["genesis"] || now < Int(q["not_before"]) || now >= Int(q["not_after"]) || moduleWire(env, "seallink-statement/1", v.modules, v.root) != "" || CryptoEnvelope(env, CryptoOptions{ExpectedPolicy: policy}) != "" {
			return nil
		}
		sub := Obj(q["subject"])
		if !reflect.DeepEqual(sub["holder"], holder) || sub["inventory_sha256"] != p["inventory_sha256"] || sub["migration_id"] != p["migration_id"] {
			return nil
		}
		return sub
	}
	fence := stmt(Obj(export["fencing_statement"]), "migration-fence", source, sp)
	if fence == nil || !reflect.DeepEqual(fence["dest_executor"], dest) || fence["source_journal_pos"] != p["journal_pos"] || fence["source_journal_commitment"] != p["journal_commitment"] {
		return refused(badMigration)
	}
	for _, x := range Arr(fence["predecessor_grant_seals"]) {
		if !migrationPredecessorSpent(in, Obj(x)) {
			return refused(badMigration)
		}
	}
	assent := Obj(in["holder_assent"])
	a := Obj(assent["payload"])
	if a != nil && (a["network"] != p["network"] || a["genesis"] != p["genesis"]) {
		return refused("CHAIN_MISMATCH")
	}
	if moduleWire(assent, "seallink-assent/1", v.modules, v.root) != "" || a["target_type"] != p["type"] || a["target_id"] != objectSHA(p) || a["party_name"] != holder["name"] || a["network"] != p["network"] || a["genesis"] != p["genesis"] || now < Int(a["issued_at"]) || now >= Int(a["expires_at"]) || Int(a["expires_at"])-Int(a["issued_at"]) > 259200 || now-Int(a["issued_at"]) > 259200 {
		return refused(badMigration)
	}
	ward := assent["guardian_approvals"] != nil
	if ward && Obj(a["guardian_context"])["event_class"] != "custody_change" {
		return refused(badMigration)
	}

	destinationReceipt := func() (M, Result) {
		_, manifest, r := check.participant(dest, true, false, false)
		if r.Verdict != "" {
			return nil, migrationSubresult(r)
		}
		accept := stmt(Obj(in["dest_accept_stmt"]), "migration-accept", dest, receiptPolicy(manifest))
		if accept == nil || accept["fencing_statement_id"] != contentID(docPayload(Obj(export["fencing_statement"]))) || !reflect.DeepEqual(accept["source_executor"], source) {
			return nil, refused(badMigration)
		}
		return manifest, admitted()
	}
	if _, _, r := check.participant(holder, false, true, ward); r.Verdict != "" {
		return r
	}
	holderCheck := contractCheck{scope: v.scope, chain: ch, in: in, height: Int(ch["tip_height"]), clock: now, modules: v.modules, root: v.root, journal: preview}
	party := M{"name_pin": holder, "signing_policy": Obj(assent["signatures"])["policy"]}
	if ward {
		party["ward_origin_id"] = Obj(a["guardian_context"])["origin_id"]
	}
	if rr := holderCheck.verifyParty(assent, party, ward); rr.Verdict != "ADMIT" {
		if rr.Refusal == invalidAssent || rr.Refusal == "WIRE_SIGNATURE" {
			return refused(badMigration)
		}
		// A holder signature verified under a compromised role can record
		// its closure only when the destination also signed the same move.
		if rr.Refusal == "CRED_ISSUER_CLOSED" {
			_, approval := destinationReceipt()
			*authenticated = approval.Verdict == "ADMIT"
		}
		return rr
	}
	_, hm, r := check.participant(holder, true, true, ward)
	if r.Verdict != "" {
		return r
	}
	found := false
	for _, x := range Arr(hm["providers"]) {
		m := Obj(x)
		if m["service_type"] == p["service_type"] && m["label"] == p["label"] && reflect.DeepEqual(m["provider"], dest) {
			found = true
		}
	}
	if !found {
		return refused("SERVICE_PROVIDER_UNBOUND")
	}
	dm, r := destinationReceipt()
	if r.Verdict != "ADMIT" {
		return r
	}
	// Authenticate each statement and preflight its journal watermark before
	// writing any migration evidence. Cached statements are idempotent.
	verified := []struct{ env, policy, request, value M }{
		{Obj(export["fencing_statement"]), sp, sourceInput, sourceValue},
		{Obj(in["dest_accept_stmt"]), receiptPolicy(dm), in, destValue},
	}
	for _, item := range verified {
		request := moduleInputs(item.request)
		request["statement"] = item.env
		request["expected_policy"] = item.policy
		if presented := Obj(request["origin_bundle"]); presented != nil && Obj(item.value["link"])["origin"] != contentID(docPayload(Obj(presented["origin"]))) {
			request = actorOriginOptions(request)
		}
		if r := identityEnvelopeCheckOnly("statement", request, v.modules, v.root, preview); r.Verdict != "ADMIT" {
			return migrationSubresult(r)
		}
	}
	*authenticated = true
	j := v.journal
	j.mu.Lock()
	duplicate := j.migrationConflicts(body)
	j.mu.Unlock()
	if duplicate {
		return refused(badMigration)
	}
	for _, actor := range []struct{ pin, manifest M }{{source, sm}, {holder, hm}, {dest, dm}} {
		if r := postAuthManifest(in, Str(actor.pin["name"]), actor.manifest, v.modules, v.root, j); r.Verdict != "ADMIT" {
			return r
		}
	}
	for _, item := range verified {
		if c := j.recordStatementHead(v.scope, statementBody(item.env), v.root); c != "" {
			return refused(c)
		}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.migrationConflicts(body) {
		return refused(badMigration)
	}

	if c := j.appendLocked(v.scope, "migration-applied", body, v.root); c != "" {
		return refused(c)
	}
	return Result{Verdict: "ADMIT"}
}
func (v *moduleView) bearer() Result {
	in := v.inputs
	token := Str(in["token"])
	if len(strictHex(token, 32)) != 32 || Obj(in["executor_cfg"]) == nil || Str(in["action"]) == "" || Str(in["target"]) == "" || Obj(in["arguments"]) == nil {
		return refused("SESSION_INVALID")
	}
	w, e := loadWire(v.root)
	if e != nil {
		return incomplete(e.Error())
	}
	action := sessionAction(w, Obj(in["executor_cfg"]), Str(in["action"]))
	opts := moduleInputs(in)
	opts["risk_class"] = action["risk_class"]
	v.inputs = opts // Nested name and role checks use the matched action's freshness class.
	if c := ObserveChain(v.chain, opts); c != "" {
		return refused(c)
	}
	if c := v.journalCheck(); c != "" {
		return refused(c)
	}
	digest := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(digest[:])
	var session M
	invalidToken := false
	v.journal.mu.Lock()
	for k, record := range v.journal.sessions {
		for _, old := range Arr(record["superseded_token_sha256s"]) {
			if subtle.ConstantTimeCompare([]byte(Str(old)), []byte(key)) == 1 {
				invalidToken = true
			}
		}
		if h, ok := record["token_sha256"].(string); ok {
			k = h
		}
		if subtle.ConstantTimeCompare([]byte(k), []byte(key)) == 1 {
			if session != nil {
				invalidToken = true
			}
			session = journalClone(record)
		}
	}
	v.journal.mu.Unlock()
	if invalidToken || session == nil || session["op"] == "close" || session["closed"] == true || session["state"] == "closed" || session["slot_binding"] != in["slot_binding"] || sessionExpiry(session) <= sessionNow(v.chain) {
		return refused("SESSION_INVALID")
	}
	if r := v.checkSessionSeals(session); r.Verdict != "ADMIT" {
		return r
	}
	env := Obj(in["grant_env"])
	grant := Obj(env["payload"])
	if env == nil || moduleWire(env, "seallink-grant/1", v.modules, v.root) != "" || objectSHA(grant) != session["grant_id"] {
		return refused("SESSION_INVALID")
	}
	if grant["network"] != v.chain["network"] || grant["genesis"] != v.chain["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	h := Int(v.chain["tip_height"])
	if h < Int(grant["not_before_height"]) || h >= Int(grant["not_after_height"]) {
		return refused("SESSION_INVALID")
	}
	if until, ok := grant["not_after_unix"]; ok && Int(v.chain["now"]) >= Int(until) {
		return refused("SESSION_INVALID")
	}
	if grant["contract_id"] != nil && in["contract_env"] == nil {
		return refused("SESSION_INVALID")
	}
	return v.sessionUse(session, env, action)
}
func ModuleRun(runner string, in M, modules []string, root string) (Result, bool) {
	var needed string
	switch runner {
	case "migration":
		needed = "service-migration"
	case "federation":
		needed = "federated-screening"
	case "bearer_session", "session_lifecycle":
		needed = "bearer-sessions"
	default:
		return Result{}, false
	}
	if runner != "session_lifecycle" && !slices.Contains(modules, needed) {
		return refused("ACTION_UNSUPPORTED"), true
	}
	v := moduleView{inputs: in, chain: Obj(in["chain"]), modules: modules, root: root}
	var r Result
	switch runner {
	case "migration":
		r = v.migration()
	case "federation":
		r = v.federation()
	case "bearer_session":
		r = v.bearer()
	default:
		return v.lifecycle(), true
	}
	if v.observe != nil {
		r = v.observe(r)
	}
	if v.journal != nil {
		head := v.journal.Coordinate()
		r.Evidence = M{"journal_commitment": head.Commitment, "journal_pos": head.Pos}
	}
	return r, true
}
