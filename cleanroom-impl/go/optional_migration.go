package main

import (
	"fmt"
	"strings"
)

const optBadMigration = "SERVICE_MIGRATION_INVALID"

func optResolve(i, pin optMap) (optMap, string) {
	a := optCopy(i)
	a["name"] = pin["name"]
	a["expected_owner_policy"] = pin["owner_policy"]
	a["expected_registration"] = pin["registration"]
	return coreName(a)
}
func optManifest(i, pin, val optMap) (optMap, string) {
	return coreManifest(i, val, optString(pin["name"]), optObj(pin["registration"]), optObj(pin["owner_policy"]))
}
func optKeyPolicy(v any) optMap { return optMap{"m": optNum(1), "pks": []any{v}} }
func optSigned(doc optMap, policy optMap) bool {
	p := optObj(doc["payload"])
	s := optObj(doc["signatures"])
	if p == nil || policy == nil || !optEqual(s["policy"], policy) {
		return false
	}
	return cryptoVerifySet(wireTag(optString(p["type"]), wireJCS(p)), s, "", nil) == ""
}
func optWindow(now int64, p optMap, begin, end string) bool {
	return optInt(p[begin]) <= now && now < optInt(p[end])
}
func optMigrationStmt(i, doc, pin, policy optMap, kind string, now int64) bool {
	p := optObj(doc["payload"])
	return p["type"] == "seallink-statement/1" && p["statement_kind"] == kind && optEqual(p["issuer"], pin) && optNet(i, p) && optWire(i, doc) == "" && optWindow(now, p, "not_before", "not_after") && optSigned(doc, policy)
}
func optForbiddenExport(item optMap) bool {
	path := optString(item["path"])
	media := optString(item["media_type"])
	switch media {
	case "application/x-pem-file", "application/pkcs8", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret":
		return true
	}
	for _, prefix := range []string{".seallink/", "seallink-secrets/", "secrets/", "keys/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}
func optSpent(i, seal optMap) bool {
	chain := optObj(i["chain"])
	txs := optObj(chain["txs"])
	tx := optObj(txs[optString(seal["txid"])])
	o := optObj(optObj(tx["outputs"])[fmt.Sprint(seal["vout"])])
	spender := optObj(txs[optString(o["spent_by_txid"])])
	spk, _, code := ledgerCompile(optObj(seal["script_policy"]))
	depth := optInt(i["operator_min_depth"])
	if depth < 1 {
		depth = 1
	}
	tip := optInt(chain["tip_height"])
	spent := optInt(spender["confirmed_height"])
	if code != "" || o["script_pubkey_hex"] != optEnc(spk) || optInt(tx["confirmed_height"]) < 0 || spent < 0 || tip-spent+1 < depth {
		return false
	}
	for _, v := range optList(spender["inputs"]) {
		in := optObj(v)
		if in["prev_txid"] == seal["txid"] && optEqual(in["prev_vout"], seal["vout"]) {
			return true
		}
	}
	return false
}
func optMigration(i optMap) string {
	env := optObj(i["migration"])
	p := optObj(env["payload"])
	if s := optWire(i, env); s != "" {
		return s
	}
	mode := i["mode"]
	if mode == nil {
		mode = "activate"
	}
	if mode != "activate" && mode != "stage" {
		return optBadMigration
	}
	dst := optObj(p["dest_executor"])
	src := optObj(p["source_executor"])
	holder := optObj(p["holder"])
	if (mode == "activate" || i["local_executor_pin"] != nil) && !optEqual(i["local_executor_pin"], dst) {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	if i["chain"] == nil {
		return optBadMigration
	}
	if !optNet(i, p) {
		return "CHAIN_MISMATCH"
	}
	if s := coreObserve(i); s != "" {
		return s
	}
	j := optObj(i["journal"])
	if j != nil {
		if s := continuity(j); s != "" {
			return s
		}
	}
	bundle := optObj(i["export_bundle"])
	if !schemaValid("schemas/invocation.schema.json#/$defs/MigrationExportBundle", bundle) {
		return optBadMigration
	}
	srcVal, s := optResolve(i, src)
	if s != "" {
		return s
	}
	sm, s := optManifest(i, src, srcVal)
	if s != "" {
		return s
	}
	key := optObj(sm["service"])["receipt_key"]
	if key == nil {
		return optBadMigration
	}
	if !optSigned(env, optKeyPolicy(key)) {
		return "WIRE_SIGNATURE"
	}
	inv := optObj(bundle["inventory"])
	if inv["migration_id"] != p["migration_id"] || inv["holder_name"] != holder["name"] || inv["service_type"] != p["service_type"] || optHash(inv) != p["inventory_sha256"] || !optEqual(bundle["source_journal_pos"], p["journal_pos"]) || bundle["source_journal_commitment"] != p["journal_commitment"] {
		return optBadMigration
	}
	for _, v := range optList(inv["items"]) {
		if optForbiddenExport(optObj(v)) {
			return optBadMigration
		}
	}
	if mode == "stage" {
		return "ADMIT"
	}
	now := optInt(optObj(i["chain"])["now"])
	f := optObj(bundle["fencing_statement"])
	if !optMigrationStmt(i, f, src, optKeyPolicy(key), "migration-fence", now) {
		return optBadMigration
	}
	sub := optObj(optObj(f["payload"])["subject"])
	for _, k := range []string{"migration_id", "holder", "dest_executor", "inventory_sha256"} {
		if !optEqual(sub[k], p[k]) {
			return optBadMigration
		}
	}
	for _, k := range []string{"source_journal_pos", "source_journal_commitment"} {
		if !optEqual(sub[k], bundle[k]) {
			return optBadMigration
		}
	}
	for _, v := range optList(sub["predecessor_grant_seals"]) {
		if !optSpent(i, optObj(v)) {
			return optBadMigration
		}
	}
	val, s := optResolve(i, holder)
	if s != "" {
		return s
	}
	if s := optOriginGuard(i, holder, val); s != "" {
		return s
	}
	assent := optObj(i["holder_assent"])
	if assent == nil {
		assent = optObj(bundle["holder_assent"])
	}
	a := optObj(assent["payload"])
	if a["target_type"] != p["type"] || a["target_id"] != optHash(p) || a["party_name"] != holder["name"] || !optNet(i, a) || !optWindow(now, a, "issued_at", "expires_at") || optWire(i, assent) != "" {
		return optBadMigration
	}
	role := optObj(val["link"])["grant"]
	if role == nil || coreRoleHash(role) != optHash(optObj(assent["signatures"])["policy"]) || !optSigned(assent, optObj(optObj(assent["signatures"])["policy"])) {
		return optBadMigration
	}
	hm, s := optManifest(i, holder, val)
	if s != "" {
		return s
	}
	found := false
	for _, v := range optList(hm["providers"]) {
		pr := optObj(v)
		if pr["service_type"] == p["service_type"] && optEqual(pr["provider"], dst) {
			found = true
		}
	}
	if !found {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	accept := optObj(i["dest_accept_stmt"])
	if accept == nil {
		accept = optObj(bundle["dest_accept_stmt"])
	}
	if accept == nil {
		return optBadMigration
	}
	dv, s := optResolve(i, dst)
	if s != "" {
		return s
	}
	dm, s := optManifest(i, dst, dv)
	if s != "" {
		return s
	}
	dk := optObj(dm["service"])["receipt_key"]
	if dk == nil || !optMigrationStmt(i, accept, dst, optKeyPolicy(dk), "migration-accept", now) {
		return optBadMigration
	}
	as := optObj(optObj(accept["payload"])["subject"])
	for _, k := range []string{"migration_id", "holder", "source_executor", "inventory_sha256"} {
		if !optEqual(as[k], p[k]) {
			return optBadMigration
		}
	}
	if j == nil {
		return optBadMigration
	}
	for _, v := range optList(j["migrations_applied"]) {
		if v == p["migration_id"] {
			return optBadMigration
		}
	}
	body := optMap{"migration_id": p["migration_id"], "holder_name": holder["name"], "source_name": src["name"], "inventory_sha256": p["inventory_sha256"], "recorded_at": optNum(now)}
	if s := optAppend(i, j, "migration-applied", body); s != "" {
		return s
	}
	j["migrations_applied"] = append(optList(j["migrations_applied"]), p["migration_id"])
	return "ADMIT"
}
func optOriginGuard(i, pin, val optMap) string {
	oid := optObj(val["link"])["origin"]
	bundle := optObj(i["origin_bundle"])
	if bundle == nil && oid != nil {
		bundle = optObj(optObj(i["origin_bundles_by_oid"])[optString(oid)])
	}
	if bundle == nil {
		if oid != nil {
			return "ORIGIN_UNVERIFIED"
		}
		return ""
	}
	if optHash(wirePayload(optObj(bundle["origin"]))) != oid {
		return "ORIGIN_BINDING_INVALID"
	}
	// Origin status and the exact effective binding must be evaluated together.
	return "UNIMPLEMENTED"
}
func optAppend(i, j optMap, kind string, body optMap) string {
	if s := continuity(j); s != "" {
		return s
	}
	id := optString(j["journal_id"])
	pos := num(j["pos"])
	head := optString(j["commitment"])
	if head == "" {
		head = genesisCommit(id)
	}
	entry := jEntry(id, pos+1, head, kind, body)
	if s := optWire(i, entry); s != "" {
		return s
	}
	witness := auditWitness{id: id, token: 1, pos: num(j["witness_pos"]), head: optString(j["witness_commitment"])}
	if witness.head == "" && witness.pos == 0 {
		witness.head = genesisCommit(id)
	}
	newHead := nextCommit(head, entry)
	if s := witness.advance(id, 1, pos, head, newHead); s != "" {
		return s
	}
	j["entries"] = append(optList(j["entries"]), entry)
	j["pos"] = jNumber(pos + 1)
	j["prev_commitment"] = head
	j["commitment"] = newHead
	j["witness_pos"] = jNumber(witness.pos)
	j["witness_commitment"] = witness.head
	return ""
}
