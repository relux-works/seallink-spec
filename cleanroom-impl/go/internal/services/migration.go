package services

import (
	"encoding/hex"
	"path"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
	"strings"
)

func portable(item M) bool {
	name := strings.ToLower(s(item["path"]))
	media := strings.ToLower(strings.TrimSpace(strings.Split(s(item["media_type"]), ";")[0]))
	// Treat paths as relative inventory identifiers, never executable filesystem commands.
	if strings.Contains(name, "\\") || strings.HasPrefix(name, "/") || path.Clean(name) != name {
		return false
	}
	for _, prefix := range []string{".seallink/", "seallink-secrets/", "secrets/", "keys/"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"} {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	switch media {
	case "application/x-pem-file", "application/pkcs8", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret":
		return false
	}
	return true
}
func txout(o any, v uint64) M {
	if ar := a(o); v < uint64(len(ar)) {
		return m(ar[v])
	}
	for k, z := range m(o) {
		if n(k) == v {
			return m(z)
		}
	}
	return nil
}
func (v verifier) confirmedSpend(seal M) bool {
	id := s(seal["txid"])
	tx, ok := domain.Confirmed(v.ch, id)
	if !ok {
		return false
	}
	idx := n(seal["vout"])
	out := txout(tx["outputs"], idx)
	script, _, e := ledger.Compile(m(seal["script_policy"]))
	if e != nil || out["script_pubkey_hex"] != hex.EncodeToString(script) {
		return false
	}
	min := max(uint64(1), n(v.cfg["operator_min_depth"]), n(v.i["operator_min_depth"]))
	for tid := range m(v.ch["txs"]) {
		t, ok := domain.Confirmed(v.ch, tid)
		if !ok || n(v.ch["tip_height"])-n(t["confirmed_height"])+1 < min {
			continue
		}
		for _, iv := range a(t["inputs"]) {
			in := m(iv)
			if in["prev_txid"] == id && n(in["prev_vout"]) == idx {
				return true
			}
		}
	}
	return false
}
func (v verifier) migration() protocol.Observation {
	const bad = "SERVICE_MIGRATION_INVALID"
	i := v.i
	o := m(i["migration"])
	p := m(o["payload"])
	mode := s(i["mode"])
	if mode == "" {
		mode = "activate"
	}
	if mode != "stage" && mode != "activate" {
		return obs(bad)
	}
	dst, src, holder := m(p["dest_executor"]), m(p["source_executor"]), m(p["holder"])
	if mode == "activate" || i["local_executor_pin"] != nil {
		if dst == nil || !equal(i["local_executor_pin"], dst) {
			return obs("GRANT_EXECUTOR_MISMATCH")
		}
	}
	if c := v.wire(o, "seallink-migration/1", nil); c != "" {
		return obs(c)
	}
	export := m(i["export_bundle"])
	if wire.ValidateSchema(v.root, "schemas/invocation.schema.json#/$defs/MigrationExportBundle", export) != nil {
		return obs(bad)
	}
	inventory := m(export["inventory"])
	if hash(inventory) != p["inventory_sha256"] || inventory["migration_id"] != p["migration_id"] || inventory["holder_name"] != holder["name"] || inventory["service_type"] != p["service_type"] || export["source_journal_pos"] != p["journal_pos"] || export["source_journal_commitment"] != p["journal_commitment"] {
		return obs(bad)
	}
	for _, item := range a(inventory["items"]) {
		if !portable(m(item)) {
			return obs(bad)
		}
	}
	_, source, c := v.resolve(src, true, false)
	if c != "" {
		return obs(c)
	}
	service := m(source["service"])
	if service["service_type"] != p["service_type"] || service["receipt_key"] == nil {
		return obs(bad)
	}
	sourcePolicy := keyPolicy(service["receipt_key"])
	if c = v.wire(o, "seallink-migration/1", sourcePolicy); c != "" {
		return obs(c)
	}
	if mode == "stage" {
		return obs("")
	}
	fence := m(export["fencing_statement"])
	fp := m(fence["payload"])
	fields := m(fp["subject"])
	if fence == nil || fp["statement_kind"] != "migration-fence" || !equal(fp["issuer"], src) || !equal(fields["holder"], holder) || !equal(fields["dest_executor"], dst) || fields["migration_id"] != p["migration_id"] || fields["inventory_sha256"] != p["inventory_sha256"] || fields["source_journal_pos"] != p["journal_pos"] || fields["source_journal_commitment"] != p["journal_commitment"] {
		return obs(bad)
	}
	if c = v.wire(fence, "seallink-statement/1", sourcePolicy); c != "" {
		return obs(c)
	}
	if !v.fresh(fp, "not_before", "not_after") {
		return obs(bad)
	}
	for _, x := range a(fields["predecessor_grant_seals"]) {
		if !v.confirmedSpend(m(x)) {
			return obs(bad)
		}
	}
	assent := m(i["holder_assent"])
	ap := m(assent["payload"])
	if ap["target_type"] != "seallink-migration/1" || ap["target_id"] != hash(p) || ap["party_name"] != holder["name"] || !v.fresh(ap, "issued_at", "expires_at") {
		return obs(bad)
	}
	if c = v.wire(assent, "seallink-assent/1", nil); c != "" {
		return obs(c)
	}
	_, hm, c := v.resolve(holder, true, ap["guardian_context"] == nil)
	if c != "" {
		return obs(c)
	}
	if ap["guardian_context"] != nil {
		return protocol.Missing("migration holder assent needs a resolved active custody-change guardian quorum")
	}
	if c = domain.Issuer(v.root, v.ch, holder, assent, "grant", -1, copyM(v.i, v.cfg)); c != "" {
		return obs(c)
	}
	bound := false
	for _, x := range a(hm["providers"]) {
		prov := m(x)
		if prov["service_type"] == p["service_type"] && equal(prov["provider"], dst) {
			bound = true
		}
	}
	if !bound {
		return obs("SERVICE_PROVIDER_UNBOUND")
	}
	accept := m(i["dest_accept_stmt"])
	ac := m(accept["payload"])
	sub := m(ac["subject"])
	if ac["statement_kind"] != "migration-accept" || !equal(ac["issuer"], dst) || !equal(sub["holder"], holder) || !equal(sub["source_executor"], src) || sub["migration_id"] != p["migration_id"] || sub["inventory_sha256"] != p["inventory_sha256"] || !v.fresh(ac, "not_before", "not_after") {
		return obs(bad)
	}
	if c = v.callCode("statement", M{"statement": accept}); c != "" {
		return obs(c)
	}
	j, e := v.open()
	if e != nil {
		return obs(e.Error())
	}
	before := j.Snapshot()
	if member(before["migrations_applied"], s(p["migration_id"])) {
		return obs(bad)
	}
	if e = j.Append("migration-applied", M{"migration_id": p["migration_id"], "holder_name": holder["name"], "source_name": src["name"], "inventory_sha256": p["inventory_sha256"], "recorded_at": v.ch["now"]}); e != nil {
		return obs(e.Error())
	}
	return change(j, before, nil)
}
func (v verifier) fresh(p M, begin, end string) bool {
	return p[begin] != nil && p[end] != nil && n(p[begin]) <= v.now() && v.now() < n(p[end])
}
