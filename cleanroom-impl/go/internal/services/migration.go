package services

import (
	"encoding/hex"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/identity"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

const smi = "SERVICE_MIGRATION_INVALID"

var Debug = func(string, ...any) {}

// MigReq is one verify_migration call (SPEC-07 §2).
type MigReq struct {
	Id             *identity.Env // chain, journal, modules, manifests, origin bundles, operator depth
	Migration      map[string]any
	ExportBundle   any
	HolderAssent   map[string]any // top-level input (falls back to export_bundle.holder_assent)
	DestAccept     map[string]any // top-level input (falls back to export_bundle.dest_accept_stmt)
	LocalExecutor  map[string]any // local_executor_pin (NamePin)
	Mode           string         // "stage" | "activate"
}

// Execution-credential export blocklist (SPEC-07 §2.1).
var (
	forbiddenMedia = map[string]bool{"application/x-pem-file": true, "application/pkcs8": true, "application/x-pkcs12": true,
		"application/x-x509-key": true, "application/vnd.seallink.secret": true}
	forbiddenPrefixes = []string{".seallink/", "seallink-secrets/", "secrets/", "keys/"}
	forbiddenExts     = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"}
)

// ExportItemForbidden reports whether a MigrationInventory item carries an execution credential.
func ExportItemForbidden(path, media string) bool {
	if forbiddenMedia[strings.ToLower(media)] {
		return true
	}
	p := strings.ToLower(path)
	for _, pre := range forbiddenPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, ext := range forbiddenExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return true
		}
	}
	return false
}

func samePin(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	return names.SamePolicy(map[string]any{"name": a["name"], "registration": a["registration"], "owner_policy": a["owner_policy"]},
		map[string]any{"name": b["name"], "registration": b["registration"], "owner_policy": b["owner_policy"]})
}

// VerifyMigration implements verify_migration: `stage` (zero journal writes) and `activate`
// (four mandatory proofs + one durable `migration-applied` entry).
func VerifyMigration(r *MigReq) string {
	e := r.Id
	if !e.Modules[ModMigration] {
		return "ACTION_UNSUPPORTED"
	}
	mode := r.Mode
	if mode == "" {
		mode = "activate"
	}
	if mode != "stage" && mode != "activate" {
		return smi
	}
	mp := chain.Mp(r.Migration, "payload")
	dest := chain.Mp(mp, "dest_executor")
	// local_executor_pin FIRST (mandatory on activate, checked when supplied on stage)
	if r.LocalExecutor == nil {
		if mode == "activate" {
			return "GRANT_EXECUTOR_MISMATCH"
		}
	} else if !samePin(r.LocalExecutor, dest) {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	v := e.V
	if v == nil {
		return smi
	}
	w := wire.VerifyObject(r.Migration, &wire.Options{Modules: e.Modules, ExpectedType: "seallink-migration/1"})
	if w.Code != "" {
		return w.Code
	}
	mp = w.Payload
	if c := v.CheckObservation(e.Obs); c != "" {
		return c
	}
	if chain.S(mp, "network") != v.Network() || chain.S(mp, "genesis") != v.Genesis() {
		return "CHAIN_MISMATCH"
	}
	if c := e.Journal.CheckContinuity(); c != "" {
		return c
	}
	eb, ok := r.ExportBundle.(map[string]any)
	if !ok || !schema.Valid("schemas/invocation.schema.json#/$defs/MigrationExportBundle", eb) {
		return smi
	}
	// source executor: confirmed manifest service.receipt_key signs the migration manifest
	src := chain.Mp(mp, "source_executor")
	sres, code := names.Resolve(v, chain.S(src, "name"), e.NameOptsFor(chain.Mp(src, "registration"), chain.Mp(src, "owner_policy")))
	if code != "" {
		return code
	}
	sman, code := sres.Manifest(v, e.Manifests, e.ManifestHeads)
	if code != "" {
		return code
	}
	rk := chain.S(chain.Mp(sman, "service"), "receipt_key")
	if rk == "" {
		return smi
	}
	if !names.SamePolicy(chain.Mp(chain.Mp(r.Migration, "signatures"), "policy"), names.SingleKeyPolicy(rk)) {
		return "WIRE_SIGNATURE"
	}
	// canonical MigrationInventory: allowlist, binding and exact inventory_sha256
	inv := chain.Mp(eb, "inventory")
	for _, it := range chain.A(inv, "items") {
		im, _ := it.(map[string]any)
		if ExportItemForbidden(chain.S(im, "path"), chain.S(im, "media_type")) {
			return smi
		}
	}
	if chain.S(inv, "migration_id") != chain.S(mp, "migration_id") || chain.S(inv, "holder_name") != chain.S(chain.Mp(mp, "holder"), "name") ||
		chain.S(inv, "service_type") != chain.S(mp, "service_type") {
		return smi
	}
	if hex.EncodeToString(hashes.SHA256(jcs.MustCanonical(inv))) != chain.S(mp, "inventory_sha256") {
		return smi
	}
	jp, _ := chain.I(mp, "journal_pos")
	ep, _ := chain.I(eb, "source_journal_pos")
	if jp != ep || chain.S(eb, "source_journal_commitment") != chain.S(mp, "journal_commitment") {
		return smi
	}
	if mode == "stage" {
		return ""
	}
	return r.activate(mp, eb)
}

// activate checks the four normative activation proofs (SPEC-07 §2.2 step 4).
func (r *MigReq) activate(mp, eb map[string]any) string {
	e := r.Id
	v := e.V
	holder := chain.Mp(mp, "holder")
	src := chain.Mp(mp, "source_executor")
	dest := chain.Mp(mp, "dest_executor")
	migID := chain.S(mp, "migration_id")
	// (a) signed migration-fence + confirmed on-chain predecessor closure
	fs := chain.Mp(eb, "fencing_statement")
	if fs == nil {
		return smi
	}
	if c := e.VerifyStatement(&identity.StatementReq{Statement: fs}); c != "" {
		Debug("fence stmt %s", c)
		return smi
	}
	fp := chain.Mp(fs, "payload")
	sub := chain.Mp(fp, "subject")
	sp, _ := chain.I(sub, "source_journal_pos")
	ep, _ := chain.I(eb, "source_journal_pos")
	if chain.S(fp, "statement_kind") != "migration-fence" || !samePin(chain.Mp(fp, "issuer"), src) ||
		chain.S(sub, "migration_id") != migID || !samePin(chain.Mp(sub, "holder"), holder) || !samePin(chain.Mp(sub, "dest_executor"), dest) ||
		sp != ep || chain.S(sub, "source_journal_commitment") != chain.S(eb, "source_journal_commitment") ||
		chain.S(sub, "inventory_sha256") != chain.S(mp, "inventory_sha256") {
		return smi
	}
	for _, x := range chain.A(sub, "predecessor_grant_seals") {
		if !r.confirmedSpent(x.(map[string]any)) {
			return smi
		}
	}
	// (b) holder assent & exact origin binding
	assent := r.HolderAssent
	if assent == nil {
		assent = chain.Mp(eb, "holder_assent")
	}
	if assent == nil {
		return smi
	}
	hres, code := e.ResolveFor(chain.S(holder, "name"), chain.Mp(holder, "registration"), chain.Mp(holder, "owner_policy"))
	if code != "" {
		return code
	}
	if c := r.holderAssent(assent, hres, holder); c != "" {
		return c
	}
	// (c) holder's confirmed manifest pins dest_executor for service_type
	hman, code := hres.Manifest(v, e.Manifests, e.ManifestHeads)
	if code != "" {
		return code
	}
	bound := false
	for _, x := range chain.A(hman, "providers") {
		pm, _ := x.(map[string]any)
		if chain.S(pm, "service_type") == chain.S(mp, "service_type") && samePin(chain.Mp(pm, "provider"), dest) {
			bound = true
		}
	}
	if !bound {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	// (d) destination migration-accept statement & migration_id uniqueness
	da := r.DestAccept
	if da == nil {
		da = chain.Mp(eb, "dest_accept_stmt")
	}
	if da == nil {
		return smi
	}
	if c := e.VerifyStatement(&identity.StatementReq{Statement: da}); c != "" {
		Debug("accept stmt %s", c)
		return smi
	}
	dp := chain.Mp(da, "payload")
	ds := chain.Mp(dp, "subject")
	if chain.S(dp, "statement_kind") != "migration-accept" || !samePin(chain.Mp(dp, "issuer"), dest) || !samePin(chain.Mp(dp, "issuer"), r.LocalExecutor) ||
		chain.S(ds, "migration_id") != migID || !samePin(chain.Mp(ds, "holder"), holder) || !samePin(chain.Mp(ds, "source_executor"), src) ||
		chain.S(ds, "inventory_sha256") != chain.S(mp, "inventory_sha256") {
		return smi
	}
	for _, m := range e.Journal.Migrations {
		if chain.S(m, "migration_id") == migID {
			return smi
		}
	}
	_, code = e.Journal.Append("migration-applied", map[string]any{
		"migration_id":     migID,
		"holder_name":      chain.S(holder, "name"),
		"source_name":      chain.S(src, "name"),
		"inventory_sha256": chain.S(mp, "inventory_sha256"),
		"recorded_at":      names.JSONNum(v.Now()),
	})
	return code
}

// confirmedSpent: a predecessor grant seal must compile, match its confirmed creation output
// and be spent by a confirmed transaction at depth >= operator_min_depth.
func (r *MigReq) confirmedSpent(seal map[string]any) bool {
	v := r.Id.V
	pol, _ := seal["script_policy"].(map[string]any)
	spk, _, err := ledger.CompilePolicy(pol)
	if err != nil {
		return false
	}
	txid := chain.S(seal, "txid")
	vout, _ := chain.I(seal, "vout")
	if _, ok := v.Confirmed(txid); !ok {
		return false
	}
	got, ok := v.OutputScript(txid, vout)
	if !ok || hex.EncodeToString(got) != hex.EncodeToString(spk) {
		return false
	}
	sp, spent := v.SpendOf(txid, vout)
	if !spent || !sp.Known || !sp.Confirmed {
		return false
	}
	d := r.Id.OperatorMinDepth
	if d < 1 {
		d = 1
	}
	return v.Depth(sp.Height) >= d
}

// holderAssent verifies the holder's seallink-assent/1 over the migration and the holder's
// exact origin binding (ward: custody_change guardian quorum).
func (r *MigReq) holderAssent(assent map[string]any, hres *names.Resolution, holder map[string]any) string {
	e := r.Id
	v := e.V
	w := wire.VerifyObject(assent, &wire.Options{Modules: e.Modules, ExpectedType: "seallink-assent/1"})
	if w.Code != "" {
		return smi
	}
	ap := w.Payload
	iat, _ := chain.I(ap, "issued_at")
	exp, _ := chain.I(ap, "expires_at")
	now := v.Now()
	if chain.S(ap, "network") != v.Network() || chain.S(ap, "genesis") != v.Genesis() ||
		chain.S(ap, "target_type") != "seallink-migration/1" || chain.S(ap, "target_id") != hex.EncodeToString(wire.ObjectID(r.Migration)) ||
		chain.S(ap, "party_name") != chain.S(holder, "name") || !(iat <= now && now < exp) {
		return smi
	}
	o := e.GateOpts(false)
	oid := origin.DetectOrigin(v, hres)
	bundle := o.Bundle
	if bundle == nil && oid != "" {
		bundle, _ = o.BundlesByOID[oid].(map[string]any)
	}
	if oid == "" {
		if bundle != nil {
			if c := bindsPin(v, bundle, o, chain.S(holder, "name"), chain.Mp(holder, "registration")); c != "" {
				return c
			}
		}
		if _, ward := assent["guardian_approvals"]; ward {
			return smi
		}
		pol, code := hres.RolePolicy("grant", chain.Mp(chain.Mp(assent, "signatures"), "policy"), nil)
		if code != "" || !names.SamePolicy(pol, chain.Mp(chain.Mp(assent, "signatures"), "policy")) {
			return smi
		}
		return ""
	}
	if bundle == nil {
		return "ORIGIN_UNVERIFIED"
	}
	ctx, code := origin.Run(v, bundle, o)
	if code != "" {
		return code
	}
	if ctx.OID != oid {
		return "ORIGIN_UNVERIFIED"
	}
	ab := ctx.ActiveBinding
	if chain.S(ab, "name") != chain.S(holder, "name") || !names.SamePolicy(chain.Mp(ab, "registration"), chain.Mp(holder, "registration")) ||
		(ctx.St != nil && ctx.St.EffectiveOwnerPolicy != nil && !names.SamePolicy(ctx.St.EffectiveOwnerPolicy, chain.Mp(holder, "owner_policy"))) {
		return "ORIGIN_BINDING_INVALID"
	}
	if ctx.St != nil && ctx.St.Ward {
		if c := ctx.VerifyApprovals(assent, origin.ApprovalOpts{EventClass: "custody_change"}); c != "" {
			return c
		}
		return ""
	}
	if _, ward := assent["guardian_approvals"]; ward {
		return smi
	}
	pol, code := hres.RolePolicy("grant", chain.Mp(chain.Mp(assent, "signatures"), "policy"), nil)
	if code != "" || !names.SamePolicy(pol, chain.Mp(chain.Mp(assent, "signatures"), "policy")) {
		return smi
	}
	return ""
}
