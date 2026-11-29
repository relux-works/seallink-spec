//! Replaceable services and exclusive cut-over: `seallink-migration/1` (SPEC-07 §2,
//! `SL-SERV-002`, `SL-SERV-003`; optional module `service-migration`).
//!
//! Entry point: [`verify_migration`]. `mode = "stage"` performs zero journal writes;
//! `mode = "activate"` appends exactly ONE `migration-applied` entry after all four activation
//! proofs (a)–(d) of SPEC-07 §2.2 step 4 pass.

use crate::chain::{self, Chain};
use crate::guardian::{self, Eval};
use crate::hash::{hex, object_id, sha256, signing_digest, unhex};
use crate::identity::{self, StatementReq};
use crate::issuer;
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::names::{self, ResolveOpts, Resolved};
use crate::origin::{self, OriginOpts};
use crate::script;
use crate::sets::{bound_origin_id, Present};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, verify_sigset, SigCtx, WireCfg};

/// Fail-closed code for every activation / staging defect without a more specific code.
const SMI: Code = "SERVICE_MIGRATION_INVALID";

/// SPEC-05 §2 assent lifetime ceiling (`expires_at - issued_at <= 259200`).
const MAX_ASSENT_TTL: u64 = 259_200;

/// SPEC-07 §2.1 class 3: forbidden execution-credential media types.
pub const FORBIDDEN_MEDIA_TYPES: [&str; 5] = [
    "application/x-pem-file",
    "application/pkcs8",
    "application/x-pkcs12",
    "application/x-x509-key",
    "application/vnd.seallink.secret",
];
/// SPEC-07 §2.1 class 3: reserved secret path prefixes.
pub const RESERVED_PATH_PREFIXES: [&str; 4] = [".seallink/", "seallink-secrets/", "secrets/", "keys/"];
/// SPEC-07 §2.1 class 3: secret key-file extensions.
pub const SECRET_EXTENSIONS: [&str; 9] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"];

pub struct MigrationReq<'a> {
    pub migration: &'a Value,
    pub export_bundle: &'a Value,
    /// `"stage"` | `"activate"` (RUNNERS.md §2 default: `"activate"`).
    pub mode: &'a str,
    pub local_executor_pin: Option<&'a Value>,
    pub holder_assent: Option<&'a Value>,
    pub dest_accept_stmt: Option<&'a Value>,
}

fn wire_typed(cfg: &VCfg, obj: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, obj).map(|_| ())
}

fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => jcs(x) == jcs(y),
        _ => false,
    }
}

fn one_of_one(key: &str) -> Value {
    let mut m = Map::new();
    m.insert("m".into(), Value::Int(1));
    m.insert("pks".into(), Value::Arr(vec![Value::s(key)]));
    Value::Obj(m)
}

/// An export item is an execution credential (SPEC-07 §2.1 class 3) and MUST be refused.
pub fn forbidden_export_item(path: &str, media_type: &str) -> bool {
    let mt = media_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if FORBIDDEN_MEDIA_TYPES.contains(&mt.as_str()) {
        return true;
    }
    let mut p = path.to_ascii_lowercase();
    loop {
        if let Some(rest) = p.strip_prefix("./") {
            p = rest.to_string();
        } else if let Some(rest) = p.strip_prefix('/') {
            p = rest.to_string();
        } else {
            break;
        }
    }
    RESERVED_PATH_PREFIXES.iter().any(|pre| p.starts_with(pre)) || SECRET_EXTENSIONS.iter().any(|ext| p.ends_with(ext))
}

/// Resolve a pinned service executor and return its confirmed manifest `service.receipt_key`.
/// Name / manifest failures keep their own codes; a manifest without a receipt key is not a
/// migration counterparty.
fn executor_receipt_key(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    pin: &Value,
    p: &Present,
) -> Result<String, Code> {
    let opts = ResolveOpts {
        expected_registration: pin.get("registration"),
        expected_owner_policy: pin.get("owner_policy"),
        ..ResolveOpts::live()
    };
    let r = names::resolve_name(cfg, c, pin.str_at("name").unwrap_or(""), &opts)?;
    let man = names::resolve_manifest(cfg, c, &r, p.manifests, None, journal.as_deref_mut())?;
    man.path_str("service.receipt_key").map(|k| k.to_string()).ok_or(SMI)
}

/// Canonical `MigrationInventory`: allowlist, binding to the signed migration and exact
/// `SHA256(canonical_JCS(inventory)) == migration.inventory_sha256`.
fn check_inventory(payload: &Value, bundle: &Value) -> Result<(), Code> {
    let inv = bundle.get("inventory").ok_or(SMI)?;
    for it in inv.arr_at("items").ok_or(SMI)? {
        if forbidden_export_item(it.str_at("path").unwrap_or(""), it.str_at("media_type").unwrap_or("")) {
            return Err(SMI);
        }
    }
    if inv.str_at("migration_id") != payload.str_at("migration_id")
        || inv.str_at("holder_name") != payload.path_str("holder.name")
        || inv.str_at("service_type") != payload.str_at("service_type")
    {
        return Err(SMI);
    }
    if Some(hex(&sha256(&jcs(inv))).as_str()) != payload.str_at("inventory_sha256") {
        return Err(SMI);
    }
    Ok(())
}

/// A predecessor grant seal is confirmed spent on the active chain at `>= operator_min_depth`
/// and its on-chain output equals `compile(seal.script_policy)`.
fn predecessor_confirmed_spent(cfg: &VCfg, c: &Value, seal: &Value) -> bool {
    let ch = Chain::new(c);
    let comp = match script::compile_policy(seal.get("script_policy").unwrap_or(&Value::Null)) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let (txid, vout) = match (seal.str_at("txid"), seal.u64_at("vout")) {
        (Some(t), Some(v)) => (t, v),
        _ => return false,
    };
    if ch.confirmed_height(txid).is_none() {
        return false;
    }
    let spk = match ch.output(txid, vout).and_then(|o| o.str_at("script_pubkey_hex")).and_then(unhex) {
        Some(s) => s,
        None => return false,
    };
    if script::trailing_spk(&spk) != comp.script_pubkey {
        return false;
    }
    let need = cfg.operator_min_depth.max(1);
    ch.spenders(txid, vout)
        .iter()
        .any(|(id, _)| ch.confirmed_height(id).map(|h| ch.depth_of(h) >= need).unwrap_or(false))
}

/// Proof (a), second half: the source-signed `migration-fence` statement and the confirmed
/// on-chain closure of every `predecessor_grant_seals[]` entry.
fn check_fence(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    payload: &Value,
    bundle: &Value,
    source_key: &str,
    p: &Present,
) -> Result<(), Code> {
    let fence = bundle.get("fencing_statement").ok_or(SMI)?;
    let fp = fence.get("payload").ok_or(SMI)?;
    if fp.str_at("statement_kind") != Some("migration-fence") || !same(fp.get("issuer"), payload.get("source_executor")) {
        return Err(SMI);
    }
    let signer = one_of_one(source_key);
    let req = StatementReq {
        statement: fence,
        device_proof: None,
        owner_manifest: None,
        expected_policy: None,
        is_foreign_service: false,
        private_body: None,
        receipt_signer: Some(&signer),
    };
    identity::verify_statement(cfg, c, journal, &req, p).map_err(|_| SMI)?;
    let s = fp.get("subject").ok_or(SMI)?;
    let coords_ok = s.u64_at("source_journal_pos") == payload.u64_at("journal_pos")
        && s.u64_at("source_journal_pos") == bundle.u64_at("source_journal_pos")
        && s.str_at("source_journal_commitment") == payload.str_at("journal_commitment")
        && s.str_at("source_journal_commitment") == bundle.str_at("source_journal_commitment")
        && s.u64_at("source_journal_pos").is_some()
        && s.str_at("source_journal_commitment").is_some();
    if s.str_at("migration_id") != payload.str_at("migration_id")
        || !same(s.get("holder"), payload.get("holder"))
        || !same(s.get("dest_executor"), payload.get("dest_executor"))
        || s.str_at("inventory_sha256") != payload.str_at("inventory_sha256")
        || !coords_ok
    {
        return Err(SMI);
    }
    for seal in s.arr_at("predecessor_grant_seals").ok_or(SMI)? {
        if !predecessor_confirmed_spent(cfg, c, seal) {
            return Err(SMI);
        }
    }
    Ok(())
}

fn bundle_origin_id(b: &Value) -> Option<String> {
    b.get("origin").map(|o| hex(&object_id(o)))
}

/// Proof (b): holder assent (`target_type = "seallink-migration/1"`) and exact origin binding.
/// Returns the resolved holder for proof (c).
fn check_holder_assent(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    migration: &Value,
    assent: Option<&Value>,
    p: &Present,
) -> Result<Resolved, Code> {
    let payload = migration.get("payload").ok_or(SMI)?;
    let holder = payload.get("holder").ok_or(SMI)?;
    let hname = holder.str_at("name").unwrap_or("");
    let assent = assent.ok_or(SMI)?;
    wire_typed(cfg, assent, "seallink-assent/1").map_err(|_| SMI)?;
    let ap = assent.get("payload").ok_or(SMI)?;
    if ap.str_at("network") != Some(cfg.pinned_network.as_str())
        || ap.str_at("genesis") != Some(cfg.pinned_genesis.as_str())
        || ap.str_at("target_type") != Some("seallink-migration/1")
        || ap.str_at("target_id") != Some(hex(&object_id(migration)).as_str())
        || ap.str_at("party_name") != Some(hname)
    {
        return Err(SMI);
    }
    let now = chain::decision_now(c);
    let (iat, exp) = (ap.u64_at("issued_at").unwrap_or(0), ap.u64_at("expires_at").unwrap_or(0));
    if !(iat <= now && now < exp) || exp - iat > MAX_ASSENT_TTL {
        return Err(SMI);
    }
    // holder identity: exact NamePin, writer-verified history
    let opts = ResolveOpts {
        expected_registration: holder.get("registration"),
        expected_owner_policy: holder.get("owner_policy"),
        rebind_resolved: p.origin_bundle.is_some() || p.origin_bundles_by_oid.is_some(),
        ..ResolveOpts::live()
    };
    let r = names::resolve_name(cfg, c, hname, &opts)?;
    // origin: history-/binding-based detection, plus any presented bundle MUST bind this holder
    let oid = bound_origin_id(c, &r);
    if let (Some(o), Some(j)) = (&oid, journal.as_deref()) {
        if j.id_closure("origin", o).map(|cl| cl.cause == "SUBJECT_ENDED").unwrap_or(false) {
            return Err("SUBJECT_ENDED");
        }
    }
    let bundle = match &oid {
        Some(o) => {
            let direct = p.origin_bundle.filter(|b| bundle_origin_id(b).as_deref() == Some(o.as_str()));
            Some(direct.or(p.origin_bundles_by_oid.and_then(|m| m.get(o))).ok_or("ORIGIN_UNVERIFIED")?)
        }
        None => p.origin_bundle,
    };
    let mut ward = None;
    if let Some(b) = bundle {
        let view = origin::verify_origin_and_status(cfg, c, b, journal.as_deref_mut(), &OriginOpts::default())?;
        if let Some(o) = &oid {
            if &view.origin_id != o {
                return Err("ORIGIN_UNVERIFIED");
            }
        }
        // exact canonical NamePin equality between effective_binding and migration.holder
        if view.name != r.name || view.registration != (r.reg_txid.clone(), r.reg_vout) || jcs(&view.owner_policy) != jcs(r.owner_policy()) {
            return Err("ORIGIN_BINDING_INVALID");
        }
        if view.capacity == "ward" {
            ward = Some(view);
        }
    }
    if let Some(view) = ward {
        // ward holder: custody_change quorum of guardian approvals, never a self-signed assent
        if !ap.has("guardian_context") || !assent.has("guardian_approvals") {
            return Err("WARD_AUTONOMOUS_FORBIDDEN");
        }
        guardian::verify_guardian_approvals(cfg, c, journal, &view, assent, hname, Eval::Tip, None)?;
        return Ok(r);
    }
    if ap.has("guardian_context") || assent.has("guardian_approvals") {
        return Err(SMI);
    }
    // autonomous holder: assent signed under the confirmed `link.grant` role policy
    let ss = assent.get("signatures").ok_or(SMI)?;
    let pol = ss.get("policy").ok_or(SMI)?;
    let role_policy = names::resolve_role_policy(cfg, &r, "grant", Some(pol), None, None).map_err(|_| SMI)?;
    if let Some(hc) = issuer::compromise_cutoff(cfg, &r, "grant", &role_policy) {
        if r.tip >= hc {
            return Err("CRED_ISSUER_CLOSED");
        }
    }
    if jcs(pol) != jcs(&role_policy) {
        return Err(SMI);
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    if !verify_sigset(ss, &signing_digest(ap), &sctx) {
        return Err(SMI);
    }
    Ok(r)
}

/// Proof (d), first half: `dest_executor`-signed `migration-accept` statement.
fn check_dest_accept(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    payload: &Value,
    stmt: Option<&Value>,
    p: &Present,
) -> Result<(), Code> {
    let stmt = stmt.ok_or(SMI)?;
    let sp = stmt.get("payload").ok_or(SMI)?;
    let dest = payload.get("dest_executor").ok_or(SMI)?;
    if sp.str_at("statement_kind") != Some("migration-accept") || !same(sp.get("issuer"), Some(dest)) {
        return Err(SMI);
    }
    let s = sp.get("subject").ok_or(SMI)?;
    if s.str_at("migration_id") != payload.str_at("migration_id")
        || !same(s.get("holder"), payload.get("holder"))
        || !same(s.get("source_executor"), payload.get("source_executor"))
        || s.str_at("inventory_sha256") != payload.str_at("inventory_sha256")
    {
        return Err(SMI);
    }
    let dest_key = executor_receipt_key(cfg, c, journal, dest, p)?;
    let signer = one_of_one(&dest_key);
    let req = StatementReq {
        statement: stmt,
        device_proof: None,
        owner_manifest: None,
        expected_policy: None,
        is_foreign_service: false,
        private_body: None,
        receipt_signer: Some(&signer),
    };
    identity::verify_statement(cfg, c, journal, &req, p).map_err(|_| SMI)
}

/// `verify_migration` (SPEC-07 §2.2). `chain` and `journal` are the verifier's live `ChainView`
/// and `FencedJournal`.
pub fn verify_migration(
    cfg: &VCfg,
    chain_view: Option<&Value>,
    journal: &mut Option<&mut Journal>,
    req: &MigrationReq,
    p: &Present,
) -> Result<(), Code> {
    // SPEC-01 §7 wire pipeline incl. Step 7b module gate (ACTION_UNSUPPORTED, zero writes)
    wire_typed(cfg, req.migration, "seallink-migration/1")?;
    let payload = req.migration.get("payload").ok_or("WIRE_MEMBER")?;
    let activate = match req.mode {
        "stage" => false,
        "activate" => true,
        _ => return Err(SMI),
    };
    // local executor pin: checked FIRST in activate (mandatory), and whenever supplied in stage
    match req.local_executor_pin {
        None if activate => return Err("GRANT_EXECUTOR_MISMATCH"),
        Some(pin) if !same(Some(pin), payload.get("dest_executor")) => return Err("GRANT_EXECUTOR_MISMATCH"),
        _ => {}
    }
    let c = chain_view.ok_or(SMI)?;
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    if let Some(j) = journal.as_deref() {
        j.check_partition(cfg)?;
        j.check_continuity()?;
    }
    if payload.str_at("network") != Some(cfg.pinned_network.as_str()) || payload.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    // closed MigrationExportBundle carrier
    wire::verify_fragment(cfg.reg, "schemas/invocation.schema.json#/$defs/MigrationExportBundle", req.export_bundle).map_err(|_| SMI)?;
    // source signature against the confirmed manifest `service.receipt_key`
    let source = payload.get("source_executor").ok_or("WIRE_MEMBER")?;
    let source_key = executor_receipt_key(cfg, c, journal, source, p)?;
    let ss = req.migration.get("signatures").ok_or("WIRE_SIGNATURE")?;
    if !same(ss.get("policy"), Some(&one_of_one(&source_key))) {
        return Err("WIRE_SIGNATURE");
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: false,
    };
    if !verify_sigset(ss, &signing_digest(payload), &sctx) {
        return Err("WIRE_SIGNATURE");
    }
    // canonical inventory allowlist + inventory_sha256 (zero execution secrets)
    check_inventory(payload, req.export_bundle)?;
    if !activate {
        // stage: zero journal writes, zero effects on imported state
        return Ok(());
    }
    // (a) signed migration-fence + confirmed on-chain predecessor closure
    check_fence(cfg, c, journal, payload, req.export_bundle, &source_key, p)?;
    // The closed MigrationExportBundle schema also admits `holder_assent` / `dest_accept_stmt`
    // members; an explicitly supplied proof takes precedence over a bundle-carried one.
    let holder_assent = req.holder_assent.or_else(|| req.export_bundle.opt("holder_assent"));
    let dest_accept = req.dest_accept_stmt.or_else(|| req.export_bundle.opt("dest_accept_stmt"));
    // (b) holder assent & exact origin binding
    let holder = check_holder_assent(cfg, c, journal, req.migration, holder_assent, p)?;
    // (c) confirmed provider pin for (service_type, dest_executor)
    let man = names::resolve_manifest(cfg, c, &holder, p.manifests, None, journal.as_deref_mut())?;
    let pinned = man
        .arr_at("providers")
        .map(|ps| {
            ps.iter()
                .any(|e| e.str_at("service_type") == payload.str_at("service_type") && same(e.get("provider"), payload.get("dest_executor")))
        })
        .unwrap_or(false);
    if !pinned {
        return Err("SERVICE_PROVIDER_UNBOUND");
    }
    // (d) destination acceptance statement & migration_id uniqueness
    check_dest_accept(cfg, c, journal, payload, dest_accept, p)?;
    let mid = payload.str_at("migration_id").ok_or(SMI)?;
    let j = journal.as_deref_mut().ok_or("JOURNAL_LOST")?;
    if j.migrations.contains(mid) {
        return Err(SMI);
    }
    let mut body = Map::new();
    body.insert("migration_id".into(), Value::s(mid));
    body.insert("holder_name".into(), Value::s(&holder.name));
    body.insert("source_name".into(), Value::s(source.str_at("name").unwrap_or("")));
    body.insert("inventory_sha256".into(), Value::s(payload.str_at("inventory_sha256").unwrap_or("")));
    body.insert("recorded_at".into(), Value::Int(chain::decision_now(c)));
    j.append(cfg, "migration-applied", Value::Obj(body))
}
