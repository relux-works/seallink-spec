//! Step 8 cross-field invariants, the Step 9a FIDO2 gate and the six Step 9b semantic passes
//! (SPEC-01 §7), each a pure function over the schema-validated document and its
//! [`RefIndex`]. Every pass scans the whole document; the first refusing pass wins.

use crate::algebra::{quota_tuple, Predicate};
use crate::guardian;
use crate::index::{parent, RefIndex};
use crate::locator::check_locator;
use crate::options::WireOptions;
use sl_core::{codes, payload_of, Value, WireError};
use sl_crypto::{KeyKind, PolicyKind, SetOpts};
use std::collections::{BTreeMap, BTreeSet};

fn e(code: &'static str, msg: impl Into<String>) -> WireError {
    WireError::new(code, msg)
}

fn u128_of(v: &Value, k: &str) -> Option<u128> {
    v.str_of(k).and_then(sl_core::parse_uint64_str).map(u128::from)
}

// ---------------------------------------------------------------------------
// Step 7b: optional-module gate
// ---------------------------------------------------------------------------

/// Optional module owning `doc` (object type or discriminated sub-kind), if any
/// (SPEC-01 §7 Step 7b, `CONFORMANCE.md §1.1`).
pub fn owning_module(type_name: &str, doc: &Value) -> Option<String> {
    let p = payload_of(doc);
    let sub = match type_name {
        "seallink-statement/1" => matches!(p.str_of("statement_kind"), Some("migration-accept" | "migration-fence")).then_some("service-migration"),
        "seallink-assent/1" => (p.str_of("target_type") == Some("seallink-migration/1")).then_some("service-migration"),
        "seallink-owner-command/1" => (p.str_of("command") == Some("approve-pii-disclosure")).then_some("federated-screening"),
        _ => None,
    };
    if let Some(m) = sub {
        return Some(m.to_string());
    }
    let ot = sl_core::registry().object_type(type_name)?;
    (ot.module != "core" && !ot.module.is_empty()).then(|| ot.module.clone())
}

/// Step 7b → `ACTION_UNSUPPORTED`.
pub fn module_gate(type_name: &str, doc: &Value, opts: &WireOptions) -> Result<(), WireError> {
    if let Some(m) = owning_module(type_name, doc) {
        if !opts.module_enabled(&m) {
            return Err(e(codes::ACTION_UNSUPPORTED, format!("{type_name} requires disabled optional module {m:?}")));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 8: cross-field structural membership invariants (WIRE_MEMBER)
// ---------------------------------------------------------------------------

/// SPEC-01 §7 Step 8 invariants JSON Schema cannot express.
pub fn cross_field(type_name: &str, doc: &Value) -> Result<(), WireError> {
    let p = payload_of(doc);
    let m = |msg: &str| e(codes::WIRE_MEMBER, msg);
    match type_name {
        "seallink-receipt/1" => {
            if let Some(c) = p.get("refusal_code") {
                let ok = c.as_str().is_some_and(|c| sl_core::registry().is_registered_refusal(c));
                if !ok {
                    return Err(m("receipt refusal_code is not registered in registry/refusal-codes.json"));
                }
            }
        }
        "seallink-contract/1" => {
            let mut seen = BTreeSet::new();
            for party in p.arr_of("parties") {
                if let Some(id) = party.str_of("party_id") {
                    if !seen.insert(id) {
                        return Err(m("contract parties[].party_id must be distinct"));
                    }
                }
            }
        }
        "seallink-notary/1" => {
            if p.str_of("act_kind") == Some("contract-ruling") {
                let t = p.str_of("target_sha256");
                let c = p.get("details").and_then(|d| d.str_of("contract_id"));
                if t.is_none() || t != c {
                    return Err(m("contract-ruling target_sha256 must equal details.contract_id"));
                }
            }
        }
        // SPEC-GAP WIRE-G8: an `uncertain` terminal settlement retains the full reservation
        // (SPEC-06 §2.2 item 4 "MUST NOT refund"), so every line has `released == "0"`.
        "seallink-journal-entry/1" => {
            if p.str_of("kind") == Some("settlement") {
                if let Some(b) = p.get("body").filter(|b| b.str_of("outcome") == Some("uncertain")) {
                    if b.arr_of("settlements").iter().any(|l| l.str_of("released") != Some("0")) {
                        return Err(m("uncertain settlement entry must not release (released != \"0\")"));
                    }
                }
            }
        }
        "seallink-manifest/1" => {
            let mut seen = BTreeSet::new();
            for pr in p.arr_of("providers") {
                let k = (pr.str_of("service_type"), pr.str_of("label"));
                if !seen.insert(k) {
                    return Err(m("manifest providers[] (service_type, label) must be distinct"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 9a: webauthn-fido2 gate
// ---------------------------------------------------------------------------

/// First FIDO2 construct in `doc` outside opaque maps (SPEC-01 §7 Step 9a), as a pointer.
// SPEC-GAP WIRE-G5: opaque user-keyed maps are not scanned for FIDO2 constructs.
pub fn find_fido2_construct(doc: &Value, idx: &RefIndex) -> Option<String> {
    let mut stack: Vec<(&Value, String)> = vec![(doc, String::new())];
    while let Some((v, ptr)) = stack.pop() {
        if idx.is_opaque(&ptr) {
            continue;
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter() {
                    let here = crate::index::join(&ptr, k);
                    if idx.is_opaque(&here) {
                        continue;
                    }
                    let hit = match k.as_str() {
                        "alg" | "auth_alg" => matches!(x.as_str(), Some("fido2-es256" | "fido2-eddsa")),
                        "presence" | "min_presence" => matches!(x.as_str(), Some("up" | "uv")),
                        "authenticator_data_hex" | "client_data_hex" => true,
                        _ => false,
                    };
                    if hit {
                        return Some(here);
                    }
                    stack.push((x, here));
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    stack.push((x, format!("{ptr}/{i}")));
                }
            }
            _ => {}
        }
    }
    None
}

/// Step 9a → `ACTION_UNSUPPORTED`.
pub fn fido2_gate(doc: &Value, idx: &RefIndex, opts: &WireOptions) -> Result<(), WireError> {
    if opts.fido2_enabled() {
        return Ok(());
    }
    match find_fido2_construct(doc, idx) {
        Some(at) => Err(e(codes::ACTION_UNSUPPORTED, format!("FIDO2 construct at {at:?} while webauthn-fido2 is disabled"))),
        None => Ok(()),
    }
}

/// `seallink-invocation/1` profile argument schema (SPEC-06 §4 step 1, `SL-WIRE-010` "plus
/// action profile schemas for `Invocation.arguments`"): `arguments` of a registered action
/// must validate against its `args_schema` (`WIRE_MEMBER`). Unregistered actions are left to
/// the executor (`INVOKE_ACTION_DENIED`).
// SPEC-GAP WIRE-G6: placement after Step 9a.
pub fn invocation_arguments(type_name: &str, doc: &Value) -> Result<(), WireError> {
    if type_name != "seallink-invocation/1" {
        return Ok(());
    }
    let p = payload_of(doc);
    let Some(action) = p.str_of("action").and_then(|a| sl_core::registry().action(a)) else {
        return Ok(());
    };
    let (Some(schema), Some(args)) = (action.str_of("args_schema"), p.get("arguments")) else {
        return Ok(());
    };
    sl_core::schemas().validate(schema, args).map_err(|ve| e(codes::WIRE_MEMBER, format!("arguments vs {schema}: {ve}")))
}

// ---------------------------------------------------------------------------
// Step 9b.1: WIRE_INTEGER
// ---------------------------------------------------------------------------

fn strictly_ascending_u64(a: &[Value]) -> Option<bool> {
    let n: Option<Vec<u64>> = a.iter().map(Value::as_u64).collect();
    let n = n?;
    Some(n.windows(2).all(|w| w[0] < w[1]))
}

/// Step 9b.1 relational integer bounds (`WIRE_INTEGER`).
pub fn integers(type_name: &str, doc: &Value) -> Result<(), WireError> {
    let p = payload_of(doc);
    let wi = |msg: &str| e(codes::WIRE_INTEGER, msg);
    let heights = |o: &Value| (o.u64_of("not_before_height"), o.u64_of("not_after_height"));
    match type_name {
        "seallink-receipt/1" => {
            for s in p.arr_of("settlements") {
                let (r, st, rl) = (u128_of(s, "reserved"), u128_of(s, "settled"), u128_of(s, "released"));
                if let (Some(r), Some(st), Some(rl)) = (r, st, rl) {
                    if r != st + rl {
                        return Err(wi("settlement reserved != settled + released"));
                    }
                }
            }
        }
        "seallink-contract/1" => {
            if let Some(w) = p.get("window") {
                if let (Some(nb), Some(na)) = heights(w) {
                    if na <= nb {
                        return Err(wi("contract window.not_after_height <= not_before_height"));
                    }
                }
            }
            let mci = p.arr_of("machine_clause_indices");
            if strictly_ascending_u64(mci) == Some(false) {
                return Err(wi("machine_clause_indices not strictly ascending"));
            }
            let n = p.arr_of("clause_commitments").len() as u64;
            if mci.iter().filter_map(Value::as_u64).any(|i| i >= n) {
                return Err(wi("machine_clause_indices index >= len(clause_commitments)"));
            }
        }
        "seallink-notary/1" => {
            if p.str_of("act_kind") == Some("contract-ruling") {
                if let Some(d) = p.get("details") {
                    if strictly_ascending_u64(d.arr_of("disclosed_clause_indices")) == Some(false) {
                        return Err(wi("disclosed_clause_indices not strictly ascending"));
                    }
                }
            }
        }
        "seallink-grant/1" => {
            if let (Some(nb), Some(na)) = heights(p) {
                if na <= nb {
                    return Err(wi("grant not_after_height <= not_before_height"));
                }
                if p.get("revocation").and_then(|r| r.str_of("mode")) == Some("window_only") && na - nb > 12 {
                    return Err(wi("window_only grant spans more than 12 blocks"));
                }
            }
        }
        "seallink-credential/1" => {
            if let (Some(nb), Some(na)) = heights(p) {
                if na <= nb {
                    return Err(wi("credential not_after_height <= not_before_height"));
                }
            }
        }
        // SPEC-GAP WIRE-G4: SL-ORIG-016 integer invariants run in Step 9b.1 (schema
        // descriptions of `QuorumMap` / `RationalQuorum`: "Step 9b enforces ... (WIRE_INTEGER)").
        "seallink-origin/1" => {
            if let Some(gp) = p.get("guardian_policy") {
                guardian::check_quorums_and_slots(gp)?;
            }
        }
        "seallink-guardian-roster/1" => guardian::check_quorums_and_slots(p)?,
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 9b.2: WIRE_STRING (LocatorUri)
// ---------------------------------------------------------------------------

/// Step 9b.2: every `LocatorUri` field against `registry/locator-schemes.json`.
pub fn locators(doc: &Value, idx: &RefIndex) -> Result<(), WireError> {
    for ptr in idx.paths("LocatorUri") {
        if let Some(s) = doc.pointer(ptr).and_then(Value::as_str) {
            check_locator(s)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 9b.3: WIRE_KEY
// ---------------------------------------------------------------------------

/// The typed key `$defs` of `schemas/common.schema.json`.
pub const KEY_DEFS: [&str; 5] = ["XOnlyPubkey64", "CompressedPubkey66", "P256Pubkey66", "Ed25519Pubkey64", "X25519Pubkey64"];

/// Step 9b.3: every typed key field at its schema path (skipping opaque maps) → `WIRE_KEY`.
/// Returns every invalid key location (the pass accumulates across the whole document).
pub fn invalid_keys(doc: &Value, idx: &RefIndex) -> Vec<String> {
    let mut bad = Vec::new();
    for def in KEY_DEFS {
        let kind = KeyKind::from_schema_def(def).expect("key def");
        for ptr in idx.paths(def) {
            if idx.is_opaque(ptr) {
                continue;
            }
            if let Some(s) = doc.pointer(ptr).and_then(Value::as_str) {
                if sl_crypto::validate_key_hex(kind, s).is_err() {
                    bad.push(format!("{ptr} ({def})"));
                }
            }
        }
    }
    bad
}

/// Step 9b.3 → `WIRE_KEY`.
pub fn keys(doc: &Value, idx: &RefIndex) -> Result<(), WireError> {
    let bad = invalid_keys(doc, idx);
    if bad.is_empty() {
        Ok(())
    } else {
        Err(e(codes::WIRE_KEY, format!("invalid key(s): {}", bad.join(", "))))
    }
}

// ---------------------------------------------------------------------------
// Step 9b.4: WIRE_SIGNATURE
// ---------------------------------------------------------------------------

fn crypto_err(c: sl_crypto::Code, what: &str) -> WireError {
    let code = match c {
        sl_crypto::Code::WireMember => codes::WIRE_MEMBER,
        sl_crypto::Code::ActionUnsupported => codes::ACTION_UNSUPPORTED,
        sl_crypto::Code::WireKey => codes::WIRE_KEY,
        sl_crypto::Code::WireSignature => codes::WIRE_SIGNATURE,
    };
    e(code, what.to_string())
}

/// Step 9b.4: embedded policy bounds across the document, `guardian_approvals[].slot` order,
/// and (if `opts.verify_signatures`) the root envelope's `signatures` verified against its own
/// `signatures.policy` (`SL-WIRE-013` rules 1–3; FIDO2 checks with `opts.allowed_fido2_origins`).
// SPEC-GAP WIRE-G10: root envelope only; guardian approval signatures are SPEC-04 Pass 2.
pub fn signatures(doc: &Value, idx: &RefIndex, opts: &WireOptions) -> Result<(), WireError> {
    for ptr in idx.paths_any(&["ThresholdPolicy", "DeviceThresholdPolicy"]) {
        let Some(v) = doc.pointer(ptr) else { continue };
        let pol = sl_crypto::policy_from_value(v).map_err(|c| crypto_err(c, &format!("policy at {ptr:?}")))?;
        sl_crypto::sigset::check_policy_bounds(&pol).map_err(|c| crypto_err(c, &format!("policy at {ptr:?}: need 1 <= m <= len(pks) <= 32, ascending pks")))?;
    }
    if let Some(ga) = doc.get("guardian_approvals").and_then(Value::as_array) {
        let slots: Vec<Option<u64>> = ga.iter().map(|a| a.u64_of("slot")).collect();
        let ok = slots.iter().all(Option::is_some) && slots.windows(2).all(|w| w[0] < w[1]);
        if !ok {
            return Err(e(codes::WIRE_SIGNATURE, "guardian_approvals[] not strictly ascending by slot"));
        }
    }
    if opts.verify_signatures && doc.get("signatures").is_some() && doc.get("payload").is_some() {
        let so = SetOpts {
            kind: PolicyKind::Threshold, // overridden from payload.type by verify_envelope
            fido2_enabled: opts.fido2_enabled(),
            allowed_origins: opts.allowed_fido2_origins.clone(),
            ..Default::default()
        };
        sl_crypto::verify_envelope(doc, None, &so).map_err(|c| crypto_err(c, "root envelope signatures"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 9b.5: WIRE_CONSTRAINT
// ---------------------------------------------------------------------------

/// Step 9b.5: predicate operand semantics, registered-action `allowed_where_predicates`, and
/// per-array `Quota` tuple uniqueness (`WIRE_CONSTRAINT`).
pub fn constraints(doc: &Value, idx: &RefIndex) -> Result<(), WireError> {
    for ptr in idx.paths("ConstraintPredicate") {
        let Some(v) = doc.pointer(ptr) else { continue };
        let p = Predicate::from_value(v).map_err(WireError::from)?;
        p.check_semantics().map_err(|mut er| {
            er.detail = format!("{} at {ptr:?}", er.detail);
            er
        })?;
    }
    for ptr in idx.paths("Capability") {
        let Some(cap) = doc.pointer(ptr) else { continue };
        let Some(action) = cap.str_of("action").and_then(|a| sl_core::registry().action(a)) else { continue };
        let Some(w) = cap.get("where").and_then(Value::as_object) else { continue };
        // SPEC-GAP WIRE-G11: keyed by argument name; an unlisted argument admits no operator.
        let allowed = action.get("allowed_where_predicates");
        for (k, pred) in w.iter() {
            let ops = allowed.map(|a| a.arr_of(k)).unwrap_or(&[]);
            for op in pred.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default() {
                if !ops.iter().any(|o| o.as_str() == Some(op.as_str())) {
                    return Err(e(
                        codes::WIRE_CONSTRAINT,
                        format!("operator {op:?} on where.{k} not in allowed_where_predicates of {:?}", cap.str_of("action").unwrap_or("")),
                    ));
                }
            }
        }
    }
    let mut groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for ptr in idx.paths("Quota") {
        groups.entry(parent(ptr)).or_default().push(ptr);
    }
    for (arr, items) in groups {
        let mut seen = BTreeSet::new();
        for ptr in items {
            if let Some(t) = doc.pointer(ptr).and_then(quota_tuple) {
                if !seen.insert(t) {
                    return Err(e(codes::WIRE_CONSTRAINT, format!("duplicate (kind, resource, unit, window) quota tuple in {arr:?}")));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 9b.6: CHAIN_SCRIPT_UNSUPPORTED
// ---------------------------------------------------------------------------

/// `ScriptPolicy`-family `$defs`.
pub const SCRIPT_POLICY_DEFS: [&str; 5] = ["ScriptPolicy", "OwnerScriptPolicy", "ContractSealScriptPolicy", "SingleUseScriptPolicy", "P2wpkhScriptPolicy"];

/// Object-form `BranchKeySpec` semantics: `1 <= m <= n`, `2 <= n <= 5`, strictly ascending
/// `pks`, pairwise-distinct x-coordinates (SPEC-02 §3.1).
pub fn check_branch_key_spec(v: &Value) -> Result<(), WireError> {
    let cs = |m: &str| e(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("BranchKeySpec: {m}"));
    let Value::Object(_) = v else { return Ok(()) };
    let pks: Vec<&str> = v.arr_of("pks").iter().filter_map(Value::as_str).collect();
    let m = v.u64_of("m").ok_or_else(|| cs("m missing"))?;
    if !(2..=5).contains(&pks.len()) || m < 1 || m > pks.len() as u64 {
        return Err(cs("need 1 <= m <= n, 2 <= n <= 5"));
    }
    if !pks.windows(2).all(|w| w[0] < w[1]) {
        return Err(cs("pks not strictly ascending"));
    }
    let xs: BTreeSet<&str> = pks.iter().map(|k| k.get(2..).unwrap_or(k)).collect();
    if xs.len() != pks.len() {
        return Err(cs("pks share an x-coordinate"));
    }
    Ok(())
}

/// Step 9b.6: every `ScriptPolicy` / `OwnerScriptPolicy` / `BranchKeySpec` semantic rule, and
/// the Tier-2 page `kind ∈ {key, multisig}` rule (`CHAIN_SCRIPT_UNSUPPORTED`).
pub fn scripts(type_name: &str, doc: &Value, idx: &RefIndex) -> Result<(), WireError> {
    let le = |er: sl_ledger::LedgerError, ptr: &str| e(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("ScriptPolicy at {ptr:?}: {}", er.detail));
    for ptr in idx.paths_any(&SCRIPT_POLICY_DEFS) {
        let Some(v) = doc.pointer(ptr) else { continue };
        let sp = sl_ledger::ScriptPolicy::parse_structure(v).map_err(|er| le(er, ptr))?;
        sp.check_semantics().map_err(|er| le(er, ptr))?;
    }
    for ptr in idx.paths("BranchKeySpec") {
        if let Some(v) = doc.pointer(ptr) {
            check_branch_key_spec(v).map_err(|mut er| {
                er.detail = format!("{} at {ptr:?}", er.detail);
                er
            })?;
        }
    }
    if type_name == "seallink-tier2-name-history/1" {
        let p = payload_of(doc);
        for (what, v) in [
            ("cursor_owner_policy", p.get("cursor_owner_policy")),
            ("next_cursor.owner_policy", p.get("next_cursor").and_then(|n| n.get("owner_policy"))),
            ("final_owner_policy", p.get("final_owner_policy")),
        ] {
            if let Some(v) = v {
                if !matches!(v.str_of("kind"), Some("key" | "multisig")) {
                    return Err(e(codes::CHAIN_SCRIPT_UNSUPPORTED, format!("tier2 {what} must have kind key or multisig")));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Post-9b domain structural invariants
// ---------------------------------------------------------------------------

/// Origin / roster structural rules of SPEC-04 §2.1 item 4 and §3.2 that need no chain state
/// (`ORIGIN_UNVERIFIED`, `CHAIN_SCRIPT_UNSUPPORTED`), run after Step 9b.
// SPEC-GAP WIRE-G4
pub fn domain_structure(type_name: &str, doc: &Value) -> Result<(), WireError> {
    let p = payload_of(doc);
    match type_name {
        "seallink-origin/1" => guardian::check_origin_structure(p),
        "seallink-guardian-roster/1" => guardian::check_policy_bindings(p, None),
        _ => Ok(()),
    }
}
