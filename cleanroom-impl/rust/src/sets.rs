//! Unified chain-anchored set-entry verification (SPEC-03 §3.1 `verify_set_entry`), the universal
//! origin / rebind / end gate, and the shared seal helper that writes durable closures.

use crate::chain::{self, SealState};
use crate::hash::{content_addr, hex, typed_digest};
use crate::journal::{subj_seal, Journal};
use crate::json::{jcs, Value};
use crate::merkle;
use crate::names::{self, ResolveOpts, Resolved};
use crate::origin::{self, OriginOpts, OriginView};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, WireCfg};

/// Refusal mapping for the structural failure points of a set-entry proof. Wire-level failures
/// (`WIRE_*`) and name / seal refusals are never remapped.
#[derive(Clone, Copy)]
pub struct SetCodes {
    pub pin_missing: Code,
    pub head_mismatch: Code,
    pub steps: Code,
    pub merkle: Code,
    pub entry_owner: Code,
}

pub const GENERIC: SetCodes = SetCodes {
    pin_missing: "MANIFEST_MISMATCH",
    head_mismatch: "MANIFEST_MISMATCH",
    steps: "MANIFEST_MISMATCH",
    merkle: "MANIFEST_MISMATCH",
    entry_owner: "MANIFEST_MISMATCH",
};

pub const AUTH: SetCodes = SetCodes {
    pin_missing: "AUTH_KEY_UNPINNED",
    head_mismatch: "AUTH_KEY_UNPINNED",
    steps: "AUTH_KEY_UNPINNED",
    merkle: "AUTH_KEY_UNPINNED",
    entry_owner: "AUTH_KEY_UNPINNED",
};

pub const DEVICES: SetCodes = SetCodes {
    pin_missing: "DEVICE_UNAUTHORIZED",
    head_mismatch: "MANIFEST_MISMATCH",
    steps: "MANIFEST_MISMATCH",
    merkle: "MANIFEST_MISMATCH",
    entry_owner: "MANIFEST_MISMATCH",
};

#[derive(Default, Clone, Copy)]
pub struct Present<'a> {
    pub manifests: Option<&'a Value>,
    pub origin_bundle: Option<&'a Value>,
    pub origin_bundles_by_oid: Option<&'a Value>,
}

/// Standard seal with durable closure semantics (SPEC-02 §6.1 + SPEC-06 §6).
pub fn check_seal(cfg: &VCfg, c: &Value, journal: &mut Option<&mut Journal>, seal: &Value, required_depth: u64) -> Result<(), Code> {
    let txid = seal.str_at("txid").unwrap_or("");
    let vout = seal.u64_at("vout").unwrap_or(0);
    if let Some(j) = journal.as_deref() {
        if j.seal_closure(txid, vout).is_some() {
            return Err("SEAL_SPENT");
        }
    }
    match chain::seal_state(cfg, c, seal, required_depth)? {
        SealState::Unspent => Ok(()),
        SealState::Revoked => {
            if let Some(j) = journal.as_deref_mut() {
                let now = c.u64_at("now").unwrap_or(0);
                j.close(cfg, subj_seal(txid, vout), "SEAL_SPENT", now, c.u64_at("tip_height"))?;
            }
            Err("SEAL_SPENT")
        }
    }
}

/// The origin id a registration is bound to, as visible from its own history / the verifier's
/// `registered_bindings` index (SPEC-04 §2.2 item 3).
pub fn bound_origin_id(c: &Value, r: &Resolved) -> Option<String> {
    if let Some(o) = c.get("registered_bindings").and_then(|b| b.str_at(&r.reg_key())) {
        return Some(o.to_string());
    }
    // FIRSTUPDATE pin counts when self-funded; later pins only when owner-authored.
    for (i, u) in r.updates.iter().enumerate().take(r.idx + 1) {
        if let Some(o) = u.value.path_str("link.origin") {
            let effective = if i == 0 { u.authored } else { u.prev_signed_all };
            if effective {
                return Some(o.to_string());
            }
        }
    }
    None
}

fn bundle_for<'a>(p: &Present<'a>, oid: &str) -> Option<&'a Value> {
    if let Some(b) = p.origin_bundle {
        let matches = b
            .get("origin")
            .map(|o| hex(&crate::hash::object_id(o)) == oid)
            .unwrap_or(false);
        if matches {
            return Some(b);
        }
    }
    p.origin_bundles_by_oid.and_then(|m| m.get(oid))
}

/// Universal origin / rebind / end gate for a resolved actor name.
/// `Ok(None)`: no origin (class `unverified`, autonomous). `Ok(Some(view))`: verified origin.
pub fn origin_gate(
    cfg: &VCfg,
    c: &Value,
    r: &Resolved,
    p: &Present,
    journal: &mut Option<&mut Journal>,
    forbid_ward: bool,
    at_height: Option<u64>,
) -> Result<Option<OriginView>, Code> {
    let oid = match bound_origin_id(c, r) {
        Some(o) => o,
        None => {
            // A presented bundle for an unpinned name is still verified when it names this
            // registration (pre-`link.origin` 0x0c-bound names).
            match p.origin_bundle {
                Some(b) if b.path_str("name_binding.name") == Some(r.name.as_str()) => hex(&crate::hash::object_id(b.get("origin").unwrap_or(&Value::Null))),
                _ => return Ok(None),
            }
        }
    };
    if let Some(j) = journal.as_deref() {
        if let Some(cl) = j.id_closure("origin", &oid) {
            if cl.cause == "SUBJECT_ENDED" {
                return Err("SUBJECT_ENDED");
            }
        }
    }
    let bundle = bundle_for(p, &oid).ok_or("ORIGIN_UNVERIFIED")?;
    let opts = OriginOpts {
        at_height,
        ..Default::default()
    };
    let view = origin::verify_origin_and_status(cfg, c, bundle, journal.as_deref_mut(), &opts)?;
    if view.origin_id != oid {
        return Err("ORIGIN_UNVERIFIED");
    }
    if view.name != r.name || view.registration != (r.reg_txid.clone(), r.reg_vout) {
        return Err("ORIGIN_BINDING_INVALID");
    }
    if forbid_ward && view.capacity == "ward" {
        return Err("WARD_AUTONOMOUS_FORBIDDEN");
    }
    Ok(Some(view))
}

pub struct SetEntry<'a> {
    pub owner: Resolved,
    pub manifest: &'a Value,
    pub head: &'a Value,
    pub entry: &'a Value,
    pub origin: Option<OriginView>,
}

pub struct SetReq<'a> {
    pub set_kind: &'a str,
    pub owner_name: &'a str,
    pub owner_manifest: Option<&'a Value>,
    pub expected_registration: Option<&'a Value>,
    pub expected_owner_policy: Option<&'a Value>,
    pub required_depth: u64,
    pub codes: SetCodes,
    /// `forbid_ward` for the owner's origin gate.
    pub forbid_ward: bool,
    /// Skip the entry seal (caller evaluates it itself).
    pub skip_seal: bool,
    /// Pre-resolved owner (skips name resolution + origin gate).
    pub owner: Option<(Resolved, Option<OriginView>)>,
}

/// Wire-validate the three members of a set-entry proof wrapper.
pub fn wire_check_proof(cfg: &VCfg, proof: &Value, set_kind: &str) -> Result<(), Code> {
    let depth = merkle::set_depth(set_kind).ok_or("WIRE_MEMBER")?;
    let _ = depth;
    let o = proof.as_obj().ok_or("WIRE_MEMBER")?;
    if o.len() != 3 || !["head", "entry", "proof"].iter().all(|k| o.contains_key(*k)) {
        return Err("WIRE_MEMBER");
    }
    let head = &o["head"];
    let wc = WireCfg {
        expected_type: Some("seallink-set-head/1"),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, head)?;
    let et = merkle::set_entry_type(set_kind).ok_or("WIRE_MEMBER")?;
    let wc = WireCfg {
        expected_type: Some(et),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, &o["entry"])?;
    wire::verify_fragment(cfg.reg, "schemas/common.schema.json#/$defs/SetEntryMerkleProof", &o["proof"])?;
    Ok(())
}

/// `verify_set_entry`: resolve_name -> resolve_manifest -> head -> depth -> inclusion -> seal.
pub fn verify_set_entry<'a>(
    cfg: &VCfg,
    c: &'a Value,
    journal: &mut Option<&mut Journal>,
    proof: &'a Value,
    req: SetReq<'a>,
    p: &Present<'a>,
) -> Result<SetEntry<'a>, Code> {
    let depth = merkle::set_depth(req.set_kind).ok_or("WIRE_MEMBER")?;
    wire_check_proof(cfg, proof, req.set_kind)?;
    let head = proof.get("head").unwrap();
    let entry = proof.get("entry").unwrap();
    let mp = proof.get("proof").unwrap();
    let (owner, origin) = match req.owner {
        Some(x) => x,
        None => {
            let opts = ResolveOpts {
                expected_registration: req.expected_registration,
                expected_owner_policy: req.expected_owner_policy,
                ..ResolveOpts::live()
            };
            let r = names::resolve_name(cfg, c, req.owner_name, &opts)?;
            let o = origin_gate(cfg, c, &r, p, journal, req.forbid_ward, None)?;
            (r, o)
        }
    };
    let manifest = names::resolve_manifest(cfg, c, &owner, p.manifests, req.owner_manifest, journal.as_deref_mut())?;
    let pin = manifest
        .get("sets")
        .and_then(|s| s.get(req.set_kind))
        .ok_or(req.codes.pin_missing)?;
    if head.str_at("set_kind") != Some(req.set_kind)
        || head.str_at("network") != manifest.str_at("network")
        || head.str_at("owner") != manifest.str_at("owner")
        || Some(hex(&content_addr(head)).as_str()) != pin.str_at("sha256")
        || head.u64_at("seq") != pin.u64_at("seq")
    {
        return Err(req.codes.head_mismatch);
    }
    if entry.str_at("network") != head.str_at("network") || entry.str_at("owner") != head.str_at("owner") {
        return Err(req.codes.entry_owner);
    }
    let steps = merkle::parse_steps(mp).ok_or(req.codes.steps)?;
    if steps.len() as u32 != depth {
        return Err(req.codes.steps);
    }
    let ld = typed_digest(entry);
    if mp.str_at("leaf_digest") != Some(hex(&ld).as_str())
        || mp.str_at("root") != head.str_at("merkle_root")
        || Some(hex(&merkle::fold_proof(&ld, &steps)).as_str()) != head.str_at("merkle_root")
    {
        return Err(req.codes.merkle);
    }
    // SL-IDEN-003: a disclosed bip340 auth/device key joins the disjointness universe
    if matches!(req.set_kind, "auth" | "devices") && entry.get("alg").is_none() {
        if let Some(k) = entry.str_at("key") {
            let mut pre: Vec<(String, Value)> = Vec::new();
            if let Some(Value::Obj(rp)) = manifest.get("role_policies") {
                for (role, pol) in rp {
                    let pinh = owner.value().get("link").and_then(|l| l.get(role)).and_then(|e| e.str_at("p"));
                    if pinh == Some(hex(&crate::hash::sha256(&jcs(pol))).as_str()) {
                        pre.push((role.clone(), pol.clone()));
                    }
                }
            }
            if !names::disjointness_ok(owner.value(), owner.owner_policy(), &[k.to_string()], &pre) {
                return Err("NAME_VALUE_INVALID");
            }
        }
    }
    if !req.skip_seal {
        if let Some(seal) = entry.get("seal") {
            check_seal(cfg, c, journal, seal, req.required_depth)?;
        }
    }
    Ok(SetEntry {
        owner,
        manifest,
        head,
        entry,
        origin,
    })
}

/// Presence total order `none (0) < declared (1) < up (2) < uv (3)`.
pub fn presence_rank(p: Option<&str>) -> u8 {
    match p {
        Some("declared") => 1,
        Some("up") => 2,
        Some("uv") => 3,
        _ => 0,
    }
}

/// Expected single-key signing policy of an `AuthEntry` / `DeviceEntry` key spec.
pub fn key_spec_policy(entry: &Value) -> Value {
    let mut m = crate::json::Map::new();
    if let Some(a) = entry.get("alg") {
        m.insert("alg".into(), a.clone());
    }
    m.insert("m".into(), Value::Int(1));
    m.insert("pks".into(), Value::Arr(vec![entry.get("key").cloned().unwrap_or(Value::Null)]));
    if let Some(r) = entry.get("rp_id") {
        m.insert("rp_id".into(), r.clone());
    }
    Value::Obj(m)
}
