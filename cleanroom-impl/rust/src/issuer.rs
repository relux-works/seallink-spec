//! Authoritative issuer role verification at an anchor height, incl. the owner-authenticated
//! `0x0b` compromise cutoff `h_c` (SPEC-05 §4.1 item 4, SL-CONT-009; SPEC-01 §4.2 rule 4).

use crate::hash::{hex, sha256, signing_digest, typed_digest};
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::names::{self, ResolveOpts, Resolved};
use crate::verifier::{Code, VCfg};
use crate::wire::{verify_sigset, SigCtx};

/// Reconstruct `seallink-credential-break/1` for a candidate `(role, policy)` at one break.
pub fn break_digest(cfg: &VCfg, r: &Resolved, role: &str, policy: &Value, name_input: (&str, u64), h_c: u64) -> [u8; 32] {
    let mut reg = Map::new();
    reg.insert("txid".into(), Value::s(&r.reg_txid));
    reg.insert("vout".into(), Value::Int(r.reg_vout));
    let mut issuer = Map::new();
    issuer.insert("name".into(), Value::s(&r.name));
    issuer.insert("registration".into(), Value::Obj(reg));
    let mut ni = Map::new();
    ni.insert("txid".into(), Value::s(name_input.0));
    ni.insert("vout".into(), Value::Int(name_input.1));
    let mut m = Map::new();
    m.insert("type".into(), Value::s("seallink-credential-break/1"));
    m.insert("genesis".into(), Value::s(&cfg.pinned_genesis));
    m.insert("issuer".into(), Value::Obj(issuer));
    m.insert("role".into(), Value::s(role));
    m.insert("compromised_policy".into(), policy.clone());
    m.insert("name_input".into(), Value::Obj(ni));
    m.insert("h_c".into(), Value::Int(h_c));
    typed_digest(&Value::Obj(m))
}

/// `min(h_c)` over every confirmed owner-authored break matching `(role, policy)`.
pub fn compromise_cutoff(cfg: &VCfg, r: &Resolved, role: &str, policy: &Value) -> Option<u64> {
    r.breaks
        .iter()
        .filter(|(hc, commitment, _h, ni_txid, ni_vout)| break_digest(cfg, r, role, policy, (ni_txid, *ni_vout), *hc) == *commitment)
        .map(|b| b.0)
        .min()
}

pub struct IssuerCheck<'a> {
    pub issuer_pin: &'a Value,
    pub role: &'a str,
    /// Evaluate the role policy at tip (revocable lifecycles) instead of `anchor_height`.
    pub resolve_at_tip: bool,
    pub anchor_height: u64,
    /// The issuer's own origin bundle was verified (resolves 0x13 on its lineage).
    pub rebind_resolved: bool,
}

/// Verify `(name, registration, owner_policy, role_policy)` of an issuer pin and that
/// `envelope.signatures` is exactly that role policy with a valid threshold of signatures.
pub fn verify_issuer_role_at_height(
    cfg: &VCfg,
    c: &Value,
    chk: &IssuerCheck,
    envelope: Option<&Value>,
    journal: Option<&mut Journal>,
) -> Result<Resolved, Code> {
    let pin = chk.issuer_pin;
    let name = pin.str_at("name").ok_or("NAME_NOT_FOUND")?;
    let role_policy = pin.get("role_policy").ok_or("WIRE_SIGNATURE")?;
    let opts = ResolveOpts {
        at_height: if chk.resolve_at_tip { None } else { Some(chk.anchor_height) },
        expected_registration: pin.get("registration"),
        expected_owner_policy: pin.get("owner_policy"),
        require_writer: true,
        require_history: true,
        rebind_resolved: chk.rebind_resolved,
        // The issuer name must be live AT the evaluation height (tip, or `h_anchor` for
        // historical lifecycles): a signature anchored after the registration expired is
        // refused `NAME_EXPIRED`, while a later expiry never retroactively kills an anchor.
        skip_expiry: false,
    };
    let r = names::resolve_name(cfg, c, name, &opts)?;
    let ph = hex(&sha256(&jcs(role_policy)));
    let mut journal = journal;
    // 0x0b compromise cutoff for the exact (name, registration, role, policy)
    let mut cutoff = compromise_cutoff(cfg, &r, chk.role, role_policy);
    if let Some(j) = journal.as_deref() {
        for cl in j.role_closures(&r.name, &r.reg_key(), chk.role) {
            if cl.cause == "CRED_ISSUER_CLOSED" {
                let s = cl.subject.as_ref();
                if s.and_then(|s| s.str_at("policy_sha256")).map(|p| p == ph).unwrap_or(true) {
                    let hc = s.and_then(|s| s.u64_at("cutoff_height")).unwrap_or(0);
                    cutoff = Some(cutoff.map(|x| x.min(hc)).unwrap_or(hc));
                }
            }
        }
    }
    if let Some(hc) = cutoff {
        if chk.anchor_height >= hc {
            if let Some(j) = journal.as_deref_mut() {
                j.close_role(cfg, &r, chk.role, &ph, "CRED_ISSUER_CLOSED", Some(hc), None)?;
            }
            return Err("CRED_ISSUER_CLOSED");
        }
    }
    // authoritative policy at the evaluation point must equal the pinned role policy
    names::resolve_role_policy(cfg, &r, chk.role, Some(role_policy), None, None).map_err(|e| match e {
        "NAME_ROLE_CHANGED" => "WIRE_SIGNATURE",
        o => o,
    })?;
    if let Some(env) = envelope {
        let ss = env.get("signatures").ok_or("WIRE_SIGNATURE")?;
        if ss.get("policy").map(|p| jcs(p) != jcs(role_policy)).unwrap_or(true) {
            return Err("WIRE_SIGNATURE");
        }
        let payload = env.get("payload").ok_or("WIRE_SIGNATURE")?;
        let sctx = SigCtx {
            allowed_fido2_origins: &cfg.allowed_fido2_origins,
            require_uv: false,
        };
        if !verify_sigset(ss, &signing_digest(payload), &sctx) {
            return Err("WIRE_SIGNATURE");
        }
    }
    Ok(r)
}
