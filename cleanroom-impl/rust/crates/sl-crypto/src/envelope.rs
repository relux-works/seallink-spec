//! `sl_core::Value` adapters: JSON -> [`Policy`] / [`SignatureSet`], and whole-envelope verification.

use crate::code::{CResult, Code};
use crate::sigset::{verify_signature_set, verify_signature_set_bound, Policy, PolicyKind, SetOpts, SigEntry, SignatureSet, VerifiedSet};
use sl_core::Value;

fn obj_keys_ok(v: &Value, allowed: &[&str], required: &[&str]) -> CResult<()> {
    let m = v.as_object().ok_or(Code::WireMember)?;
    if m.keys().any(|k| !allowed.contains(&k.as_str())) || required.iter().any(|r| !m.contains_key(r)) {
        return Err(Code::WireMember);
    }
    Ok(())
}

fn opt_str(v: &Value, k: &str) -> CResult<Option<String>> {
    match v.get(k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Code::WireMember),
    }
}

fn req_str(v: &Value, k: &str) -> CResult<String> {
    opt_str(v, k)?.ok_or(Code::WireMember)
}

/// Parse a `ThresholdPolicy` / `DeviceThresholdPolicy` JSON object (`WIRE_MEMBER` on wrong members/types).
pub fn policy_from_value(v: &Value) -> CResult<Policy> {
    obj_keys_ok(v, &["alg", "m", "pks", "rp_id"], &["m", "pks"])?;
    let m = v.get("m").and_then(Value::as_u64).ok_or(Code::WireMember)?;
    let pks = v
        .get("pks")
        .and_then(Value::as_array)
        .ok_or(Code::WireMember)?
        .iter()
        .map(|k| k.as_str().map(str::to_owned).ok_or(Code::WireMember))
        .collect::<CResult<Vec<_>>>()?;
    Ok(Policy { alg: opt_str(v, "alg")?, m, pks, rp_id: opt_str(v, "rp_id")? })
}

/// Parse a `SignatureSet` / `DeviceSignatureSet` JSON object (`WIRE_MEMBER` on wrong members/types).
pub fn sigset_from_value(v: &Value) -> CResult<SignatureSet> {
    obj_keys_ok(v, &["policy", "sigs"], &["policy", "sigs"])?;
    let policy = policy_from_value(v.get("policy").unwrap())?;
    let sigs = v
        .get("sigs")
        .and_then(Value::as_array)
        .ok_or(Code::WireMember)?
        .iter()
        .map(|e| {
            obj_keys_ok(e, &["pk", "sig", "authenticator_data_hex", "client_data_hex"], &["pk", "sig"])?;
            Ok(SigEntry {
                pk: req_str(e, "pk")?,
                sig: req_str(e, "sig")?,
                authenticator_data_hex: opt_str(e, "authenticator_data_hex")?,
                client_data_hex: opt_str(e, "client_data_hex")?,
            })
        })
        .collect::<CResult<Vec<_>>>()?;
    Ok(SignatureSet { policy, sigs })
}

/// Verify the top-level `signatures` of an ordinary signed envelope `{"payload","signatures"}` over its
/// typed signing digest. `opts.kind` and `opts.payload_rp_id` are derived from `payload` (type and `rp_id`
/// of `auth-challenge`/`auth-upgrade`); `expected` (if any) is the authoritative policy (rule 4).
pub fn verify_envelope(doc: &Value, expected: Option<&Policy>, opts: &SetOpts) -> CResult<VerifiedSet> {
    let payload = doc.get("payload").ok_or(Code::WireMember)?;
    let ty = payload.str_of("type").ok_or(Code::WireMember)?;
    let digest = sl_core::signing_digest(doc).ok_or(Code::WireMember)?;
    let set = sigset_from_value(doc.get("signatures").ok_or(Code::WireMember)?)?;
    let mut o = opts.clone();
    o.kind = PolicyKind::for_envelope_type(ty);
    o.payload_rp_id = match ty {
        "seallink-auth-challenge/1" | "seallink-auth-upgrade/1" => payload.str_of("rp_id").map(str::to_owned),
        _ => None,
    };
    verify_set(&set, expected, &digest, &o)
}

fn verify_set(set: &SignatureSet, expected: Option<&Policy>, digest: &[u8; 32], o: &SetOpts) -> CResult<VerifiedSet> {
    match expected {
        Some(e) => verify_signature_set_bound(set, e, digest, o),
        None => verify_signature_set(set, digest, o),
    }
}

/// Verify one `guardian_approvals[i]` entry's `signatures` (always BIP-340 `ThresholdPolicy`) over
/// `approval_digest(i)` for the envelope's payload; `expected` = the slot guardian's `link.grant` policy.
/// Slot ordering, revision, roster and quorum rules (`GUARDIAN_*`) are the caller's.
pub fn verify_guardian_approval(doc: &Value, approval: &Value, expected: Option<&Policy>) -> CResult<VerifiedSet> {
    let digest = sl_core::signing_digest(doc).ok_or(Code::WireMember)?;
    let slot = approval.u64_of("slot").filter(|s| *s <= u32::MAX as u64).ok_or(Code::WireMember)? as u32;
    let name = approval.str_of("guardian_name").ok_or(Code::WireMember)?;
    let set = sigset_from_value(approval.get("signatures").ok_or(Code::WireMember)?)?;
    let d = crate::hash::guardian_approval_digest(&digest, slot, name);
    verify_set(&set, expected, &d, &SetOpts { kind: PolicyKind::Threshold, ..Default::default() })
}
