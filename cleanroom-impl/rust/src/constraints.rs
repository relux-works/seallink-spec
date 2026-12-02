//! Validation after strict raw-byte ingress (SPEC-01 §7, Steps 8–10).
mod guardian;
mod locator;
pub mod predicates;
mod schema;

use crate::Check;
pub use schema::{schema_valid, validate_schema};
use serde_json::{json, Value};
use std::{collections::HashSet, sync::LazyLock};

static REFUSALS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../registry/refusal-codes.json")).unwrap()
});

fn distinct_members(ty: &str, p: &Value) -> bool {
    match ty {
        "seallink-receipt/1" => p.get("refusal_code").is_none_or(|c| {
            REFUSALS["codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| &r["code"] == c)
        }),
        "seallink-contract/1" => {
            let mut seen = HashSet::new();
            p["parties"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|s| seen.insert(s["party_id"].as_str()))
        }
        "seallink-notary/1" if p["act_kind"] == "contract-ruling" => {
            p["target_sha256"] == p["details"]["contract_id"]
        }
        "seallink-manifest/1" => {
            let mut seen = HashSet::new();
            p["providers"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|s| seen.insert((s["service_type"].as_str(), s["label"].as_str())))
        }
        _ => true,
    }
}

fn uses_fido(v: &Value, root_type: &str) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, v)| {
            if matches!(
                (root_type, k.as_str()),
                ("seallink-credential/1", "claims" | "claim_commitments")
                    | ("seallink-origin/1", "identity_commitments")
                    | ("seallink-card/1", "avatars")
            ) || matches!(k.as_str(), "arguments" | "params" | "where")
            {
                return false;
            }
            match k.as_str() {
                "alg" | "auth_alg" if matches!(v.as_str(), Some("fido2-es256" | "fido2-eddsa")) => {
                    true
                }
                "presence" | "min_presence" if matches!(v.as_str(), Some("up" | "uv")) => true,
                "authenticator_data_hex" | "client_data_hex" => true,
                _ => uses_fido(v, root_type),
            }
        }),
        Value::Array(arr) => arr.iter().any(|v| uses_fido(v, root_type)),
        _ => false,
    }
}

fn strictly_ascending(arr: &Value, exclusive_limit: Option<u64>) -> bool {
    let mut prev = None;
    arr.as_array().into_iter().flatten().all(|v| {
        let Some(n) = v.as_u64() else {
            return false;
        };
        let ordered = prev.is_none_or(|p| p < n);
        prev = Some(n);
        ordered && exclusive_limit.is_none_or(|bound| n < bound)
    })
}

fn integer_pass(ty: &str, p: &Value) -> Result<(), String> {
    let window = if ty == "seallink-contract/1" {
        &p["window"]
    } else {
        p
    };
    if matches!(
        ty,
        "seallink-contract/1" | "seallink-grant/1" | "seallink-credential/1"
    ) {
        if let (Some(a), Some(b)) = (
            window["not_before_height"].as_u64(),
            window["not_after_height"].as_u64(),
        ) {
            if b <= a
                || (ty == "seallink-grant/1"
                    && p["revocation"]["mode"] == "window_only"
                    && b - a > 12)
            {
                return Err("WIRE_INTEGER".into());
            }
        }
    }
    let ok = match ty {
        "seallink-receipt/1" => p["settlements"].as_array().into_iter().flatten().all(|l| {
            let number = |k: &str| l[k].as_str()?.parse::<u64>().ok();
            number("settled")
                .and_then(|n| n.checked_add(number("released")?))
                .is_some_and(|n| Some(n) == number("reserved"))
        }),
        "seallink-contract/1" => strictly_ascending(
            &p["machine_clause_indices"],
            p["clause_commitments"].as_array().map(|a| a.len() as u64),
        ),
        "seallink-notary/1" if p["act_kind"] == "contract-ruling" => {
            strictly_ascending(&p["details"]["disclosed_clause_indices"], None)
        }
        "seallink-guardian-roster/1" => return guardian::check_integers(p),
        "seallink-origin/1" if p.get("guardian_policy").is_some() => {
            return guardian::check_integers(&p["guardian_policy"])
        }
        _ => true,
    };
    ok.then_some(()).ok_or_else(|| "WIRE_INTEGER".into())
}

fn key_valid(alg: &str, key: &Value) -> bool {
    key.as_str()
        .and_then(|s| data_encoding::HEXLOWER.decode(s.as_bytes()).ok())
        .is_some_and(|bytes| crate::auth::key_valid(alg, &bytes))
}

fn threshold(v: &Value) -> bool {
    let Some(pks) = v["pks"].as_array() else {
        return false;
    };
    v["m"]
        .as_u64()
        .is_some_and(|m| (1..=pks.len() as u64).contains(&m))
        && pks.windows(2).all(|w| w[0].as_str() < w[1].as_str())
}

fn script_valid(v: &Value) -> bool {
    if v.is_string() {
        return true;
    }
    if v.get("pks").is_some() && !threshold(v) {
        return false;
    }
    let keys = &v["keys"];
    if let (Some(a), Some(b)) = (keys.get("a"), keys.get("b")) {
        if a.to_string() >= b.to_string() {
            return false;
        }
    }
    let mut seen = HashSet::new();
    let mut unique = |k: &Value| {
        guardian::key_list(k)
            .iter()
            .all(|s| seen.insert(s.get(2..).unwrap_or("").to_owned()))
    };
    unique(v)
        && keys
            .as_object()
            .into_iter()
            .flatten()
            .all(|(_, k)| (!k.is_object() || threshold(k)) && unique(k))
}

pub fn wire_semantics(value: &Value, modules: &[&str]) -> Result<(), String> {
    wire_semantics_with_origins(value, modules, &[])
}

pub fn wire_semantics_with_origins(
    value: &Value,
    modules: &[&str],
    origins: &[&str],
) -> Result<(), String> {
    let paths = schema::typed_paths(value)?;
    let p = value.get("payload").unwrap_or(value);
    let ty = p["type"].as_str().ok_or("WIRE_TYPE")?;
    if ty == "seallink-invocation/1" {
        let action = schema::ACTIONS["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action"] == p["action"]);
        if let Some(reference) = action.and_then(|row| row["args_schema"].as_str()) {
            if !validate_schema(reference, &p["arguments"])? {
                return Err("WIRE_MEMBER".into());
            }
        }
    }
    if !distinct_members(ty, p) {
        return Err("WIRE_MEMBER".into());
    }
    if !modules.contains(&"webauthn-fido2") && uses_fido(value, ty) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    integer_pass(ty, p)?;

    let fields = || {
        paths.iter().map(|(k, path)| {
            (
                k.as_str(),
                value.pointer(path).expect("validator instance location"),
            )
        })
    };
    for (k, v) in fields() {
        if matches!(k, "LocatorUri" | "RelayUri" | "HttpsUri")
            && !v.as_str().is_some_and(|s| locator::valid(k, s))
        {
            return Err("WIRE_STRING".into());
        }
    }
    for (k, v) in fields() {
        let alg = match k {
            "XOnlyPubkey64" => "bip340",
            "CompressedPubkey66" => "secp256k1",
            "Ed25519Pubkey64" => "ed25519",
            "P256Pubkey66" => "p256",
            "X25519Pubkey64" => "x25519",
            "DeviceSignatureSet" => {
                let alg = v["policy"]["alg"].as_str().unwrap_or("bip340");
                if !v["sigs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .all(|s| key_valid(alg, &s["pk"]))
                {
                    return Err("WIRE_KEY".into());
                }
                continue;
            }
            _ => continue,
        };
        if !key_valid(alg, v) {
            return Err("WIRE_KEY".into());
        }
    }
    if fields()
        .any(|(k, v)| matches!(k, "ThresholdPolicy" | "DeviceThresholdPolicy") && !threshold(v))
    {
        return Err("WIRE_SIGNATURE".into());
    }
    crate::auth::signature_set_with(value, origins, &[], false).map_err(str::to_owned)?;
    if fields().any(|(k, v)| k == "Capability" && !predicates::valid_capability(v))
        || (ty == "seallink-grant/1" && !predicates::distinct_quota_keys(&p["delegate"]["pools"]))
        || (ty == "seallink-session-open/1" && !predicates::distinct_quota_keys(&p["quotas"]))
    {
        return Err("WIRE_CONSTRAINT".into());
    }
    if fields().any(|(k, v)| {
        matches!(
            k,
            "ScriptPolicy"
                | "OwnerScriptPolicy"
                | "P2wpkhScriptPolicy"
                | "SingleUseScriptPolicy"
                | "ContractSealScriptPolicy"
                | "BranchKeySpec"
        ) && !script_valid(v)
    }) || (ty == "seallink-tier2-name-history/1"
        && [
            &p["cursor_owner_policy"],
            &p["final_owner_policy"],
            &p["next_cursor"]["owner_policy"],
        ]
        .iter()
        .any(|v| v["kind"] == "branch"))
    {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    if ty == "seallink-origin/1" {
        guardian::origin(p)?;
    }
    Ok(())
}

pub fn suite(doc: &Value) -> Vec<Check> {
    let mut out = Vec::new();
    for group in [
        "predicate_matches",
        "predicate_narrowing",
        "negative_schema_fixtures",
        "negative_semantic_fixtures",
        "negative_guardian_consistency_fixtures",
    ] {
        let Some(cases) = doc[group].as_array() else {
            out.push(Check::error(group, "missing fixture array"));
            continue;
        };
        for c in cases {
            let Some(id) = c["id"].as_str() else {
                out.push(Check::error(group, "missing case id"));
                continue;
            };
            let (actual, expected) = match group {
                "predicate_matches" => (
                    json!(predicates::matches(&c["pred"], &c["arg"])),
                    &c["expected"],
                ),
                "predicate_narrowing" => (
                    json!(predicates::narrows(&c["child"], &c["parent"])),
                    &c["expected"],
                ),
                _ => {
                    let result = if group == "negative_guardian_consistency_fixtures" {
                        let g = &c["guardian_policy"];
                        guardian::check_integers(g)
                            .and_then(|_| guardian::structural(g, c.get("prev_roster")))
                    } else {
                        crate::wire::validate(&c["object"], &["core"]).and_then(|_| {
                            if c["stage"] == "post_wire_mechanical_check"
                                && predicates::mechanical_terms(&c["object"]["payload"])
                            {
                                Err("GRANT_TEXT_FORBIDDEN".into())
                            } else {
                                Ok(())
                            }
                        })
                    };
                    (
                        json!(result.err().unwrap_or_else(|| "ADMIT".into())),
                        &c["expected_refusal"],
                    )
                }
            };
            out.push(Check::new(id, actual, expected.clone()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_schema_key_tags_track_recipient_algorithm() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../vectors/constraints-and-schemas.json"
        ))
        .unwrap();
        let mut env = fixture["negative_semantic_fixtures"][1]["object"].clone();
        let tags = schema::typed_paths(&env).unwrap();
        assert!(tags.contains(&("XOnlyPubkey64".into(), "/payload/recipient/key".into())));
        env["payload"]["recipient"]["alg"] = json!("p256");
        env["payload"]["recipient"]["key"] = json!(format!("02{}", "00".repeat(32)));
        let tags = schema::typed_paths(&env).unwrap();
        assert!(tags.contains(&("P256Pubkey66".into(), "/payload/recipient/key".into())));
        assert!(!tags.contains(&("XOnlyPubkey64".into(), "/payload/recipient/key".into())));
    }

    #[test]
    fn invalid_signature_precedes_bad_capability() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../vectors/constraints-and-schemas.json"
        ))
        .unwrap();
        let mut env = fixture["negative_semantic_fixtures"][1]["object"].clone();
        env["signatures"]["sigs"][0]["sig"] = json!("00".repeat(64));
        assert_eq!(
            wire_semantics(&env, &["core"]).unwrap_err(),
            "WIRE_SIGNATURE"
        );
    }

    #[test]
    fn quota_components_are_separate_fields() {
        let quota = |kind: &str, r: &str| json!({"kind":kind, "resource":r, "unit":"calls", "window":"term"});
        assert!(predicates::distinct_quota_keys(&json!([
            quota("a:b", "c"),
            quota("a", "b:c")
        ])));
        assert!(!predicates::distinct_quota_keys(&json!([
            quota("a:b", "c"),
            quota("a:b", "c")
        ])));
    }
}
