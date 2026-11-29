use super::{canonical, catalog::Catalog, crypto, tagged};
use serde_json::{Value, json};
use std::{collections::HashSet, net::IpAddr};

pub(super) fn module_enabled(c: &Value, k: &str) -> bool {
    k == "core"
        || c["enabled_modules"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == k))
}
pub(super) fn module(p: &Value, registered: &str) -> String {
    (match (p["type"].as_str(), p["statement_kind"].as_str()) {
        (Some("seallink-statement/1"), Some("migration-fence" | "migration-accept")) => {
            "service-migration"
        }
        (Some("seallink-assent/1"), _) if p["target_type"] == "seallink-migration/1" => {
            "service-migration"
        }
        (Some("seallink-owner-command/1"), _) if p["command"] == "approve-pii-disclosure" => {
            "federated-screening"
        }
        _ => registered,
    })
    .into()
}
fn fido_use(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, x)| match k.as_str() {
            "alg" | "auth_alg" => matches!(x.as_str(), Some("fido2-eddsa" | "fido2-es256")),
            "presence" | "min_presence" => matches!(x.as_str(), Some("up" | "uv")),
            "authenticator_data_hex" | "client_data_hex" => true,
            _ => fido_use(x),
        }),
        Value::Array(a) => a.iter().any(fido_use),
        _ => false,
    }
}
pub(super) fn members(typ: &str, p: &Value, c: &Catalog) -> bool {
    let mut seen = HashSet::new();
    match typ {
        "seallink-receipt/1" => p.get("refusal_code").is_none_or(|x| {
            c.codes["codes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|v| v["code"] == *x)
        }),
        "seallink-contract/1" => p["parties"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|v| seen.insert((v["party_id"].as_str(), None))),
        "seallink-notary/1" => {
            p["act_kind"] != "contract-ruling" || p["target_sha256"] == p["details"]["contract_id"]
        }
        "seallink-manifest/1" => p["providers"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|v| seen.insert((v["service_type"].as_str(), v["label"].as_str()))),
        _ => true,
    }
}
fn integers(typ: &str, p: &Value) -> bool {
    let inc = |v: &Value| {
        v.as_array()
            .is_none_or(|a| a.windows(2).all(|t| t[0].as_u64() < t[1].as_u64()))
    };
    let window = |v: &Value| {
        v.get("not_after_height").is_none()
            || v["not_after_height"].as_u64() > v["not_before_height"].as_u64()
    };
    match typ {
        "seallink-grant/1" => {
            window(p)
                && (p["revocation"]["mode"] != "window_only"
                    || p["not_after_height"]
                        .as_u64()
                        .unwrap_or(0)
                        .saturating_sub(p["not_before_height"].as_u64().unwrap_or(0))
                        <= 12)
        }
        "seallink-credential/1" => window(p),
        "seallink-contract/1" => {
            window(&p["window"])
                && inc(&p["machine_clause_indices"])
                && p["machine_clause_indices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .all(|x| {
                        x.as_u64().unwrap_or(u64::MAX)
                            < p["clause_commitments"].as_array().map_or(0, |v| v.len()) as u64
                    })
        }
        "seallink-notary/1" => inc(&p["details"]["disclosed_clause_indices"]),
        "seallink-receipt/1" => p["settlements"].as_array().into_iter().flatten().all(|v| {
            let n = |k: &str| v[k].as_str().and_then(|s| s.parse::<u128>().ok());
            match (n("reserved"), n("settled"), n("released")) {
                (Some(a), Some(b), Some(c)) => a == b + c,
                _ => false,
            }
        }),
        _ => true,
    }
}
fn globhost(u: &url::Url, c: &Catalog) -> bool {
    let Some(h) = u.host() else { return false };
    let host = h.to_string();
    let s = host.trim_matches(['[', ']']);
    if s.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        || s.trim_end_matches('.').ends_with(".localhost")
    {
        return false;
    }
    let ip = s
        .parse::<IpAddr>()
        .ok()
        .or_else(|| match url::Host::parse(s).ok()? {
            url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        });
    if let Some(ip) = ip {
        for a in c.locators["ssrf_protection_rules"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| k.starts_with("block_"))
            .flat_map(|(_, v)| v.as_array().into_iter().flatten())
        {
            if a.as_str()
                .and_then(|s| s.parse::<ipnet::IpNet>().ok())
                .is_some_and(|p| p.contains(&ip))
            {
                return false;
            }
        }
        // Additional documentation, benchmarking and special-use prefixes covered
        // by the registry's deny-all-non-globally-reachable rule.
        for prefix in [
            "192.0.2.0/24",
            "192.88.99.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
            "2001:2::/48",
            "2001:10::/28",
            "2001:20::/28",
            "3fff::/20",
        ] {
            if prefix
                .parse::<ipnet::IpNet>()
                .is_ok_and(|p| p.contains(&ip))
            {
                return false;
            }
        }
    }
    true
}
fn relay(s: &str, c: &Catalog) -> bool {
    s.starts_with("wss://")
        && !s.contains('\\')
        && url::Url::parse(s)
            .is_ok_and(|u| u.username().is_empty() && u.password().is_none() && globhost(&u, c))
}
fn locator(s: &str, c: &Catalog) -> bool {
    let Some((k, tail)) = s.split_once(':') else {
        return false;
    };
    if c.locators["forbidden_schemes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|v| v == k)
    {
        return false;
    }
    let known = c.locators["allowed_schemes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|v| v["scheme"] == k);
    if !known {
        return true;
    }
    let Ok(u) = url::Url::parse(s) else {
        return false;
    };
    let hex = |x: &str, len: usize| {
        x.len() == len
            && x.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    match k {
        "https" | "sftp" | "blossom" => {
            tail.starts_with("//")
                && globhost(&u, c)
                && u.port() != Some(0)
                && u.username().is_empty()
                && u.password().is_none()
                && (k != "blossom"
                    || u.query().is_none()
                        && u.fragment().is_none()
                        && u.path().strip_prefix('/').is_some_and(|p| hex(p, 64)))
        }
        "ipfs" => tail
            .strip_prefix("//")
            .and_then(|t| t.split('/').next())
            .and_then(|h| cid::Cid::try_from(h).ok())
            .is_some_and(|c| c.version() == cid::Version::V1),
        "seallink" => tail.strip_prefix("//").is_some_and(|t| {
            !t.is_empty()
                && t.as_bytes()[0].is_ascii_alphanumeric()
                && t.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_-".contains(&b))
        }),
        "magnet" => {
            let mut xt = false;
            for (k, v) in u.query_pairs() {
                if matches!(
                    k.to_ascii_lowercase().as_str(),
                    "tr" | "ws" | "xs" | "as" | "x.pe"
                ) {
                    return false;
                }
                if k == "xt" {
                    xt |= v.strip_prefix("urn:btmh:1220").is_some_and(|n| hex(n, 64))
                        || v.strip_prefix("urn:btih:").is_some_and(|n| {
                            hex(n, 40)
                                || n.len() == 32
                                    && n.bytes().all(|c| {
                                        c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)
                                    })
                        })
                }
            }
            xt
        }
        "nostr" => {
            use bech32::primitives::decode::CheckedHrpstring;
            let Ok(b) = CheckedHrpstring::new::<bech32::Bech32>(tail) else {
                return false;
            };
            let data: Vec<_> = b.byte_iter().collect();
            let hrp = b.hrp().to_string();
            if matches!(hrp.as_str(), "note" | "npub") {
                return data.len() == 32;
            }
            if !matches!(hrp.as_str(), "nevent" | "naddr" | "nprofile") {
                return false;
            }
            let mut data = &data[..];
            let mut primary = false;
            while data.len() >= 2 {
                let (t, l) = (data[0], data[1] as usize);
                let Some(v) = data.get(2..2 + l) else {
                    return false;
                };
                if t == 0 {
                    primary |= hrp == "naddr" || l == 32
                }
                if t == 1 && !std::str::from_utf8(v).is_ok_and(|s| relay(s, c)) {
                    return false;
                }
                data = &data[2 + l..];
            }
            data.is_empty() && primary
        }
        _ => false,
    }
}
fn sorted(v: &Value) -> bool {
    v.as_array().is_some_and(|a| {
        a.windows(2).all(|w| match (w[0].as_str(), w[1].as_str()) {
            (Some(a), Some(b)) => a.encode_utf16().lt(b.encode_utf16()),
            _ => false,
        })
    })
}
fn threshold(v: &Value) -> bool {
    v["m"]
        .as_u64()
        .is_some_and(|m| m > 0 && v["pks"].as_array().is_some_and(|p| m <= p.len() as u64))
        && sorted(&v["pks"])
}
fn script(v: &Value) -> bool {
    if !v.is_object() {
        return true;
    }
    if v["kind"] == "multisig" || v.get("pks").is_some() {
        if !threshold(v) {
            return false;
        }
    }
    let keys = &v["keys"];
    if keys.get("a").is_some() && canonical(&keys["a"]) >= canonical(&keys["b"]) {
        return false;
    }
    let mut seen = HashSet::new();
    let mut add = |v: &Value| {
        v.as_str()
            .and_then(|s| s.get(2..))
            .is_some_and(|x| seen.insert(x.to_string()))
    };
    if let Some(a) = v["pks"].as_array() {
        if !a.iter().all(&mut add) {
            return false;
        }
    }
    if let Some(m) = keys.as_object() {
        for x in m.values() {
            if let Some(a) = x["pks"].as_array() {
                if !threshold(x) || !a.iter().all(&mut add) {
                    return false;
                }
            } else if !add(x) {
                return false;
            }
        }
    }
    true
}
fn quota(v: &Value) -> bool {
    let mut seen = HashSet::new();
    v.as_array().into_iter().flatten().all(|x| {
        seen.insert(canonical(&json!([
            x["kind"],
            x["resource"],
            x["unit"],
            x["window"]
        ])))
    })
}
fn cap(v: &Value, c: &Catalog) -> bool {
    if !quota(&v["quotas"]) {
        return false;
    }
    if let Some(a) = c.actions["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["action"] == v["action"])
    {
        let allowed = &a["allowed_where_predicates"];
        return v["where"]
            .as_object()
            .into_iter()
            .flatten()
            .all(|(arg, p)| {
                p.as_object().into_iter().flatten().all(|(k, _)| {
                    allowed[arg]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|s| s == k.as_str())
                })
            });
    }
    true
}
pub(super) fn check(
    c: &Catalog,
    typ: &str,
    doc: &Value,
    p: &Value,
    cfg: &Value,
    items: &[(String, &Value)],
) -> Result<(), String> {
    if !module_enabled(cfg, "webauthn-fido2") && fido_use(doc) {
        return Err("ACTION_UNSUPPORTED".into());
    }
    if !integers(typ, p) {
        return Err("WIRE_INTEGER".into());
    }
    if items
        .iter()
        .any(|(k, v)| k == "LocatorUri" && !locator(v.as_str().unwrap_or(""), c))
    {
        return Err("WIRE_STRING".into());
    }
    let mut key_ok = true;
    for (k, v) in items {
        let alg = match k.as_str() {
            "XOnlyPubkey64" => "bip340",
            "P256Pubkey66" => "p256",
            "Ed25519Pubkey64" => "ed25519",
            "X25519Pubkey64" => "x25519",
            "CompressedPubkey66" => "compressed",
            "DeviceSignatureSet" => {
                let a = v["policy"]["alg"].as_str().unwrap_or("bip340");
                for e in v["sigs"].as_array().into_iter().flatten() {
                    key_ok &= crypto::key(a, &crypto::bytes(&e["pk"]))
                }
                continue;
            }
            _ => continue,
        };
        key_ok &= crypto::key(alg, &crypto::bytes(v));
    }
    if !key_ok {
        return Err("WIRE_KEY".into());
    }
    if items.iter().any(|(k, v)| {
        matches!(k.as_str(), "ThresholdPolicy" | "DeviceThresholdPolicy") && !threshold(v)
    }) {
        return Err("WIRE_SIGNATURE".into());
    }
    let digest = tagged(typ, &canonical(p));
    if let Some(s) = doc.get("signatures") {
        if matches!(typ, "seallink-auth-challenge/1" | "seallink-auth-upgrade/1")
            && s["policy"]["alg"]
                .as_str()
                .is_some_and(|a| a.starts_with("fido2-"))
            && s["policy"]["rp_id"] != p["rp_id"]
        {
            return Err("WIRE_SIGNATURE".into());
        }
        // External authority is applied by the domain verifier. If supplied here
        // it is a hard equality requirement, never a fallback on mismatch.
        crypto::signatures(
            s,
            cfg.get("expected_policy").unwrap_or(&s["policy"]),
            &digest,
            cfg,
        )?;
    }
    if let Some(a) = doc["guardian_approvals"].as_array() {
        let mut signers = HashSet::new();
        let mut names = HashSet::new();
        if !a
            .windows(2)
            .all(|r| r[0]["slot"].as_u64() < r[1]["slot"].as_u64())
        {
            return Err("WIRE_SIGNATURE".into());
        }
        for e in a {
            if e["revision"] != p["guardian_context"]["revision"] {
                return Err("GUARDIAN_QUORUM_UNMET".into());
            }
            let mut data = digest.clone();
            data.extend_from_slice(
                &(e["slot"].as_u64().ok_or("WIRE_MEMBER")? as u32).to_be_bytes(),
            );
            data.extend_from_slice(e["guardian_name"].as_str().ok_or("WIRE_MEMBER")?.as_bytes());
            let s = &e["signatures"];
            crypto::signatures(
                s,
                &s["policy"],
                &tagged("seallink-guardian-approval/1", &data),
                cfg,
            )?;
            if !names.insert(&e["guardian_name"])
                || !s["sigs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .all(|sig| signers.insert(&sig["pk"]))
            {
                return Err("GUARDIAN_INACTIVE".into());
            }
        }
    }
    for (k, v) in items {
        match k.as_str() {
            "ConstraintPredicate" => {
                for op in ["in", "not_in"] {
                    if v.get(op).is_some() && !sorted(&v[op]) {
                        return Err("WIRE_CONSTRAINT".into());
                    }
                }
                if let Some(r) = v["range"].as_array() {
                    let n = |i: usize| {
                        r.get(i)
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u64>().ok())
                    };
                    if n(0) > n(1) {
                        return Err("WIRE_CONSTRAINT".into());
                    }
                }
            }
            "Capability" if !cap(v, c) => return Err("WIRE_CONSTRAINT".into()),
            _ => {}
        }
    }
    if typ == "seallink-session-open/1" && !quota(&p["quotas"]) {
        return Err("WIRE_CONSTRAINT".into());
    }
    if items.iter().any(|(k, v)| {
        matches!(
            k.as_str(),
            "ScriptPolicy"
                | "OwnerScriptPolicy"
                | "ContractSealScriptPolicy"
                | "BranchKeySpec"
                | "SingleUseScriptPolicy"
        ) && !script(v)
    }) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    if typ == "seallink-tier2-name-history/1"
        && [
            &p["cursor_owner_policy"],
            &p["next_cursor"]["owner_policy"],
            &p["final_owner_policy"],
        ]
        .iter()
        .any(|x| x["kind"] == "branch")
    {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    Ok(())
}
