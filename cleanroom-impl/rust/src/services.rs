//! SPEC-07 service cut-over and screening; SPEC-06 §5 bearer authorization.
//! An incomplete dependency never becomes ADMIT, and no bearer secret is logged.
use crate::{journal, ledger, verifier as v, wire};
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::path::Path;
type R<T> = Result<T, String>;
const INC: &str = "incomplete verifier path";
fn ok(b: bool, e: &str) -> R<()> {
    if b { Ok(()) } else { Err(e.into()) }
}
fn s(x: &V) -> &str {
    x.as_str().unwrap_or("")
}
fn a(x: &V) -> &[V] {
    x.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn hash(x: &V) -> String {
    hex::encode(Sha256::digest(wire::canonical(x)))
}
fn opt<'a>(i: &'a V, cfg: &'a V, k: &str) -> &'a V {
    i.get(k).unwrap_or(&cfg[k])
}
fn depth(i: &V, cfg: &V) -> u64 {
    opt(i, cfg, "operator_min_depth")
        .as_u64()
        .unwrap_or(1)
        .max(1)
}
fn live(env: &V, chain: &V) -> R<()> {
    let p = &env["payload"];
    ok(
        p["network"] == chain["network"] && p["genesis"] == chain["genesis"],
        "CHAIN_MISMATCH",
    )
}
fn object(root: &Path, e: &V, t: &str, cfg: &V) -> R<()> {
    let mut ctx = cfg.clone();
    ctx["expected_type"] = t.into();
    wire::verify(root, &wire::canonical(e), &ctx)
}
fn authorized(root: &Path, env: &V, t: &str, policy: &V, cfg: &V) -> R<()> {
    let mut ctx = cfg.clone();
    ctx["expected_policy"] = policy.clone();
    object(root, env, t, &ctx)
}
fn enabled(cfg: &V, m: &str) -> bool {
    a(&cfg["enabled_modules"]).iter().any(|v| v == m)
}
fn pinned(i: &V, b: &V, k: &str) -> R<V> {
    if let (Some(x), Some(y)) = (i.get(k), b.get(k)) {
        ok(x == y, "SERVICE_MIGRATION_INVALID")?
    }
    i.get(k)
        .or_else(|| b.get(k))
        .cloned()
        .ok_or_else(|| "SERVICE_MIGRATION_INVALID".into())
}
fn migration(root: &Path, i: &V, cfg: &V) -> R<String> {
    let bad = "SERVICE_MIGRATION_INVALID";
    let c = &i["chain"];
    let env = &i["migration"];
    let p = &env["payload"];
    object(root, env, "seallink-migration/1", cfg)?;
    ok(c.is_object(), bad)?;
    live(env, c)?;
    let mode = i["mode"].as_str().unwrap_or("activate");
    ok(matches!(mode, "stage" | "activate"), bad)?;
    if mode == "activate" || i.get("local_executor_pin").is_some() {
        ok(
            i["local_executor_pin"] == p["dest_executor"],
            "GRANT_EXECUTOR_MISMATCH",
        )?
    }
    let b = &i["export_bundle"];
    ok(
        wire::schema_valid(
            root,
            "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
            b,
        )?,
        bad,
    )?;
    let man = v::bound_manifest(root, c, &p["source_executor"], i, cfg)?;
    let key = &man["service"]["receipt_key"];
    ok(key.is_string(), bad)?;
    let pk = json!({"m":1,"pks":[key]});
    authorized(root, env, "seallink-migration/1", &pk, cfg)?;
    let inv = &b["inventory"];
    ok(
        hash(inv) == p["inventory_sha256"]
            && inv["holder_name"] == p["holder"]["name"]
            && inv["migration_id"] == p["migration_id"]
            && inv["service_type"] == p["service_type"],
        bad,
    )?;
    let prohibited = [
        "application/x-pem-file",
        "application/pkcs8",
        "application/x-pkcs12",
        "application/x-x509-key",
        "application/vnd.seallink.secret",
    ];
    for item in a(&inv["items"]) {
        let path = s(&item["path"]).to_lowercase();
        let media = s(&item["media_type"])
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        ok(
            !prohibited.contains(&media.as_str())
                && ![".seallink/", "seallink-secrets/", "secrets/", "keys/"]
                    .iter()
                    .any(|k| path.starts_with(k))
                && ![
                    ".pem",
                    ".key",
                    ".p12",
                    ".pfx",
                    ".jks",
                    ".keystore",
                    ".seed",
                    ".mnemonic",
                    ".env",
                ]
                .iter()
                .any(|k| path.ends_with(k)),
            bad,
        )?;
    }
    ok(
        b["source_journal_pos"] == p["journal_pos"]
            && b["source_journal_commitment"] == p["journal_commitment"],
        bad,
    )?;
    if mode == "stage" {
        return Ok("ADMIT".into());
    }
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    let f = &b["fencing_statement"];
    let fp = &f["payload"];
    let fs = &fp["subject"];
    ok(!f.is_null(), bad)?;
    authorized(root, f, "seallink-statement/1", &pk, cfg).map_err(|_| bad)?;
    ok(
        live(f, c).is_ok()
            && fp["issuer"] == p["source_executor"]
            && fp["statement_kind"] == "migration-fence"
            && fp["not_before"].as_u64().is_some_and(|n| n <= now)
            && fp["not_after"].as_u64().is_some_and(|n| now < n)
            && [
                "migration_id",
                "holder",
                "dest_executor",
                "inventory_sha256",
            ]
            .iter()
            .all(|k| fs[*k] == p[*k])
            && fs["source_journal_pos"] == b["source_journal_pos"]
            && fs["source_journal_commitment"] == b["source_journal_commitment"],
        bad,
    )?;
    for seal in a(&fs["predecessor_grant_seals"]) {
        let tx = &c["txs"][s(&seal["txid"])];
        v::confirmed(c, tx, depth(i, cfg), bad).map_err(|_| bad)?;
        let idx = seal["vout"].as_u64().ok_or(bad)?;
        let out = if tx["outputs"].is_array() {
            &tx["outputs"][idx as usize]
        } else {
            &tx["outputs"][idx.to_string()]
        };
        let (spk, _) = ledger::compile(&seal["script_policy"]).map_err(|_| bad)?;
        ok(out["script_pubkey_hex"] == hex::encode(spk), bad)?;
        let spender = &c["txs"][out["spent_by_txid"].as_str().ok_or(bad)?];
        v::confirmed(c, spender, depth(i, cfg), bad).map_err(|_| bad)?;
        ok(
            a(&spender["inputs"])
                .iter()
                .any(|x| x["prev_txid"] == seal["txid"] && x["prev_vout"] == seal["vout"]),
            bad,
        )?;
    }
    let oid = v::bound_origin_id(root, c, &p["holder"], i, cfg)?;
    if let Some(bundle) = i.get("origin_bundle") {
        ok(
            oid.is_string() && hash(&bundle["origin"]["payload"]) == oid,
            "ORIGIN_BINDING_INVALID",
        )?;
    }
    let assent = pinned(i, b, "holder_assent")?;
    let ap = &assent["payload"];
    let id = hash(p);
    object(root, &assent, "seallink-assent/1", cfg).map_err(|_| bad)?;
    ok(
        live(&assent, c).is_ok()
            && ap["target_type"] == "seallink-migration/1"
            && ap["target_id"] == id
            && ap["party_name"] == p["holder"]["name"]
            && ap["issued_at"].as_u64().is_some_and(|n| n <= now)
            && ap["expires_at"].as_u64().is_some_and(|n| now < n),
        bad,
    )?;
    let holder = v::bound_manifest(root, c, &p["holder"], i, cfg)?;
    ok(
        a(&holder["providers"])
            .iter()
            .any(|q| q["service_type"] == p["service_type"] && q["provider"] == p["dest_executor"]),
        "SERVICE_PROVIDER_UNBOUND",
    )?;
    let accept = pinned(i, b, "dest_accept_stmt")?;
    let ac = &accept["payload"];
    ok(
        ac["statement_kind"] == "migration-accept"
            && ac["issuer"] == p["dest_executor"]
            && [
                "migration_id",
                "holder",
                "source_executor",
                "inventory_sha256",
            ]
            .iter()
            .all(|k| ac["subject"][*k] == p[*k])
            && ac["not_before"].as_u64().is_some_and(|n| n <= now)
            && ac["not_after"].as_u64().is_some_and(|n| now < n),
        bad,
    )?;
    object(root, &accept, "seallink-statement/1", cfg).map_err(|_| bad)?;
    live(&accept, c)?;
    v::bound_role(
        root,
        c,
        &p["dest_executor"],
        "grant",
        &accept["signatures"]["policy"],
        i,
        cfg,
    )?;
    let journal = &i["journal"];
    journal::continuity(journal)?;
    ok(
        journal["migrations_applied"]
            .get(s(&p["migration_id"]))
            .is_none()
            && !a(&journal["migrations_applied"])
                .iter()
                .any(|x| x == &p["migration_id"] || x["migration_id"] == p["migration_id"]),
        bad,
    )?;
    // SERVICES-02: migration does not name the autonomous holder's authoritative
    // assent role. All proof bytes alone cannot supply that missing decision.
    Err(INC.into())
}

fn closures(j: &V) -> Vec<&V> {
    let mut o: Vec<_> = a(&j["closures"]).iter().collect();
    o.extend(
        j["closures"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values()),
    );
    for k in ["entries", "initial_entries"] {
        o.extend(
            a(&j[k])
                .iter()
                .filter(|x| x["kind"] == "closure")
                .map(|e| &e["body"]),
        )
    }
    o
}
fn closed(j: &V, g: &V, r: u64, h: u64) -> R<()> {
    let p = &g["payload"];
    let id = hash(p);
    let pin = &p["issuer"];
    let seal = &p["revocation"]["seal"];
    let mut retired = false;
    let mut compromised = false;
    let mut stopped = false;
    for entry in closures(j) {
        let sub = &entry["subject"];
        if sub["subject_kind"] == "role"
            && sub["name"] == pin["name"]
            && sub["registration"] == pin["registration"]
            && sub["role"] == "grant"
            && sub["policy_sha256"] == hash(&pin["role_policy"])
        {
            compromised |= entry["cause"] == "CRED_ISSUER_CLOSED"
                && sub["cutoff_height"].as_u64().is_some_and(|n| h >= n);
            retired |= entry["cause"] == "NAME_ROLE_CHANGED"
                && sub["retired_before_height"].as_u64().is_some_and(|n| r < n)
        }
        stopped |= sub["subject_kind"] == "grant" && sub["subject_id"] == id
            || sub["subject_kind"] == "seal"
                && sub["outpoint"]["txid"] == seal["txid"]
                && sub["outpoint"]["vout"] == seal["vout"];
    }
    ok(!compromised, "CRED_ISSUER_CLOSED")?;
    ok(!retired, "NAME_ROLE_CHANGED")?;
    ok(
        !stopped
            && j["closures"].get(&id).is_none()
            && j["closures"].get(format!("grant:{id}")).is_none(),
        "SEAL_SPENT",
    )
}
fn common_grant(root: &Path, g: &V, step: &V, i: &V, cfg: &V, j: &V) -> R<()> {
    let c = &i["chain"];
    let p = &g["payload"];
    let pin = &p["issuer"];
    object(root, g, "seallink-grant/1", cfg)?;
    live(g, c)?;
    v::observation(c, i, cfg, false)?;
    journal::continuity(j)?;
    if j.get("network").is_some() {
        ok(
            j["network"] == c["network"] && j["genesis"] == c["genesis"],
            "JOURNAL_LOST",
        )?
    }
    let h = c["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    let r = c["blocks"][s(&p["recent_block"])]
        .as_u64()
        .ok_or("CHAIN_RECENCY_INVALID")?;
    closed(j, g, r, h)?;
    if g.get("guardian_approvals").is_some() || p.get("parent").is_some() {
        return Err(INC.into());
    }
    let mut o = i.clone();
    o["recent_block_height"] = r.into();
    o["anchor_height"] = h.into();
    o["resolve_at_tip"] = true.into();
    o["issuer_pin"] = pin.clone();
    o["envelope"] = g.clone();
    o["role"] = "grant".into();
    v::bound_origin_gate(root, c, pin, &o, cfg, true)?;
    v::bound_role(root, c, pin, "grant", &pin["role_policy"], &o, cfg)?;
    v::run("issuer_role", &o, cfg, root).ok_or(INC)??;
    ok(
        p["not_before_height"]
            .as_u64()
            .is_some_and(|n| r <= n && n <= h)
            && p["not_after_height"].as_u64().is_some_and(|n| h < n)
            && p["not_after_unix"].as_u64().is_none_or(|n| now < n),
        "GRANT_WINDOW_CLOSED",
    )?;
    if let Some(id) = p.get("contract_id") {
        let env = i
            .get("contract")
            .or_else(|| i.get("contract_env"))
            .ok_or("CONTRACT_NOT_PRESENTED")?;
        let cp = &env["payload"];
        ok(hash(cp) == *id, "CONTRACT_ID_MISMATCH")?;
        object(root, env, "seallink-contract/1", cfg)?;
        live(env, c)?;
        for k in [cp] {
            if let Some(f) = k.get("framework_id") {
                let fenv = i
                    .get("framework_contract")
                    .or_else(|| i.get("framework_contract_env"))
                    .ok_or("CONTRACT_NOT_PRESENTED")?;
                ok(hash(&fenv["payload"]) == *f, "CONTRACT_ID_MISMATCH")?;
                object(root, fenv, "seallink-contract/1", cfg)?;
            }
        }
        ok(
            cp["window"]["not_before_height"]
                .as_u64()
                .is_none_or(|a| a <= h)
                && cp["window"]["not_after_height"]
                    .as_u64()
                    .is_none_or(|a| h < a)
                && cp["window"]["not_after_unix"]
                    .as_u64()
                    .is_none_or(|a| now < a),
            "GRANT_WINDOW_CLOSED",
        )?;
        v::seal(c, &cp["seal"], depth(i, cfg), None)?;
        if !a(&cp["machine_clause_indices"]).is_empty() && a(&i["disclosed_clauses"]).is_empty() {
            return Err("CONTRACT_TERMS_MISMATCH".into());
        }
        return Err(INC.into()); // Whole contract/framework party- and anchor-aware verification is required.
    }
    let ah = v::root_anchor(root, c, g, step, cfg)?;
    let expiry = a(&c["names"][s(&pin["name"])]["updates"])
        .iter()
        .filter_map(|u| u["confirmed_height"].as_u64())
        .filter(|&h| h <= ah)
        .max()
        .and_then(|h| h.checked_add(if c["network"] == "regtest" { 30 } else { 36000 }))
        .ok_or("NAME_HISTORY_UNAVAILABLE")?;
    ok(
        p["not_after_height"].as_u64().is_some_and(|n| n <= expiry),
        "GRANT_WINDOW_CLOSED",
    )?;
    v::seal(
        c,
        &p["revocation"]["seal"],
        depth(i, cfg).max(p["min_depth"].as_u64().unwrap_or(1)),
        None,
    )
}
fn federation(root: &Path, i: &V, cfg: &V, j: &mut V) -> R<String> {
    let bad = "FEDERATION_POLICY_DENIED";
    let c = &i["chain"];
    let g = &i["grant"];
    let p = &g["payload"];
    let rc = &p["recipient"];
    let ctx = &i["peer_ctx"];
    let pol = &i["policy"];
    ok(c.is_object() && j.is_object(), bad)?;
    object(root, g, "seallink-grant/1", cfg)?;
    ok(
        p["executor"].is_object() && p.get("executor_ref").is_none(),
        bad,
    )?;
    if pol.get("local_executor").is_some() {
        ok(
            pol["local_executor"] == p["executor"],
            "GRANT_EXECUTOR_MISMATCH",
        )?
    }
    ok(
        p["revocation"]["mode"] == "seal" && p["revocation"]["kind"] != "single_use",
        bad,
    )?;
    let phase = s(&ctx["phase"]);
    ok(matches!(phase, "screening" | "pii_disclosure"), bad)?;
    let mut opts = i.clone();
    for (k, v) in ctx.as_object().into_iter().flatten() {
        opts[k] = v.clone()
    }
    let mut step = json!({"grant_id":hash(p),"issuance_txid":ctx["issuance_txid"]});
    if let Some(proof) = ctx.get("batch_proof") {
        step["batch_proof"] = proof.clone()
    }
    common_grant(root, g, &step, &opts, cfg, j)?;
    if phase == "screening" {
        ok(
            ctx["peer_id"].is_string()
                && a(&pol["trusted_peers"]).contains(&ctx["peer_id"])
                && (rc["mode"] != "name" || rc["name"] == ctx["peer_id"]),
            bad,
        )?;
        ok(
            a(&p["capabilities"])
                .iter()
                .all(|x| !a(&x["quotas"]).is_empty()),
            bad,
        )?;
        if let Some(n) = pol["peer_min_tier"].as_u64() {
            ok(ctx["peer_tier"].as_u64().is_some_and(|x| x >= n), bad)?
        }
        // Explicit classification and peer-specific charging cannot be inferred
        // from the action string or an arbitrary peer-supplied assertion.
        return Err(INC.into());
    }
    let command = &ctx["approval_command"];
    let ap = &command["payload"];
    let args = &ap["arguments"];
    ok(
        rc["mode"] == "name"
            && ap["command"] == "approve-pii-disclosure"
            && ap["level"] == 2
            && ap["owner"] == p["issuer"]["name"]
            && args["route_mode"] == "direct"
            && args["grant_id"] == hash(p)
            && args["recipient_name"] == rc["name"]
            && args["fields_sha256"].is_string()
            && args["fields_sha256"] == ctx["fields_sha256"],
        bad,
    )?;
    ok(
        ap["target_executor"] == p["executor"]["name"],
        "DEVICE_UNAUTHORIZED",
    )?;
    let hops = a(&ctx["route_hops"]);
    ok(
        hops.len() == 1 && hops[0]["actor"] == rc["name"] && hops[0]["role"] == "counterparty",
        bad,
    )?;
    let mut o = opts;
    o["command"] = command.clone();
    o["expected_target_executor"] = p["executor"]["name"].clone();
    o["is_foreign_service"] = false.into();
    o["owner_manifest"] = v::bound_manifest(root, c, &p["issuer"], &o, cfg)?;
    v::auth_with_journal("owner_command", &o, cfg, root, j).ok_or(INC)?
}
pub fn run(root: &Path, runner: &str, i: &V, cfg: &V) -> Option<R<String>> {
    let m = match runner {
        "migration" => "service-migration",
        "federation" => "federated-screening",
        "bearer_session" | "session_lifecycle" | "session_open" => "bearer-sessions",
        _ => return None,
    };
    let mut cfg = cfg.clone();
    if let Some(v) = i.get("enabled_modules") {
        cfg["enabled_modules"] = v.clone()
    }
    if !enabled(&cfg, m) {
        return Some(Err("ACTION_UNSUPPORTED".into()));
    }
    let mut j = i["journal"].clone();
    let before = j["pos"].as_u64().unwrap_or(0);
    let result = match runner {
        "migration" => migration(root, i, &cfg),
        "federation" => federation(root, i, &cfg, &mut j),
        "session_open" => session_open(root, i, &cfg, &mut j).map(|p| p.0),
        "session_lifecycle" => lifecycle(root, i, &cfg, &mut j),
        "bearer_session" => bearer(root, i, &cfg, &mut j),
        _ => return None,
    };
    if i["expect_zero_writes"] == true && j["pos"].as_u64().unwrap_or(0) != before {
        return Some(Err("journal unexpectedly advanced".into()));
    }
    if matches!(&result,Err(e) if e==INC) {
        None
    } else {
        Some(result)
    }
}

fn actions(root: &Path) -> R<V> {
    serde_json::from_slice(
        &std::fs::read(root.join("registry/actions.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
fn registered<'a>(r: &'a V, id: &V) -> R<&'a V> {
    a(&r["actions"])
        .iter()
        .find(|x| x["action"] == *id)
        .ok_or_else(|| "ACTION_UNSUPPORTED".into())
}
fn exacthex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn secret() -> R<String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(b))
}
fn qsame(x: &V, y: &V) -> bool {
    ["kind", "resource", "unit", "window"]
        .iter()
        .all(|k| x[*k] == y[*k])
}
fn uint(v: &V) -> R<u64> {
    v.as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| "WIRE_INTEGER".into())
}
fn quota_bind(cap: &V, registry: &V, session: &V) -> R<()> {
    for need in a(&registry["required_quotas"]) {
        for qs in [&cap["quotas"], session] {
            ok(
                a(qs).iter().any(|q| {
                    q["resource"] == cap["target"]
                        && q["kind"] == need["kind"]
                        && q["unit"] == need["unit"]
                }),
                "QUOTA_EXCEEDED",
            )?;
        }
    }
    Ok(())
}
fn candidate_sessions(j: &V) -> Vec<V> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in j["sessions"].as_object().into_iter().flatten() {
        let mut v = v.clone();
        if v.get("token_sha256").is_none() {
            v["token_sha256"] = k.clone().into()
        }
        map.insert(v["session_id"].as_str().unwrap_or(k).to_owned(), v);
    }
    for k in ["initial_entries", "entries"] {
        for e in a(&j[k]) {
            if e["kind"] == "session-state" {
                let mut b = e["body"].clone();
                b["exp"] = b["expires_at"].clone();
                b["closed"] = (b["op"] == "close").into();
                map.insert(s(&b["session_id"]).into(), b);
            }
        }
    }
    map.into_values().collect()
}
fn session_actor(root: &Path, i: &V, cfg: &V, request: &V, grant: &V) -> R<()> {
    let rc = &grant["payload"]["recipient"];
    let b = &i["bundle"];
    let c = &i["chain"];
    let mut binding = rc.clone();
    if rc["mode"] == "name" {
        ok(b["recipient_manifest"].is_object(), "MANIFEST_UNAVAILABLE")?;
        ok(b["recipient_auth_proof"].is_object(), "AUTH_KEY_UNPINNED")?;
        let mut o = i.clone();
        o["owner_name"] = rc["name"].clone();
        o["expected_registration"] = rc["registration"].clone();
        o["expected_owner_policy"] = rc["owner_policy"].clone();
        o["owner_manifest"] = b["recipient_manifest"].clone();
        o["entry_proof"] = b["recipient_auth_proof"].clone();
        o["set_kind"] = "auth".into();
        let bound = v::bound_manifest(root, c, rc, &o, cfg)?;
        ok(bound == b["recipient_manifest"], "MANIFEST_MISMATCH")?;
        v::run("set_entry", &o, cfg, root).ok_or(INC)??;
        binding = b["recipient_auth_proof"]["entry"].clone();
        let rank = |x: &V| match x.as_str() {
            Some("uv") => 3,
            Some("up") => 2,
            Some("declared") => 1,
            _ => 0,
        };
        ok(
            rank(&binding["presence"]) >= rank(&rc["min_presence"]),
            "WIRE_SIGNATURE",
        )?;
    }
    let mut policy = if rc["mode"] == "group" {
        rc["policy"].clone()
    } else {
        json!({"m":1,"pks":[binding["key"]]})
    };
    if rc["mode"] != "group" {
        for k in ["alg", "rp_id"] {
            if let Some(x) = binding.get(k) {
                policy[k] = x.clone()
            }
        }
    }
    let mut conf = cfg.clone();
    conf["required_presence"] = binding["presence"].clone();
    authorized(root, request, "seallink-session-open/1", &policy, &conf)
}
fn path_grants<'a>(b: &'a V, path: &V) -> R<Vec<&'a V>> {
    let gs = a(&b["grants"]);
    ok(
        !gs.is_empty() && gs.len() == a(path).len(),
        "CHAIN_FRAME_INVALID",
    )?;
    a(path)
        .iter()
        .map(|s| {
            gs.iter()
                .find(|x| hash(&x["payload"]) == s["grant_id"])
                .ok_or_else(|| "CHAIN_FRAME_INVALID".into())
        })
        .collect()
}
fn concrete(root: &Path, c: &V, p: &V, cap: &V, exec: &V, opts: &V, cfg: &V) -> R<()> {
    let ex = &p["executor"];
    let sel = &p["executor_ref"];
    if ex.is_object() {
        ok(
            ex["name"] == exec["name"] && ex["key"] == exec["key"],
            "GRANT_EXECUTOR_MISMATCH",
        )?
    }
    let act = s(&cap["action"]);
    ok(
        a(&exec["actions"]).contains(&cap["action"]),
        "ACTION_UNSUPPORTED",
    )?;
    if !act.starts_with("mail/") {
        return Err(INC.into());
    }
    let t = s(&cap["target"]);
    let (owner, label) = t
        .strip_prefix("mailbox:")
        .and_then(|v| v.rsplit_once(':'))
        .ok_or("GRANT_TARGET_UNAUTHORIZED")?;
    ok(p["issuer"]["name"] == owner, "GRANT_TARGET_UNAUTHORIZED")?;
    if sel.is_object() {
        ok(
            sel["provider_of"] == owner && sel["service_type"] == "mail" && sel["label"] == label,
            "GRANT_EXECUTOR_MISMATCH",
        )?
    }
    let m = v::bound_manifest(root, c, &p["issuer"], opts, cfg)?;
    ok(
        exec["pin"].is_object()
            && a(&m["providers"]).iter().any(|q| {
                q["service_type"] == "mail" && q["label"] == label && q["provider"] == exec["pin"]
            }),
        "SERVICE_PROVIDER_UNBOUND",
    )?;
    Ok(())
}
fn merge(i: &V, b: &V, j: &V) -> V {
    let mut o = i.clone();
    o["journal"] = j.clone();
    for k in [
        "manifests",
        "origin_bundle",
        "origin_bundles_by_oid",
        "contract",
        "framework_contract",
        "disclosed_clauses",
    ] {
        if let Some(v) = b.get(k) {
            o[k] = v.clone()
        }
    }
    o
}
fn cutoff(p: &V, exp: u64) -> R<()> {
    ok(
        p["not_after_unix"].as_u64().is_none_or(|t| exp <= t),
        "SESSION_INVALID",
    )
}
fn session_open(root: &Path, i: &V, cfg: &V, j: &mut V) -> R<(String, Option<String>)> {
    let req = &i["session_open"];
    let q = &req["payload"];
    let c = &i["chain"];
    let b = &i["bundle"];
    let exec = &i["executor_cfg"];
    let bad = "SESSION_INVALID";
    object(root, req, "seallink-session-open/1", cfg)?;
    live(req, c)?;
    let opts = merge(i, b, j);
    let path = &q["proof_path"];
    let grants = path_grants(b, path)?;
    let first = grants[0];
    let g = *grants.last().ok_or(bad)?;
    let p = &g["payload"];
    for g in &grants {
        object(root, g, "seallink-grant/1", cfg)?;
        live(g, c)?;
        ok(
            g["payload"]["revocation"]["mode"] == "seal"
                && g["payload"]["revocation"]["kind"] != "single_use",
            bad,
        )?
    }
    let reg = actions(root)?;
    for cap in a(&p["capabilities"]) {
        ok(
            registered(&reg, &cap["action"])?["allows_bearer_session"] == true,
            bad,
        )?
    }
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    let exp = q["exp"].as_u64().ok_or(bad)?;
    ok(
        q["iat"].as_u64().is_some_and(|t| t <= now) && now < exp && exp.saturating_sub(now) <= 3600,
        bad,
    )?;
    ok(
        q["executor"]["name"] == exec["name"] && q["executor"]["key"] == exec["key"],
        "GRANT_EXECUTOR_MISMATCH",
    )?;
    let key = s(&q["session_id"]);
    let orig = candidate_sessions(j);
    let old = orig.iter().find(|x| x["session_id"] == key);
    if q["op"] != "open" {
        let current = old.ok_or(bad)?;
        ok(
            current["closed"] != true
                && current["grant_id"] == hash(p)
                && current["slot_binding"] == q["slot_binding"],
            bad,
        )?
    }
    if q["op"] == "close"
        && req["signatures"]["policy"] == first["payload"]["issuer"]["role_policy"]
    {
        v::bound_role(
            root,
            c,
            &first["payload"]["issuer"],
            "grant",
            &req["signatures"]["policy"],
            &opts,
            cfg,
        )?;
    } else {
        session_actor(root, &opts, cfg, req, g)?
    }
    for cap in a(&p["capabilities"]) {
        quota_bind(cap, registered(&reg, &cap["action"])?, &q["quotas"])?
    }
    for g in &grants {
        cutoff(&g["payload"], exp)?
    }
    for e in [&b["contract"], &b["framework_contract"]] {
        if e.is_object() {
            cutoff(&e["payload"]["window"], exp)?
        }
    }
    for quota in a(&q["quotas"]) {
        ok(
            a(&p["capabilities"])
                .iter()
                .flat_map(|c| a(&c["quotas"]))
                .any(|x| qsame(x, quota) && uint(&quota["max"]).ok() <= uint(&x["max"]).ok()),
            bad,
        )?;
        if let Some(old) = old {
            ok(
                a(&old["quotas"])
                    .iter()
                    .any(|x| qsame(x, quota) && uint(&quota["max"]).ok() <= uint(&x["max"]).ok()),
                bad,
            )?
        }
    }
    if grants.len() != 1 {
        return Err(INC.into());
    }
    common_grant(root, g, &a(path)[0], &opts, cfg, j)?;
    for cap in a(&p["capabilities"]) {
        concrete(root, c, p, cap, exec, &opts, cfg)?
    }
    if a(&j["entries"])
        .iter()
        .any(|e| e["kind"] == "session-state" && e["body"]["nonce"] == q["nonce"])
    {
        return Err("INVOKE_REPLAY".into());
    }
    let (sid, token, th) = if q["op"] == "open" {
        let token = secret()?;
        let ca = hex::encode(Sha256::digest(token.as_bytes()));
        (secret()?, Some(token), ca)
    } else {
        (
            key.to_owned(),
            None,
            old.and_then(|v| v["token_sha256"].as_str())
                .ok_or(bad)?
                .to_owned(),
        )
    };
    let entry = json!({"session_id":sid,"grant_id":hash(p),"slot_binding":q["slot_binding"],"op":q["op"],"token_sha256":th,"nonce":q["nonce"],"expires_at":exp,"quotas":q["quotas"],"proof_path":path,"root_recent_height":c["blocks"][s(&first["payload"]["recent_block"])],"recorded_at":now});
    journal::append(root, j, "session-state", &entry, cfg)?;
    Ok(("ADMIT".into(), token))
}
fn bearer(root: &Path, i: &V, cfg: &V, j: &mut V) -> R<String> {
    use k256::elliptic_curve::subtle::ConstantTimeEq;
    let bad = "SESSION_INVALID";
    let c = &i["chain"];
    let reg = actions(root)?;
    let action = registered(&reg, &i["action"]).ok();
    let mut conf = cfg.clone();
    if let Some(a) = action {
        conf["risk_class"] = a["risk_class"].clone()
    }
    v::observation(c, i, &conf, false)?;
    journal::continuity(j)?;
    let token = s(&i["token"]);
    ok(exacthex(token), bad)?;
    let sha = hex::encode(Sha256::digest(token.as_bytes()));
    let sessions = candidate_sessions(j);
    let mut it = sessions
        .iter()
        .filter(|v| bool::from(s(&v["token_sha256"]).as_bytes().ct_eq(sha.as_bytes())));
    let session = it.next().ok_or(bad)?;
    let now = c["now"].as_u64().ok_or("CHAIN_CLOCK_ERROR")?;
    ok(
        it.next().is_none()
            && session["closed"] != true
            && session["slot_binding"] == i["slot_binding"]
            && session["exp"].as_u64().is_some_and(|t| now < t),
        bad,
    )?;
    let env = &i["grant_env"];
    let p = &env["payload"];
    ok(
        p["revocation"]["mode"] == "seal" && p["revocation"]["kind"] != "single_use",
        bad,
    )?;
    ok(env.is_object() && hash(p) == session["grant_id"], bad)?;
    object(root, env, "seallink-grant/1", cfg)?;
    live(env, c)?;
    let h = c["tip_height"].as_u64().ok_or("CHAIN_UNHEALTHY")?;
    for g in [env, &i["parent_grant_env"]] {
        if !g.is_null() {
            let gp = &g["payload"];
            ok(
                gp["not_before_height"].as_u64().is_some_and(|n| n <= h)
                    && gp["not_after_height"].as_u64().is_some_and(|n| h < n)
                    && gp["not_after_unix"].as_u64().is_none_or(|n| now < n),
                "GRANT_WINDOW_CLOSED",
            )?
        }
    }
    if p.get("contract_id").is_some() {
        ok(i["contract_env"].is_object(), bad)?
    }
    let action = action.ok_or(bad)?;
    ok(action["allows_bearer_session"] == true, bad)?;
    let cap = a(&p["capabilities"])
        .iter()
        .find(|cap| cap["action"] == i["action"] && cap["target"] == i["target"])
        .ok_or("INVOKE_CONSTRAINT_FAILED")?;
    let opts = merge(i, &V::Null, j);
    concrete(root, c, p, cap, &i["executor_cfg"], &opts, cfg)?;
    quota_bind(cap, action, &session["quotas"])?;
    ok(
        wire::schema_valid(root, s(&action["args_schema"]), &i["arguments"])?,
        "WIRE_MEMBER",
    )?;
    for (k, pred) in cap["where"].as_object().into_iter().flatten() {
        let val = if i["action"] == "mail/read"
            && matches!(k.as_str(), "folder" | "sender_domain" | "max_bytes")
        {
            &i["actual_message_meta"][k]
        } else {
            &i["arguments"][k]
        };
        ok(
            crate::constraints::matches(pred, val),
            "INVOKE_CONSTRAINT_FAILED",
        )?
    }
    let path = a(&session["proof_path"]);
    if path.len() != 1 {
        return Err(INC.into());
    }
    common_grant(root, env, &path[0], &opts, cfg, j)?;
    if !a(&cap["quotas"]).is_empty() {
        return Err(INC.into());
    }
    // The selected capability has no attached or required quotas. A session-use
    // entry is still necessary to record this execution against its live grant.
    v::observation(c, i, &conf, true)?;
    let body = json!({"session_id":session["session_id"],"grant_id":hash(p),"action":i["action"],"recorded_at":now,"debits":[]});
    journal::append(root, j, "session-use", &body, cfg)?;
    Ok("ADMIT".into())
}

fn lifecycle(root: &Path, i: &V, cfg: &V, j: &mut V) -> R<String> {
    let mut latest: Option<V> = None;
    for (n, st) in a(&i["steps"]).iter().enumerate() {
        let mut inp = i.clone();
        inp.as_object_mut()
            .ok_or("invalid lifecycle case")?
            .remove("steps");
        for (k, v) in st.as_object().ok_or("invalid lifecycle step")? {
            inp[k] = v.clone()
        }
        let before = j["pos"].as_u64().unwrap_or(0);
        if inp["token"] == "__FROM_OPEN__" {
            inp["token"] = latest.as_ref().ok_or(INC)?.clone()
        }
        let result = match s(&st["kind"]) {
            "session_open" => session_open(root, &inp, cfg, j),
            "bearer_session" => bearer(root, &inp, cfg, j).map(|v| (v, None)),
            "replay_restart" => journal::restart(root, j, cfg).map(|()| ("ADMIT".into(), None)),
            _ => return Err(INC.into()),
        };
        if matches!(&result,Err(e) if e==INC) {
            return Err(INC.into());
        }
        let (v, err, token) = match result {
            Ok((s, t)) => (s, None, t),
            Err(e) => ("REFUSE".into(), Some(e), None),
        };
        if let Some(t) = token.as_ref() {
            latest = Some(V::String(t.to_owned()))
        }
        let delta = j["pos"]
            .as_u64()
            .unwrap_or(0)
            .checked_sub(before)
            .ok_or("journal position regressed")?;
        if v != st["want_verdict"].as_str().unwrap_or("ADMIT")
            || err.as_deref() != st["want_refusal"].as_str()
            || st["expect_zero_writes"] == true && delta != 0
            || st["expect_bearer_token"]
                .as_bool()
                .is_some_and(|b| b != token.is_some())
        {
            return Err(format!(
                "session lifecycle step {n} ({}) observed {v} / {} with {delta} writes",
                s(&st["kind"]),
                err.as_deref().unwrap_or("-")
            ));
        }
        if let Some(want) = st["expect_debit_count"].as_u64() {
            let found = a(&j["entries"])
                .last()
                .filter(|e| e["kind"] == "session-use" && delta > 0)
                .map_or(0, |e| a(&e["body"]["debits"]).len());
            ok(want == found as u64, "session debit count mismatch")?
        }
        if st.get("check_balances").is_some() {
            return Err(INC.into());
        }
    }
    Ok("ADMIT".into())
}
