//! Statements, foreign-service authentication and the owner control plane (SPEC-03 §3.1, §5, §6).

use crate::chain::{self, Chain};
use crate::guardian::{self, Eval};
use crate::hash::{clause_commit, content_addr, hex, object_id, signing_digest, unhex};
use crate::issuer;
use crate::journal::Journal;
use crate::json::{jcs, Map, Value};
use crate::names::{self, ResolveOpts};
use crate::sets::{self, check_seal, key_spec_policy, origin_gate, Present, SetReq};
use crate::verifier::{Code, VCfg};
use crate::wire::{self, verify_sigset, SigCtx, WireCfg};

fn wire_typed(cfg: &VCfg, obj: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, obj).map(|_| ())
}

fn chain_pin(cfg: &VCfg, payload: &Value) -> Result<(), Code> {
    if payload.str_at("network") != Some(cfg.pinned_network.as_str()) || payload.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    Ok(())
}

/// FIDO2 presence requirement of an enrolled entry is satisfied by the envelope's assertions.
fn presence_satisfied(cfg: &VCfg, envelope: &Value, entry_presence: Option<&str>) -> bool {
    let ss = match envelope.get("signatures") {
        Some(s) => s,
        None => return false,
    };
    let alg = ss.path_str("policy.alg");
    if !matches!(alg, Some("fido2-es256") | Some("fido2-eddsa")) {
        return true;
    }
    let sctx = SigCtx {
        allowed_fido2_origins: &cfg.allowed_fido2_origins,
        require_uv: entry_presence == Some("uv"),
    };
    let payload = envelope.get("payload").unwrap_or(&Value::Null);
    verify_sigset(ss, &signing_digest(payload), &sctx)
}

pub struct StatementReq<'a> {
    pub statement: &'a Value,
    pub device_proof: Option<&'a Value>,
    pub owner_manifest: Option<&'a Value>,
    pub expected_policy: Option<&'a Value>,
    pub is_foreign_service: bool,
    pub private_body: Option<(Vec<u8>, Vec<u8>)>,
    /// `service.receipt_key` signer (migration-fence / service statements) instead of link.grant.
    pub receipt_signer: Option<&'a Value>,
}

/// `verify_statement` (SPEC-03 §3.1 statement matrix).
pub fn verify_statement(cfg: &VCfg, c: &Value, journal: &mut Option<&mut Journal>, req: &StatementReq, p: &Present) -> Result<(), Code> {
    let st = req.statement;
    wire_typed(cfg, st, "seallink-statement/1")?;
    if let Some(dp) = req.device_proof {
        sets::wire_check_proof(cfg, dp, "devices")?;
    }
    let payload = st.get("payload").ok_or("WIRE_MEMBER")?;
    chain_pin(cfg, payload)?;
    let now = chain::decision_now(c);
    let (nb, na) = (payload.u64_at("not_before").unwrap_or(0), payload.u64_at("not_after").unwrap_or(0));
    if !(nb <= now && now < na) {
        return Err("INVOKE_TIME_INVALID");
    }
    let kind = payload.str_at("statement_kind").unwrap_or("");
    let issuer_pin = payload.get("issuer").ok_or("WIRE_MEMBER")?;
    let name = issuer_pin.str_at("name").unwrap_or("");
    let ward_env = st.has("guardian_approvals");
    let ss = st.get("signatures");
    let alg = ss.and_then(|s| s.path_str("policy.alg"));
    let device_signed = !ward_env && (alg.is_some() || req.device_proof.is_some());
    let privileged = matches!(kind, "root-rotate" | "root-cancel" | "migration-accept" | "migration-fence");
    if device_signed && (req.is_foreign_service || privileged || req.device_proof.is_none()) {
        return Err("DEVICE_UNAUTHORIZED");
    }
    let opts = ResolveOpts {
        expected_registration: issuer_pin.get("registration"),
        expected_owner_policy: issuer_pin.get("owner_policy"),
        ..ResolveOpts::live()
    };
    let r = names::resolve_name(cfg, c, name, &opts)?;
    let view = origin_gate(cfg, c, &r, p, journal, !ward_env, None)?;
    if ward_env {
        let view = view.ok_or("ORIGIN_UNVERIFIED")?;
        if view.capacity != "ward" {
            return Err("GUARDIAN_QUORUM_UNMET");
        }
        // RUNNERS.md §3.2: identity-link + guardian_approvals refuses only GUARDIAN_QUORUM_UNMET /
        // GUARDIAN_INACTIVE; a guardian_context naming another ward is a quorum failure here
        // (conflicts with SPEC-04 §3.3 item 2, SPEC-GAPS G-047)
        guardian::verify_guardian_approvals(cfg, c, journal, &view, st, name, Eval::Tip, None).map_err(|e| match e {
            "ORIGIN_UNVERIFIED" => "GUARDIAN_QUORUM_UNMET",
            o => o,
        })?;
    } else if device_signed {
        let dp = req.device_proof.unwrap();
        let se = sets::verify_set_entry(
            cfg,
            c,
            journal,
            dp,
            SetReq {
                set_kind: "devices",
                owner_name: name,
                owner_manifest: req.owner_manifest,
                expected_registration: None,
                expected_owner_policy: None,
                required_depth: cfg.operator_min_depth,
                codes: sets::DEVICES,
                forbid_ward: true,
                skip_seal: false,
                owner: Some((r.clone(), view.clone())),
            },
            p,
        )?;
        let pol = ss.and_then(|s| s.get("policy")).ok_or("DEVICE_UNAUTHORIZED")?;
        if jcs(pol) != jcs(&key_spec_policy(se.entry)) {
            return Err("DEVICE_UNAUTHORIZED");
        }
        let ceiling = se.entry.u64_at("ceiling").unwrap_or(0);
        let presence = se.entry.str_at("presence");
        let ok = match kind {
            "config-section" => ceiling == 2 && sets::presence_rank(presence) >= 1,
            _ => ceiling >= 1,
        };
        if !ok {
            return Err("DEVICE_UNAUTHORIZED");
        }
        if !presence_satisfied(cfg, st, presence) {
            return Err("WIRE_SIGNATURE");
        }
    } else {
        let pol = ss.and_then(|s| s.get("policy")).ok_or("WIRE_SIGNATURE")?;
        if let Some(rk) = req.receipt_signer {
            if jcs(pol) != jcs(rk) {
                return Err("WIRE_SIGNATURE");
            }
        } else {
            let presented = req.expected_policy.unwrap_or(pol);
            let role_policy = names::resolve_role_policy(cfg, &r, "grant", Some(presented), None, None).map_err(|e| match e {
                "NAME_ROLE_CHANGED" => "WIRE_SIGNATURE",
                o => o,
            })?;
            if let Some(hc) = issuer::compromise_cutoff(cfg, &r, "grant", &role_policy) {
                if r.tip >= hc {
                    return Err("CRED_ISSUER_CLOSED");
                }
            }
            if jcs(pol) != jcs(&role_policy) {
                return Err("WIRE_SIGNATURE");
            }
            // expanded {"p": H} preimage joins the SL-IDEN-003 disjointness universe
            if r.value().path("link.grant").map(|g| g.is_obj()).unwrap_or(false)
                && !names::disjointness_ok(r.value(), r.owner_policy(), &[], &[("grant".to_string(), role_policy.clone())])
            {
                return Err("NAME_VALUE_INVALID");
            }
        }
        let sctx = SigCtx {
            allowed_fido2_origins: &cfg.allowed_fido2_origins,
            require_uv: false,
        };
        if !verify_sigset(ss.unwrap(), &signing_digest(payload), &sctx) {
            return Err("WIRE_SIGNATURE");
        }
    }
    if let Some((body, salt)) = &req.private_body {
        if Some(hex(&clause_commit(salt, body)).as_str()) != payload.str_at("body_sha256") {
            return Err("MANIFEST_MISMATCH");
        }
    }
    if let Some(seal) = payload.get("seal") {
        check_seal(cfg, c, journal, seal, cfg.operator_min_depth)?;
    }
    Ok(())
}

/// `verify_cert_entry_proof`: `verify_set_entry("certs")` + matching statement + `verify_statement`.
pub fn verify_cert_entry_proof(
    cfg: &VCfg,
    c: &Value,
    journal: &mut Option<&mut Journal>,
    cert_proof: &Value,
    owner_manifest: Option<&Value>,
    req: &StatementReq,
    p: &Present,
) -> Result<(), Code> {
    wire_typed(cfg, req.statement, "seallink-statement/1")?;
    sets::wire_check_proof(cfg, cert_proof, "certs")?;
    let payload = req.statement.get("payload").ok_or("WIRE_MEMBER")?;
    let owner = cert_proof.path_str("head.owner").unwrap_or("");
    if payload.path_str("issuer.name") != Some(owner) {
        return Err("MANIFEST_MISMATCH");
    }
    let se = sets::verify_set_entry(
        cfg,
        c,
        journal,
        cert_proof,
        SetReq {
            set_kind: "certs",
            owner_name: owner,
            owner_manifest,
            expected_registration: None,
            expected_owner_policy: None,
            required_depth: cfg.operator_min_depth,
            codes: sets::GENERIC,
            forbid_ward: false,
            skip_seal: false,
            owner: None,
        },
        p,
    )?;
    let e = se.entry;
    if e.str_at("statement_kind") != payload.str_at("statement_kind")
        || e.str_at("statement_id") != Some(hex(&object_id(req.statement)).as_str())
        || e.str_at("statement_content_addr") != Some(hex(&content_addr(req.statement)).as_str())
        || e.u64_at("seq") != payload.u64_at("seq")
        || e.str_at("network") != payload.str_at("network")
    {
        return Err("MANIFEST_MISMATCH");
    }
    verify_statement(cfg, c, journal, req, p)
}

/// Strict ASCII host of a `service_id` (optionally `https://host[:port]`), or `None`.
pub fn service_host(service_id: &str) -> Option<&str> {
    let s = service_id.strip_prefix("https://").unwrap_or(service_id);
    if s.is_empty() || s.bytes().any(|c| matches!(c, b'?' | b'#' | b'@' | b'/' | b'\\')) {
        return None;
    }
    let (host, port) = match s.rfind(':') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    if let Some(p) = port {
        let ok = !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && !p.starts_with('0') && matches!(p.parse::<u32>(), Ok(v) if (1..=65535).contains(&v));
        if !ok {
            return None;
        }
    }
    if host.is_empty() || !host.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-')) {
        return None;
    }
    Some(host)
}

fn rp_id_bound(rp: &str, service_id: &str, expected_rp_id: Option<&str>) -> bool {
    if let Some(e) = expected_rp_id {
        return rp == e;
    }
    match service_host(service_id) {
        Some(h) => crate::crypto::rp_id_syntax_ok(rp) && (h == rp || h.ends_with(&format!(".{}", rp))),
        None => false,
    }
}

fn single_key_policy(payload: &Value) -> Value {
    let mut m = Map::new();
    let alg = payload.str_at("auth_alg").unwrap_or("bip340");
    if alg != "bip340" {
        m.insert("alg".into(), Value::s(alg));
    }
    m.insert("m".into(), Value::Int(1));
    m.insert("pks".into(), Value::Arr(vec![payload.get("auth_pubkey").cloned().unwrap_or(Value::Null)]));
    if let Some(r) = payload.get("rp_id") {
        m.insert("rp_id".into(), r.clone());
    }
    Value::Obj(m)
}

pub struct AuthReq<'a> {
    pub envelope: &'a Value,
    pub service_id: &'a str,
    pub auth_proof: Option<&'a Value>,
    pub expected_audience: Option<&'a str>,
    pub expected_channel_binding: Option<&'a str>,
    pub expected_registration: Option<&'a Value>,
    pub expected_rp_id: Option<&'a str>,
}

/// Stored-challenge equality + single-use nonce (SPEC-03 §5 item 1).
fn stored_challenge(journal: &Journal, payload: &Value, req: &AuthReq) -> Result<(), Code> {
    const E: Code = "AUTH_CHALLENGE_INVALID";
    let nonce = payload.str_at("nonce").unwrap_or("");
    if payload.str_at("service_id") != Some(req.service_id) {
        return Err(E);
    }
    let rec = journal.auth_nonces.get(nonce).ok_or(E)?;
    if rec.bool_at("used") == Some(true) || journal.nonces.contains_key(&("auth".to_string(), nonce.to_string())) {
        return Err(E);
    }
    if rec.str_at("service_id") != payload.str_at("service_id")
        || rec.u64_at("issued_at") != payload.u64_at("issued_at")
        || rec.u64_at("expires_at") != payload.u64_at("expires_at")
        || rec.opt("audience").and_then(|v| v.as_str()) != payload.str_at("audience")
        || rec.opt("channel_binding").and_then(|v| v.as_str()) != payload.str_at("channel_binding")
    {
        return Err(E);
    }
    if let Some(a) = req.expected_audience {
        if payload.str_at("audience") != Some(a) {
            return Err(E);
        }
    } else if payload.has("audience") && rec.opt("audience").is_none() {
        return Err(E);
    }
    if let Some(cb) = req.expected_channel_binding {
        if payload.str_at("channel_binding") != Some(cb) {
            return Err(E);
        }
    }
    Ok(())
}

fn consume_nonce(cfg: &VCfg, journal: &mut Journal, payload: &Value, envelope: &Value) -> Result<(), Code> {
    let mut b = Map::new();
    b.insert("scope".into(), Value::s("auth"));
    b.insert("nonce".into(), payload.get("nonce").cloned().unwrap_or(Value::Null));
    b.insert("invocation_id".into(), Value::s(&hex(&object_id(envelope))));
    b.insert("expires_at".into(), payload.get("expires_at").cloned().unwrap_or(Value::Int(0)));
    journal.append(cfg, "nonce", Value::Obj(b))?;
    if let Some(n) = payload.str_at("nonce") {
        if let Some(rec) = journal.auth_nonces.get_mut(n) {
            rec.set("used", Value::Bool(true));
        }
    }
    Ok(())
}

/// Named-mode `sets.auth` verification shared by challenge and upgrade.
fn named_auth<'a>(
    cfg: &VCfg,
    c: &'a Value,
    journal: &mut Option<&mut Journal>,
    envelope: &Value,
    name: &str,
    auth_proof: Option<&'a Value>,
    expected_registration: Option<&'a Value>,
    p: &Present<'a>,
) -> Result<names::Resolved, Code> {
    let payload = envelope.get("payload").unwrap();
    let opts = ResolveOpts {
        expected_registration,
        ..ResolveOpts::live()
    };
    let r = names::resolve_name(cfg, c, name, &opts)?;
    let view = origin_gate(cfg, c, &r, p, journal, true, None)?;
    let proof = auth_proof.ok_or("AUTH_KEY_UNPINNED")?;
    let se = sets::verify_set_entry(
        cfg,
        c,
        journal,
        proof,
        SetReq {
            set_kind: "auth",
            owner_name: name,
            owner_manifest: None,
            expected_registration: None,
            expected_owner_policy: None,
            required_depth: cfg.operator_min_depth,
            codes: sets::AUTH,
            forbid_ward: true,
            skip_seal: true,
            owner: Some((r.clone(), view)),
        },
        p,
    )
    .map_err(|e| match e {
        "MANIFEST_MISMATCH" | "MANIFEST_UNAVAILABLE" => "AUTH_KEY_UNPINNED",
        o => o,
    })?;
    if jcs(&key_spec_policy(se.entry)) != jcs(&single_key_policy(payload)) {
        return Err("AUTH_KEY_UNPINNED");
    }
    if !presence_satisfied(cfg, envelope, se.entry.str_at("presence")) {
        return Err("WIRE_SIGNATURE");
    }
    if let Some(seal) = se.entry.get("seal") {
        check_seal(cfg, c, journal, seal, cfg.operator_min_depth)?;
    }
    Ok(r)
}

/// `verify_auth_challenge` (SPEC-03 §5 items 1–3).
pub fn verify_auth_challenge(cfg: &VCfg, c: &Value, journal: &mut Journal, req: &AuthReq, p: &Present) -> Result<(), Code> {
    let env = req.envelope;
    wire_typed(cfg, env, "seallink-auth-challenge/1")?;
    if let Some(ap) = req.auth_proof {
        sets::wire_check_proof(cfg, ap, "auth")?;
    }
    let payload = env.get("payload").ok_or("WIRE_MEMBER")?;
    journal.check_continuity()?;
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    chain_pin(cfg, payload)?;
    stored_challenge(journal, payload, req)?;
    let (iat, exp) = (payload.u64_at("issued_at").unwrap_or(0), payload.u64_at("expires_at").unwrap_or(0));
    let now = chain::decision_now(c);
    if !(iat < exp && exp <= iat + 120) || !(iat <= now && now < exp) {
        return Err("AUTH_CHALLENGE_EXPIRED");
    }
    let ss = env.get("signatures").ok_or("WIRE_SIGNATURE")?;
    if jcs(ss.get("policy").unwrap_or(&Value::Null)) != jcs(&single_key_policy(payload)) {
        return Err("WIRE_SIGNATURE");
    }
    if let Some(rp) = payload.str_at("rp_id") {
        if !rp_id_bound(rp, req.service_id, req.expected_rp_id) {
            return Err("AUTH_CHALLENGE_INVALID");
        }
    }
    if let Some(name) = payload.str_at("name") {
        let mut j = Some(&mut *journal);
        named_auth(cfg, c, &mut j, env, name, req.auth_proof, req.expected_registration, p)?;
    }
    consume_nonce(cfg, journal, payload, env)
}

pub struct UpgradeReq<'a> {
    pub auth: AuthReq<'a>,
    pub expected_account_id: Option<&'a str>,
    pub expected_provisional_auth_pubkey: &'a str,
    pub expected_provisional_auth_alg: &'a str,
    pub expected_provisional_rp_id: Option<&'a str>,
}

/// `verify_auth_upgrade` (SPEC-03 §5 item 4).
pub fn verify_auth_upgrade(cfg: &VCfg, c: &Value, journal: &mut Journal, req: &UpgradeReq, p: &Present) -> Result<(), Code> {
    let env = req.auth.envelope;
    wire_typed(cfg, env, "seallink-auth-upgrade/1")?;
    if let Some(ap) = req.auth.auth_proof {
        sets::wire_check_proof(cfg, ap, "auth")?;
    }
    let payload = env.get("payload").ok_or("WIRE_MEMBER")?;
    journal.check_continuity()?;
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    chain_pin(cfg, payload)?;
    stored_challenge(journal, payload, &req.auth)?;
    if let Some(a) = req.expected_account_id {
        if payload.str_at("account_id") != Some(a) {
            return Err("AUTH_CHALLENGE_INVALID");
        }
    }
    let (iat, exp) = (payload.u64_at("issued_at").unwrap_or(0), payload.u64_at("expires_at").unwrap_or(0));
    let now = chain::decision_now(c);
    if iat >= exp {
        return Err("AUTH_CHALLENGE_INVALID");
    }
    if exp > iat + 120 || !(iat <= now && now < exp) {
        return Err("AUTH_CHALLENGE_EXPIRED");
    }
    // exact provisional (auth_alg, auth_pubkey, rp_id?) continuity
    if payload.str_at("auth_pubkey") != Some(req.expected_provisional_auth_pubkey)
        || payload.str_at("auth_alg") != Some(req.expected_provisional_auth_alg)
    {
        return Err("AUTH_KEY_UNPINNED");
    }
    if let Some(e) = req.expected_provisional_rp_id {
        if payload.str_at("rp_id") != Some(e) {
            return Err("AUTH_KEY_UNPINNED");
        }
    }
    let ss = env.get("signatures").ok_or("WIRE_SIGNATURE")?;
    if jcs(ss.get("policy").unwrap_or(&Value::Null)) != jcs(&single_key_policy(payload)) {
        return Err("WIRE_SIGNATURE");
    }
    if let Some(rp) = payload.str_at("rp_id") {
        if !rp_id_bound(rp, req.auth.service_id, req.auth.expected_rp_id) {
            return Err("AUTH_CHALLENGE_INVALID");
        }
    }
    let name = payload.str_at("name").unwrap_or("");
    let mut j = Some(&mut *journal);
    let r = named_auth(cfg, c, &mut j, env, name, req.auth.auth_proof, req.auth.expected_registration, p)?;
    if payload.str_at("firstupdate_txid") != Some(r.reg_txid.as_str()) {
        return Err("NAME_OWNER_MISMATCH");
    }
    let ch = Chain::new(c);
    if ch.depth_of(r.updates[0].height) < cfg.operator_min_depth {
        return Err("CHAIN_DEPTH_INSUFFICIENT");
    }
    consume_nonce(cfg, journal, payload, env)
}

pub struct OwnerCmdReq<'a> {
    pub command: &'a Value,
    pub device_proof: Option<&'a Value>,
    pub owner_manifest: Option<&'a Value>,
    pub is_foreign_service: bool,
    pub expected_target_executor: Option<&'a str>,
    /// Read-only sub-validation (parent flow commits replay protection).
    pub read_only: bool,
}

/// `verify_owner_command` (SPEC-03 §6 item 1). Returns the verified device entry.
pub fn verify_owner_command<'a>(
    cfg: &VCfg,
    c: &'a Value,
    journal: &mut Option<&mut Journal>,
    req: &OwnerCmdReq<'a>,
    p: &Present<'a>,
) -> Result<Value, Code> {
    let cmd = req.command;
    wire_typed(cfg, cmd, "seallink-owner-command/1")?;
    if let Some(dp) = req.device_proof {
        sets::wire_check_proof(cfg, dp, "devices")?;
    }
    let payload = cmd.get("payload").ok_or("WIRE_MEMBER")?;
    if let Some(j) = journal.as_deref() {
        j.check_continuity()?;
    }
    chain::check_chain_observation(cfg, c, cfg.risk_class)?;
    chain_pin(cfg, payload)?;
    if req.is_foreign_service {
        return Err("DEVICE_UNAUTHORIZED");
    }
    if let Some(t) = req.expected_target_executor {
        if payload.str_at("target_executor") != Some(t) {
            return Err("DEVICE_UNAUTHORIZED");
        }
    }
    let now = chain::decision_now(c);
    let (iat, exp) = (payload.u64_at("iat").unwrap_or(0), payload.u64_at("exp").unwrap_or(0));
    if !(iat <= now && now < exp) {
        return Err("INVOKE_TIME_INVALID");
    }
    let nonce = payload.str_at("nonce").unwrap_or("").to_string();
    if let Some(j) = journal.as_deref() {
        if j.nonces.contains_key(&("owner-command".to_string(), nonce.clone())) {
            return Err("INVOKE_REPLAY");
        }
    }
    let owner = payload.str_at("owner").unwrap_or("");
    let r = names::resolve_name(cfg, c, owner, &ResolveOpts::live())?;
    let view = origin_gate(cfg, c, &r, p, journal, true, None)?;
    let dp = req.device_proof.ok_or("DEVICE_UNAUTHORIZED")?;
    let se = sets::verify_set_entry(
        cfg,
        c,
        journal,
        dp,
        SetReq {
            set_kind: "devices",
            owner_name: owner,
            owner_manifest: req.owner_manifest,
            expected_registration: None,
            expected_owner_policy: None,
            required_depth: cfg.operator_min_depth,
            codes: sets::DEVICES,
            forbid_ward: true,
            skip_seal: false,
            owner: Some((r, view)),
        },
        p,
    )?;
    let pol = cmd.path("signatures.policy").ok_or("DEVICE_UNAUTHORIZED")?;
    if jcs(pol) != jcs(&key_spec_policy(se.entry)) {
        return Err("DEVICE_UNAUTHORIZED");
    }
    if se.entry.u64_at("ceiling").unwrap_or(0) < payload.u64_at("level").unwrap_or(u64::MAX) {
        return Err("DEVICE_UNAUTHORIZED");
    }
    if !presence_satisfied(cfg, cmd, se.entry.str_at("presence")) {
        return Err("WIRE_SIGNATURE");
    }
    let entry = se.entry.clone();
    if !req.read_only {
        if let Some(j) = journal.as_deref_mut() {
            let mut b = Map::new();
            b.insert("scope".into(), Value::s("owner-command"));
            b.insert("nonce".into(), Value::s(&nonce));
            b.insert("invocation_id".into(), Value::s(&hex(&object_id(cmd))));
            b.insert("expires_at".into(), Value::Int(exp));
            j.append(cfg, "nonce", Value::Obj(b))?;
        }
    }
    let _ = unhex;
    Ok(entry)
}
