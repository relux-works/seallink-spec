//! Bearer Sessions for non-signing clients (SPEC-06 §5, SL-GRNT-013): the signed
//! `seallink-session-open/1` lifecycle (`open | extend | close`) and per-use in-session
//! verification with durable atomic `session-use` debits.
//!
//! Both entry points re-run the backing-grant part of the SPEC-06 §4 admission pipeline through
//! the public step functions of `grants.rs`.

use crate::chain::{self, Chain, SealState};
use crate::constraints::parse_u64_str;
use crate::contracts;
use crate::grants::{self, GrantPath, RowCtx};
use crate::hash::{hex, object_id, sha256, signing_digest, unhex};
use crate::journal::{subj_id, Journal};
use crate::json::{jcs, Map, Value};
use crate::names;
use crate::script;
use crate::sets::Present;
use crate::verifier::{Code, VCfg};
use crate::wire::{self, verify_sigset, SigCtx, WireCfg};

pub const MODULE: &str = "bearer-sessions";
/// `exp <= now + 3600` (SPEC-06 §5 item 1).
pub const MAX_SESSION_TTL: u64 = 3600;

const S: Code = "SESSION_INVALID";
static NULL: Value = Value::Null;

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Obj(m)
}

fn wire_typed(cfg: &VCfg, v: &Value, ty: &'static str) -> Result<(), Code> {
    let wc = WireCfg {
        expected_type: Some(ty),
        ..cfg.wire()
    };
    wire::verify_object_wire(&wc, v).map(|_| ())
}

fn chain_pin(cfg: &VCfg, payload: &Value) -> Result<(), Code> {
    if payload.str_at("network") != Some(cfg.pinned_network.as_str()) || payload.str_at("genesis") != Some(cfg.pinned_genesis.as_str()) {
        return Err("CHAIN_MISMATCH");
    }
    Ok(())
}

/// Bearer tokens are strictly 64 lowercase hexadecimal ASCII characters.
pub fn token_ok(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 32 bytes from the OS CSPRNG, hex-encoded. Empty (hence refused) when none is reachable.
fn mint_token() -> String {
    use std::io::Read;
    let mut b = [0u8; 32];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)) {
        Ok(()) => hex(&b),
        Err(_) => String::new(),
    }
}

type QKey = (String, String, String, String);

fn qkey(q: &Value) -> QKey {
    (
        q.str_at("kind").unwrap_or("").to_string(),
        q.str_at("resource").unwrap_or("").to_string(),
        q.str_at("unit").unwrap_or("").to_string(),
        q.str_at("window").unwrap_or("").to_string(),
    )
}

fn qkey_str(q: &Value) -> String {
    let (k, r, u, w) = qkey(q);
    format!("{}|{}|{}|{}", k, r, u, w)
}

fn qmax(q: &Value) -> Option<u128> {
    q.str_at("max").and_then(parse_u64_str).map(|x| x as u128)
}

fn caps_of(gp: &Value) -> &[Value] {
    gp.arr_at("capabilities").map(|a| a.as_slice()).unwrap_or(&[])
}

fn arr<'a>(v: Option<&'a Value>) -> &'a [Value] {
    v.and_then(|x| x.as_arr()).map(|a| a.as_slice()).unwrap_or(&[])
}

/// `single_use` / `window_only` backing grants can never carry a bearer session.
fn sessionable_shape(gp: &Value) -> bool {
    gp.path_str("revocation.kind") != Some("single_use") && gp.path_str("revocation.mode") != Some("window_only")
}

/// A `seallink-session-open/1` nonce is consumed by its `session-state` entry.
fn nonce_replay(j: &Journal, nonce: &str) -> Result<(), Code> {
    if j.nonces.contains_key(&("session-open".to_string(), nonce.to_string())) {
        return Err("INVOKE_REPLAY");
    }
    let seen = j
        .entries
        .iter()
        .any(|e| e.str_at("kind") == Some("session-state") && e.path_str("body.nonce") == Some(nonce));
    if seen {
        return Err("INVOKE_REPLAY");
    }
    Ok(())
}

/// Every `required_quotas` entry of `prof` present in `quotas` with exact `resource == target`.
fn required_present(prof: Option<&Value>, quotas: &[Value], target: &str) -> bool {
    arr(prof.and_then(|p| p.get("required_quotas"))).iter().all(|rq| {
        let want_res = match rq.str_at("resource") {
            Some("{target}") => Some(target),
            o => o,
        };
        quotas
            .iter()
            .any(|q| q.str_at("kind") == rq.str_at("kind") && q.str_at("unit") == rq.str_at("unit") && (want_res.is_none() || q.str_at("resource") == want_res))
    })
}

/// Runtime configuration binding of a contract-bound backing grant (SL-CONT-006,
/// PROFILE-agent-v1 §6 item 1).
fn config_check(contract: &Value, exec: &Value, needs_config: bool) -> Result<(), Code> {
    const E: Code = "CONTRACT_CONFIG_MISMATCH";
    match (contract.str_at("config_sha256"), exec.str_at("runtime_config_sha256")) {
        (None, _) if needs_config => Err(E),
        (Some(_), None) if needs_config => Err(E),
        (Some(w), Some(h)) if w != h => Err(E),
        _ => Ok(()),
    }
}

/// Session record by `SHA256(UTF8(token))`: `(map key, record)`.
fn find_by_token(j: &Journal, token_sha256: &str) -> Option<(String, Value)> {
    if let Some(v) = j.sessions.get(token_sha256) {
        if v.str_at("token_sha256").map(|t| t == token_sha256).unwrap_or(true) {
            return Some((token_sha256.to_string(), v.clone()));
        }
    }
    j.sessions
        .iter()
        .find(|(_, v)| v.str_at("token_sha256") == Some(token_sha256))
        .map(|(k, v)| (k.clone(), v.clone()))
}

fn find_by_id(j: &Journal, session_id: &str) -> Option<Value> {
    j.sessions
        .get(session_id)
        .filter(|v| v.str_at("session_id").map(|s| s == session_id).unwrap_or(true))
        .or_else(|| j.sessions.values().find(|v| v.str_at("session_id") == Some(session_id)))
        .cloned()
}

fn is_open(sess: &Value) -> bool {
    sess.bool_at("closed") != Some(true) && !matches!(sess.str_at("state"), Some(s) if s != "open") && sess.str_at("op") != Some("close")
}

fn session_exp(sess: &Value) -> u64 {
    sess.u64_at("exp").or(sess.u64_at("expires_at")).unwrap_or(0)
}

// ---- seallink-session-open/1 ------------------------------------------------------------------

pub struct OpenReq<'a> {
    pub session_open: &'a Value,
    pub bundle: &'a Value,
    pub exec: &'a Value,
    /// CSPRNG output injected by the caller for `op = "open"` (`None`: mint from the OS CSPRNG).
    pub token: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub session_id: String,
    pub op: String,
    /// Returned exactly once, on `op = "open"`.
    pub bearer_token: Option<String>,
}

/// `verify_session_open` (SPEC-06 §5 item 1).
pub fn verify_session_open(cfg: &VCfg, c: &Value, j: &mut Journal, req: &OpenReq) -> Result<Opened, Code> {
    if !cfg.modules.has(MODULE) {
        return Err("ACTION_UNSUPPORTED");
    }
    let so = req.session_open;
    let exec = req.exec;
    let bundle = req.bundle;
    wire_typed(cfg, so, "seallink-session-open/1")?;
    let sp = so.get("payload").ok_or("WIRE_MEMBER")?;
    let op = sp.str_at("op").unwrap_or("");
    let nonce = sp.str_at("nonce").unwrap_or("");
    let now = c.u64_at("now").unwrap_or(0);
    let (iat, exp) = (sp.u64_at("iat").unwrap_or(0), sp.u64_at("exp").unwrap_or(0));
    // early local request checks
    chain_pin(cfg, sp)?;
    if sp.path_str("executor.name") != exec.str_at("name") || sp.path_str("executor.key") != exec.str_at("key") {
        return Err("GRANT_EXECUTOR_MISMATCH");
    }
    if !(iat <= now && now < exp) || (op != "close" && exp > now + MAX_SESSION_TTL) {
        return Err(S);
    }
    // presented bundle
    let empty: Vec<Value> = Vec::new();
    let presented = bundle.arr_at("grants").unwrap_or(&empty);
    for g in presented {
        wire_typed(cfg, g, "seallink-grant/1")?;
        chain_pin(cfg, g.get("payload").unwrap_or(&NULL))?;
    }
    let pp = sp.arr_at("proof_path").ok_or("WIRE_MEMBER")?;
    if pp.iter().any(|e| !presented.iter().any(|g| Some(grants::grant_id(g).as_str()) == e.str_at("grant_id"))) {
        return Err(S);
    }
    let path = grants::load_path(cfg, presented, pp)?;
    for k in ["contract", "framework_contract"] {
        if let Some(d) = bundle.opt(k) {
            wire_typed(cfg, d, "seallink-contract/1")?;
            chain_pin(cfg, d)?;
        }
    }
    if let Some(Value::Obj(ms)) = bundle.opt("manifests") {
        for m in ms.values() {
            wire_typed(cfg, m, "seallink-manifest/1")?;
        }
    }
    let p = grants::present_of(bundle);
    let lp = path.lp();
    let rp = path.rp();
    let caps = caps_of(lp);
    let profs: Vec<Option<&Value>> = caps
        .iter()
        .map(|cap| cap.str_at("action").and_then(|a| grants::action_profile(cfg, exec, a)))
        .collect();
    // shapes and actions that can never back a bearer session
    if !sessionable_shape(lp) || !sessionable_shape(rp) {
        return Err(S);
    }
    if profs.iter().any(|pr| pr.map(|x| x.bool_at("allows_bearer_session") == Some(false)).unwrap_or(false)) {
        return Err(S);
    }
    let rec = lp.get("recipient").unwrap_or(&NULL);
    let named = rec.str_at("mode") == Some("name");
    if op == "close" {
        return close_session(cfg, c, j, req, &path, &p, rec, named, now);
    }
    // extend: the referenced session must be this recipient's open session on this slot
    let existing = if op == "extend" {
        let sid = sp.str_at("session_id").ok_or(S)?;
        let sess = find_by_id(j, sid).ok_or(S)?;
        if !is_open(&sess)
            || now >= session_exp(&sess)
            || sess.str_at("grant_id") != Some(path.leaf_id())
            || sess.str_at("slot_binding") != sp.str_at("slot_binding")
        {
            return Err(S);
        }
        Some(sess)
    } else {
        None
    };
    // early recipient authentication and replay check (key / group recipients)
    if !named {
        grants::keyed_recipient_auth(cfg, so, rec)?;
        nonce_replay(j, nonce)?;
    }
    // complete §4 backing-grant admission
    let risk = profs.iter().filter_map(|pr| pr.and_then(|x| x.u64_at("risk_class"))).min().unwrap_or(1);
    chain::check_chain_observation(cfg, c, risk)?;
    j.check_partition(cfg)?;
    j.check_continuity()?;
    grants::step6_closures(c, j, &path, None, bundle.opt("contract"))?;
    let ictx = grants::step7_issuer(cfg, c, j, &path, &p)?;
    let requires_contract = profs.iter().any(|pr| pr.map(|x| x.bool_at("requires_contract") == Some(true)).unwrap_or(false));
    let cctx = grants::step8_contract(cfg, c, j, &path, &ictx, bundle, &p, requires_contract)?;
    let needs_config = caps.iter().any(|cap| cap.str_at("action") == Some("agent/session"));
    if let Some(k) = &cctx {
        config_check(k.contract, exec, needs_config)?;
    }
    let row = grants::step9_delegation(cfg, c, j, &path, bundle, &p, None)?;
    let require_seal = profs.iter().any(|pr| pr.map(|x| x.bool_at("require_seal") == Some(true)).unwrap_or(false));
    grants::step10_window_seal(cfg, c, j, &path, &ictx, row.as_ref(), require_seal, None, None)?;
    grants::step10d_executor(cfg, c, j, &path, &ictx, exec, &p)?;
    if named {
        grants::named_recipient_auth(cfg, c, j, so, rec, bundle, &p)?;
        nonce_replay(j, nonce)?;
    }
    // every action of the backing grant: registered, supported here, text ban, target authority
    for (cap, pr) in caps.iter().zip(&profs) {
        let action = cap.str_at("action").unwrap_or("");
        let supported = exec.arr_at("actions").map(|a| a.iter().any(|x| x.as_str() == Some(action))).unwrap_or(true);
        if pr.is_none() || !supported {
            return Err("INVOKE_ACTION_DENIED");
        }
    }
    let mechanical = profs.iter().any(|pr| pr.map(|x| x.bool_at("mechanical").unwrap_or(true)).unwrap_or(true));
    if mechanical && (lp.has("terms_text") || rp.has("terms_text")) {
        return Err("GRANT_TEXT_FORBIDDEN");
    }
    for (cap, pr) in caps.iter().zip(&profs) {
        if let Some(pr) = pr {
            grants::target_authority(cfg, c, j, pr, cap.str_at("target").unwrap_or(""), &path, &ictx, exec, &p)?;
        }
    }
    if c.get("rebracket_tip").is_some() {
        chain::check_rebracket(cfg, c, risk)?;
    }
    // session bounds: calendar cutoffs, quota ceilings, required quotas
    let mut cutoffs: Vec<Option<u64>> = vec![lp.u64_at("not_after_unix"), rp.u64_at("not_after_unix")];
    if let Some(k) = &cctx {
        cutoffs.push(k.contract.path_u64("window.not_after_unix"));
        cutoffs.push(k.framework.and_then(|f| f.path_u64("window.not_after_unix")));
    }
    if cutoffs.iter().flatten().any(|nu| exp > *nu) {
        return Err(S);
    }
    let sq = arr(sp.get("quotas"));
    for q in sq {
        let k = qkey(q);
        let ceiling = caps
            .iter()
            .flat_map(|cap| arr(cap.get("quotas")).iter())
            .filter(|gq| qkey(gq) == k)
            .filter_map(qmax)
            .max();
        match (qmax(q), ceiling) {
            (Some(m), Some(g)) if m <= g => {}
            _ => return Err(S),
        }
        if let Some(old) = &existing {
            // strictly non-widening against the session being extended
            match arr(old.get("quotas")).iter().find(|oq| qkey(oq) == k).and_then(qmax) {
                Some(o) if qmax(q).map(|m| m <= o).unwrap_or(false) => {}
                _ => return Err(S),
            }
        }
    }
    for (cap, pr) in caps.iter().zip(&profs) {
        let target = cap.str_at("target").unwrap_or("");
        if !required_present(*pr, arr(cap.get("quotas")), target) || !required_present(*pr, sq, target) {
            return Err("QUOTA_EXCEEDED");
        }
    }
    // mint and persist ONE atomic session-state entry
    let root_recent = rp.str_at("recent_block").and_then(|h| grants::block_height(c, h));
    let mut body = vec![
        ("grant_id", Value::s(path.leaf_id())),
        ("slot_binding", sp.get("slot_binding").cloned().unwrap_or(Value::Null)),
        ("op", Value::s(op)),
        ("nonce", Value::s(nonce)),
        ("expires_at", Value::Int(exp)),
        ("quotas", Value::Arr(sq.to_vec())),
        ("proof_path", Value::Arr(pp.clone())),
        ("recorded_at", Value::Int(now)),
    ];
    if let Some(h) = root_recent {
        body.push(("root_recent_height", Value::Int(h)));
    }
    let (session_id, bearer_token) = if op == "open" {
        let token = match req.token {
            Some(t) => t.to_string(),
            None => mint_token(),
        };
        if !token_ok(&token) {
            return Err(S);
        }
        body.push(("token_sha256", Value::s(&hex(&sha256(token.as_bytes())))));
        (hex(&object_id(so)), Some(token))
    } else {
        (sp.str_at("session_id").unwrap_or("").to_string(), None)
    };
    body.push(("session_id", Value::s(&session_id)));
    j.append(cfg, "session-state", obj(body))?;
    Ok(Opened {
        session_id,
        op: op.to_string(),
        bearer_token,
    })
}

/// `op = "close"`: signed by the backing grant's recipient OR by the autonomous root grant
/// issuer (`link.grant`); appends `session-state` (`op = "close"`) immediately.
#[allow(clippy::too_many_arguments)]
fn close_session(cfg: &VCfg, c: &Value, j: &mut Journal, req: &OpenReq, path: &GrantPath, p: &Present, rec: &Value, named: bool, now: u64) -> Result<Opened, Code> {
    let so = req.session_open;
    let sp = so.get("payload").unwrap_or(&NULL);
    let sid = sp.str_at("session_id").ok_or(S)?;
    let sess = find_by_id(j, sid).ok_or(S)?;
    if !is_open(&sess) || sess.str_at("grant_id") != Some(path.leaf_id()) || sess.str_at("slot_binding") != sp.str_at("slot_binding") {
        return Err(S);
    }
    let nonce = sp.str_at("nonce").unwrap_or("");
    nonce_replay(j, nonce)?;
    let by_recipient = if named {
        grants::named_recipient_auth(cfg, c, j, so, rec, req.bundle, p).is_ok()
    } else {
        grants::keyed_recipient_auth(cfg, so, rec).is_ok()
    };
    if !by_recipient {
        // autonomous root grant issuer: the live `link.grant` policy signs
        const E: Code = "WIRE_SIGNATURE";
        let iss = path.rp().get("issuer").ok_or(E)?;
        let rpol = iss.get("role_policy").ok_or(E)?;
        let ss = so.get("signatures").ok_or(E)?;
        if ss.get("policy").map(|x| jcs(x) != jcs(rpol)).unwrap_or(true) {
            return Err(E);
        }
        let sctx = SigCtx {
            allowed_fido2_origins: &cfg.allowed_fido2_origins,
            require_uv: false,
        };
        if !verify_sigset(ss, &signing_digest(sp), &sctx) {
            return Err(E);
        }
        chain::check_chain_observation(cfg, c, 1)?;
        let (r, origin) = grants::resolve_actor(cfg, c, j, iss, p)?;
        if origin.as_ref().map(|o| o.capacity == "ward").unwrap_or(false) {
            return Err("WARD_AUTONOMOUS_FORBIDDEN");
        }
        let live = r.value().get("link").and_then(|l| l.get("grant")).and_then(names::role_policy_hash);
        if live.as_deref() != Some(hex(&sha256(&jcs(rpol))).as_str()) {
            return Err(E);
        }
    }
    j.check_partition(cfg)?;
    let body = obj(vec![
        ("session_id", Value::s(sid)),
        ("grant_id", Value::s(path.leaf_id())),
        ("slot_binding", sp.get("slot_binding").cloned().unwrap_or(Value::Null)),
        ("op", Value::s("close")),
        ("nonce", Value::s(nonce)),
        ("expires_at", Value::Int(session_exp(&sess))),
        ("recorded_at", Value::Int(now)),
    ]);
    j.append(cfg, "session-state", body)?;
    Ok(Opened {
        session_id: sid.to_string(),
        op: "close".to_string(),
        bearer_token: None,
    })
}

// ---- in-session use ----------------------------------------------------------------------------

#[derive(Default)]
pub struct UseReq<'a> {
    pub token: &'a str,
    pub slot_binding: &'a str,
    pub action: Option<&'a str>,
    pub target: Option<&'a str>,
    pub arguments: Option<&'a Value>,
    pub grant_env: Option<&'a Value>,
    pub parent_grant_env: Option<&'a Value>,
    pub contract_env: Option<&'a Value>,
    pub framework_contract_env: Option<&'a Value>,
    pub disclosed_clauses: Option<&'a Value>,
    pub present: Present<'a>,
    /// This executor's pinned identity / local policy; `None` when not configured.
    pub exec: Option<&'a Value>,
    pub actual_message_meta: Option<&'a Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Used {
    pub session_id: String,
    /// Number of lines in the appended `session-use` entry.
    pub debits: usize,
}

fn row_live<'a>(cfg: &VCfg, c: &Value, j: &mut Journal, path: &GrantPath<'a>) -> Result<RowCtx<'a>, Code> {
    let rp = path.rp();
    let del = rp.get("delegate").ok_or(S)?;
    let ordinal = path.ordinal().ok_or(S)?;
    let mut cur = 0u64;
    let mut hit: Option<(&'a Value, &'a Value, u64)> = None;
    'outer: for g in arr(del.get("groups")) {
        for r in arr(g.get("ranges")) {
            let n = r.u64_at("count").unwrap_or(0);
            if ordinal > cur && ordinal <= cur + n {
                hit = Some((g, r, ordinal - cur - 1));
                break 'outer;
            }
            cur += n;
        }
    }
    let (group, range, idx) = hit.ok_or(S)?;
    let template = group.get("template").ok_or(S)?;
    if let Some(stx) = range.str_at("stop_txid") {
        let stop = obj(vec![
            ("txid", Value::s(stx)),
            ("vout", Value::Int(range.u64_at("stop_first").unwrap_or(0) + idx)),
            ("script_policy", range.get("stop_script_policy").cloned().unwrap_or(Value::Null)),
        ]);
        match chain::seal_state(cfg, c, &stop, cfg.operator_min_depth) {
            Ok(SealState::Unspent) => {}
            Ok(SealState::Revoked) => {
                let subj = obj(vec![
                    ("subject_kind", Value::s("row")),
                    ("grant_id", Value::s(&path.root_id)),
                    ("ordinal", Value::Int(ordinal)),
                ]);
                j.close(cfg, subj, "GRANT_ROW_STOPPED", c.u64_at("now").unwrap_or(0), c.u64_at("tip_height"))?;
                return Err("GRANT_ROW_STOPPED");
            }
            Err(_) => return Err("SEAL_UNAVAILABLE"),
        }
    }
    Ok(RowCtx {
        ordinal,
        template,
        row_coin: (range.str_at("txid").unwrap_or("").to_string(), range.u64_at("first").unwrap_or(0) + idx),
    })
}

/// Live seal, height window and calendar cutoff of a bound contract / framework.
fn contract_doc_live(cfg: &VCfg, c: &Value, j: &mut Journal, doc: &Value, id: &str) -> Result<(), Code> {
    if j.id_closure("contract", id).is_some() || j.id_closure("framework", id).is_some() {
        return Err("SEAL_SPENT");
    }
    let seal = doc.get("seal").ok_or("CONTRACT_SEAL_MISSING")?;
    let comp = script::compile_policy(seal.get("script_policy").unwrap_or(&NULL)).map_err(|_| "CONTRACT_SEAL_MISSING")?;
    let ch = Chain::new(c);
    match ch
        .output(seal.str_at("txid").unwrap_or(""), seal.u64_at("vout").unwrap_or(0))
        .and_then(|o| o.str_at("script_pubkey_hex"))
        .and_then(unhex)
    {
        Some(spk) if script::trailing_spk(&spk) == comp.script_pubkey => {}
        _ => return Err("CONTRACT_SEAL_MISSING"),
    }
    match chain::seal_state(cfg, c, seal, cfg.operator_min_depth)? {
        SealState::Unspent => {}
        SealState::Revoked => {
            j.close(cfg, subj_id("contract", id), "SEAL_SPENT", c.u64_at("now").unwrap_or(0), c.u64_at("tip_height"))?;
            return Err("SEAL_SPENT");
        }
    }
    let w = doc.get("window").unwrap_or(&NULL);
    let tip = c.u64_at("tip_height").unwrap_or(0);
    if tip < w.u64_at("not_before_height").unwrap_or(0) || w.u64_at("not_after_height").map(|na| tip >= na).unwrap_or(false) {
        return Err("GRANT_WINDOW_CLOSED");
    }
    if w.u64_at("not_after_unix").map(|nu| chain::decision_now(c) >= nu).unwrap_or(false) {
        return Err("GRANT_WINDOW_CLOSED");
    }
    Ok(())
}

struct Live<'a> {
    path: GrantPath<'a>,
    ictx: grants::IssuerCtx,
    row: Option<RowCtx<'a>>,
    contract: Option<&'a Value>,
}

/// Live §4 backing-grant re-verification of one in-session request. Any failure of this block
/// invalidates the session.
fn live_backing<'a>(cfg: &VCfg, c: &'a Value, j: &mut Journal, req: &UseReq<'a>, sess: &Value, entries: &'a [Value]) -> Result<Live<'a>, Code> {
    let g = req.grant_env.filter(|g| g.is_obj()).ok_or(S)?;
    wire_typed(cfg, g, "seallink-grant/1")?;
    let gp = g.get("payload").unwrap_or(&NULL);
    chain_pin(cfg, gp)?;
    let gid = grants::grant_id(g);
    if sess.str_at("grant_id") != Some(gid.as_str()) {
        return Err(S);
    }
    let (root, child) = if gp.has("parent") {
        let parent = req.parent_grant_env.filter(|x| x.is_obj()).ok_or(S)?;
        wire_typed(cfg, parent, "seallink-grant/1")?;
        chain_pin(cfg, parent.get("payload").unwrap_or(&NULL))?;
        if gp.path_str("parent.grant_id") != Some(grants::grant_id(parent).as_str()) {
            return Err(S);
        }
        (parent, Some(g))
    } else {
        (g, None)
    };
    let anchored = !entries.is_empty();
    if anchored && entries.len() != 1 + child.is_some() as usize {
        return Err(S);
    }
    let path = GrantPath {
        root,
        child,
        root_id: grants::grant_id(root),
        child_id: child.map(grants::grant_id),
        root_entry: entries.first().unwrap_or(&NULL),
        child_entry: if child.is_some() { entries.get(1) } else { None },
    };
    if anchored
        && (path.root_entry.str_at("grant_id") != Some(path.root_id.as_str())
            || path.child_entry.map(|e| e.str_at("grant_id") != path.child_id.as_deref()).unwrap_or(false))
    {
        return Err(S);
    }
    let rp = path.rp();
    if !sessionable_shape(gp) || !sessionable_shape(rp) {
        return Err(S);
    }
    // durable closures, then the root issuer's live `link.grant` / `0x0b` / origin status
    grants::step6_closures(c, j, &path, None, req.contract_env)?;
    if let Some(h) = sess.u64_at("root_recent_height") {
        if rp.str_at("recent_block").and_then(|b| grants::block_height(c, b)) != Some(h) {
            return Err(S);
        }
    }
    let ictx = grants::step7_issuer(cfg, c, j, &path, &req.present)?;
    // depth 2: live row / stop coin
    let row = if child.is_some() {
        if gp.path_str("parent.grant_id") != Some(path.root_id.as_str()) || !rp.has("delegate") {
            return Err(S);
        }
        Some(row_live(cfg, c, j, &path)?)
    } else {
        None
    };
    // height / calendar windows, active-chain issuance anchors, live revocation seals
    grants::grant_window(c, rp)?;
    if child.is_some() {
        grants::grant_window(c, gp)?;
    }
    if anchored {
        grants::verify_issuance(cfg, c, root, path.root_entry, false, None)?;
        if let (Some(ch), Some(ce)) = (child, path.child_entry) {
            grants::verify_issuance(cfg, c, ch, ce, true, row.as_ref().map(|r| &r.row_coin))?;
        }
    }
    grants::grant_seal(cfg, c, j, root, &path.root_id, None, None)?;
    if let Some(ch) = child {
        grants::grant_seal(cfg, c, j, ch, path.child_id.as_deref().unwrap_or(""), None, None)?;
    }
    // bound contract and framework
    let mut contract = None;
    if let Some(cid) = rp.str_at("contract_id") {
        let k = req.contract_env.filter(|x| x.is_obj()).ok_or(S)?;
        wire_typed(cfg, k, "seallink-contract/1")?;
        chain_pin(cfg, k)?;
        if contracts::contract_id(k) != cid {
            return Err(S);
        }
        contract_doc_live(cfg, c, j, k, cid)?;
        if let Some(fid) = k.str_at("framework_id") {
            let fw = req.framework_contract_env.filter(|x| x.is_obj()).ok_or(S)?;
            wire_typed(cfg, fw, "seallink-contract/1")?;
            chain_pin(cfg, fw)?;
            if contracts::contract_id(fw) != fid || fw.has("framework_id") {
                return Err(S);
            }
            contract_doc_live(cfg, c, j, fw, fid)?;
        }
        contract = Some(k);
    }
    Ok(Live { path, ictx, row, contract })
}

/// `verify_bearer_session` (SPEC-06 §5 item 2).
pub fn verify_bearer_session(cfg: &VCfg, c: &Value, j: &mut Journal, req: &UseReq) -> Result<Used, Code> {
    if !cfg.modules.has(MODULE) {
        return Err("ACTION_UNSUPPORTED");
    }
    if !token_ok(req.token) {
        return Err(S);
    }
    let (action, target, args) = match (req.action, req.target, req.arguments) {
        (Some(a), Some(t), Some(g)) if g.is_obj() => (a, t, g),
        _ => return Err(S),
    };
    let exec = req.exec.unwrap_or(&NULL);
    let prof = grants::action_profile(cfg, exec, action);
    let risk = prof.and_then(|p| p.u64_at("risk_class")).unwrap_or(1);
    chain::check_chain_observation(cfg, c, risk)?;
    j.check_partition(cfg)?;
    j.check_continuity()?;
    let now = c.u64_at("now").unwrap_or(0);
    let token_sha = hex(&sha256(req.token.as_bytes()));
    let (key, sess) = find_by_token(j, &token_sha).ok_or(S)?;
    if !is_open(&sess) || now >= session_exp(&sess) || sess.str_at("slot_binding") != Some(req.slot_binding) {
        return Err(S);
    }
    let session_id = sess.str_at("session_id").unwrap_or(&key).to_string();
    let entries: Vec<Value> = arr(sess.get("proof_path")).to_vec();
    // live backing grant: every failure invalidates the session
    let live = live_backing(cfg, c, j, req, &sess, &entries).map_err(|e| match e {
        "JOURNAL_FENCED" | "JOURNAL_LOST" => e,
        _ => S,
    })?;
    let path = &live.path;
    let lp = path.lp();
    // contract terms and agreed runtime configuration
    if let Some(k) = live.contract {
        if !arr(k.get("machine_clause_indices")).is_empty() {
            let disclosed = req.disclosed_clauses.ok_or(S)?;
            let mut gs = vec![path.root];
            if let Some(ch) = path.child {
                gs.push(ch);
            }
            grants::machine_clauses(cfg, k, Some(disclosed), &gs)?;
        }
        config_check(k, exec, action == "agent/session")?;
        if action == "agent/session" && args.str_at("op") == Some("start") && args.str_at("config_sha256") != k.str_at("config_sha256") {
            return Err("CONTRACT_CONFIG_MISMATCH");
        }
    }
    // executor / executor_ref re-resolution and provider binding
    grants::step10d_executor(cfg, c, j, path, &live.ictx, exec, &req.present)?;
    let supported = exec.arr_at("actions").map(|a| a.iter().any(|x| x.as_str() == Some(action))).unwrap_or(true);
    let in_grant = caps_of(lp).iter().any(|cap| cap.str_at("action") == Some(action));
    let prof = match prof {
        Some(p) if supported && in_grant => p,
        _ => return Err("INVOKE_ACTION_DENIED"),
    };
    if prof.bool_at("allows_bearer_session") == Some(false) {
        return Err(S);
    }
    if prof.bool_at("mechanical").unwrap_or(true) && (lp.has("terms_text") || path.rp().has("terms_text")) {
        return Err("GRANT_TEXT_FORBIDDEN");
    }
    grants::target_authority(cfg, c, j, prof, target, path, &live.ictx, exec, &req.present)?;
    // closed profile argument schema, capability, where predicates
    if let Some(schema) = prof.str_at("args_schema") {
        // unsigned transport arguments: the closed schema decides first (uniform WIRE_MEMBER)
        if !cfg.reg.schemas.is_valid(schema, args) {
            return Err("WIRE_MEMBER");
        }
        wire::verify_fragment(cfg.reg, schema, args)?;
    }
    let cap = grants::match_capability(lp, action, target, args, req.actual_message_meta, None, &live.ictx, exec)?;
    // quotas: required on capability AND session, then session -> own -> [row] per quota
    let sq = arr(sess.get("quotas"));
    if !required_present(Some(prof), sq, target) {
        return Err("QUOTA_EXCEEDED");
    }
    let acct = grants::build_reservations(c, j, path, live.row.as_ref(), Some(prof), cap, action, target, args)?;
    let per = 1 + live.row.is_some() as usize;
    let tip = c.u64_at("tip_height").unwrap_or(0);
    let dnow = chain::decision_now(c);
    let mut debits: Vec<Value> = Vec::new();
    for (i, q) in arr(cap.get("quotas")).iter().enumerate() {
        let k = qkey(q);
        if let Some(s) = sq.iter().find(|s| qkey(s) == k) {
            let amount = grants::quota_debit(q, action, args)?;
            let window = q.str_at("window").unwrap_or("term");
            let bucket = grants::bucket_id(window, lp.u64_at("not_before_height").unwrap_or(0), tip, dnow);
            let used = j.used(&format!("session:{}", session_id), &qkey_str(q), &bucket);
            if qmax(s).map(|m| used + amount > m).unwrap_or(true) {
                return Err("QUOTA_EXCEEDED");
            }
            debits.push(obj(vec![
                ("account", Value::s("session")),
                ("grant_id", Value::s(path.leaf_id())),
                ("quota_kind", q.get("kind").cloned().unwrap_or(Value::Null)),
                ("resource", q.get("resource").cloned().unwrap_or(Value::Null)),
                ("unit", q.get("unit").cloned().unwrap_or(Value::Null)),
                ("window", q.get("window").cloned().unwrap_or(Value::Null)),
                ("bucket_id", Value::s(&bucket)),
                ("amount", Value::s(&amount.to_string())),
            ]));
        }
        debits.extend(acct.iter().skip(i * per).take(per).cloned());
    }
    let n = debits.len();
    let body = obj(vec![
        ("session_id", Value::s(&session_id)),
        ("grant_id", Value::s(path.leaf_id())),
        ("action", Value::s(action)),
        ("recorded_at", Value::Int(dnow)),
        ("debits", Value::Arr(debits)),
    ]);
    j.append(cfg, "session-use", body)?;
    Ok(Used { session_id, debits: n })
}
