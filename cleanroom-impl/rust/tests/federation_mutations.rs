//! Negative controls for `verify_federation_disclosure` (`federation` runner, SPEC-07 §3).
//!
//! Every probe starts from a vector of `vectors/security-conformance.json`, applies ONE defect
//! to an unsigned carrier (peer context, local policy, chain view, journal, verifier modules)
//! and requires the intended refusal. The unmutated ADMIT vectors are asserted to ADMIT first,
//! so a verifier that refuses everything cannot satisfy these tests. Limits: the probes never
//! re-sign (no private keys), so signed grant / owner-command members are only reachable through
//! published vectors; ward issuers and contract-bound ADMITs are not covered (no usable base).

use seallink::federation;
use seallink::journal::Journal;
use seallink::json::Value;
use seallink::registry::{find_repo_root, Registry};
use seallink::suites::load_vectors;
use seallink::verifier::VCfg;

/// Screening ADMIT: key recipient, bounded (`seallink/count`) grant, trusted peer `id/peer-b`.
const SCREEN: &str = "d8-mk-2a-federation-screening-exact-nb-admit";
/// Phase-2 ADMIT: named recipient `id/peer-b`, one direct hop, L2 P-256 approval command.
const PII: &str = "federation-contour-a-p256-l2-admit";
const DENIED: &str = "FEDERATION_POLICY_DENIED";

fn reg() -> Registry {
    Registry::load(&find_repo_root()).expect("registry")
}

fn case(reg: &Registry, id: &str) -> Value {
    let d = load_vectors(reg, "security-conformance.json").expect("vectors");
    d.arr_at("cases")
        .unwrap()
        .iter()
        .find(|c| c.str_at("id") == Some(id))
        .unwrap_or_else(|| panic!("vector {} not found", id))
        .clone()
}

fn at_mut<'a>(v: &'a mut Value, path: &[&str]) -> &'a mut Value {
    let mut cur = v;
    for seg in path {
        cur = match cur {
            Value::Obj(o) => o.get_mut(*seg).unwrap_or_else(|| panic!("no key {}", seg)),
            Value::Arr(a) => a.get_mut(seg.parse::<usize>().unwrap()).unwrap(),
            _ => panic!("cannot descend into scalar at {}", seg),
        };
    }
    cur
}

fn set(v: &mut Value, path: &[&str], key: &str, val: Value) {
    at_mut(v, path).set(key, val);
}

fn remove(v: &mut Value, path: &[&str], key: &str) {
    match at_mut(v, path) {
        Value::Obj(o) => {
            o.remove(key).unwrap_or_else(|| panic!("no key {}", key));
        }
        _ => panic!("not an object"),
    }
}

fn strs(items: &[&str]) -> Value {
    Value::Arr(items.iter().map(|s| Value::s(s)).collect())
}

/// Run the verifier on a case with a journal built from `inputs.journal` (absent -> none).
fn verify(reg: &Registry, c: &Value) -> (Result<(), &'static str>, Option<Journal>) {
    let cfg = VCfg::from_case(reg, c);
    let inp = c.get("inputs").unwrap();
    let mut j = inp.opt("journal").map(|s| Journal::from_seed(&cfg, s).expect("journal seed"));
    let r = federation::verify_federation_disclosure(
        &cfg,
        inp.opt("chain"),
        j.as_mut(),
        inp.get("grant").unwrap(),
        inp.get("peer_ctx").unwrap(),
        inp.get("policy").unwrap(),
    );
    (r, j)
}

/// Refusal `code` with zero journal writes.
fn refuses_clean(reg: &Registry, c: &Value, code: &str, what: &str) {
    let (r, j) = verify(reg, c);
    assert_eq!(r.err(), Some(code), "{}", what);
    assert_eq!(j.map(|j| j.writes).unwrap_or(0), 0, "{}: refusal must not write", what);
}

// Claim: the unmutated screening vector admits and Phase 1 appends nothing to the journal
// (positive control for every screening probe below).
#[test]
fn screening_base_admits_without_writes() {
    let reg = reg();
    let (r, j) = verify(&reg, &case(&reg, SCREEN));
    assert_eq!(r, Ok(()));
    assert_eq!(j.unwrap().writes, 0);
}

// Claim: with journal, chain and issuance anchor all valid, the pinned trust policy alone
// denies an untrusted or unidentified peer (the published `branch-fed-screening-untrusted-peer`
// vector cannot show this: it carries neither a journal nor an `issuance_txid`).
#[test]
fn screening_trust_gate_is_isolated() {
    let reg = reg();
    let mut c = case(&reg, SCREEN);
    set(&mut c, &["inputs", "policy"], "trusted_peers", strs(&["id/somebody-else"]));
    refuses_clean(&reg, &c, DENIED, "untrusted peer");
    let mut c = case(&reg, SCREEN);
    remove(&mut c, &["inputs", "policy"], "trusted_peers");
    refuses_clean(&reg, &c, DENIED, "no trust policy at all");
    let mut c = case(&reg, SCREEN);
    remove(&mut c, &["inputs", "peer_ctx"], "peer_id");
    refuses_clean(&reg, &c, DENIED, "peer identity not bound");
}

// Claim: `policy.peer_min_tier` only narrows: a lower / missing `peer_tier` is denied, an equal
// tier admits (boundary `>=`).
#[test]
fn screening_peer_tier_narrows_only() {
    let reg = reg();
    let mut c = case(&reg, SCREEN);
    set(&mut c, &["inputs", "policy"], "peer_min_tier", Value::Int(2));
    refuses_clean(&reg, &c, DENIED, "peer_tier missing");
    set(&mut c, &["inputs", "peer_ctx"], "peer_tier", Value::Int(1));
    refuses_clean(&reg, &c, DENIED, "peer_tier below minimum");
    set(&mut c, &["inputs", "peer_ctx"], "peer_tier", Value::Int(2));
    assert_eq!(verify(&reg, &c).0, Ok(()));
}

// Claim: a screening grant without per-peer quotas is denied by the quota gate itself. Base:
// the zero-quota vector `...-wrong-named-peer-refuse` with its peer binding repaired, so the
// missing quotas are the only remaining defect (journal + anchor are valid there).
#[test]
fn screening_quota_gate_is_isolated() {
    let reg = reg();
    let mut c = case(&reg, "d10-l1-federation-screening-wrong-named-peer-refuse");
    set(&mut c, &["inputs", "peer_ctx"], "peer_id", Value::s("id/peer-b"));
    set(&mut c, &["inputs", "policy"], "trusted_peers", strs(&["id/peer-b"]));
    refuses_clean(&reg, &c, DENIED, "bounded screening grant required");
}

// Claim: BOTH a FencedJournal and a ChainView are mandatory; the module gate precedes
// everything and writes nothing even when a journal is supplied.
#[test]
fn journal_chain_and_module_gates() {
    let reg = reg();
    let mut c = case(&reg, SCREEN);
    remove(&mut c, &["inputs"], "journal");
    assert_eq!(verify(&reg, &c).0, Err(DENIED));
    let mut c = case(&reg, SCREEN);
    remove(&mut c, &["inputs"], "chain");
    refuses_clean(&reg, &c, DENIED, "chain view omitted");
    let mut c = case(&reg, SCREEN);
    set(&mut c, &["inputs"], "enabled_modules", strs(&["core"]));
    refuses_clean(&reg, &c, "ACTION_UNSUPPORTED", "module not declared");
    let mut c = case(&reg, SCREEN);
    set(&mut c, &["inputs", "peer_ctx"], "phase", Value::s("triage"));
    refuses_clean(&reg, &c, DENIED, "unknown phase");
}

// Claim: the live issuance anchor is mandatory and `recent_block` must be on the active chain
// strictly below the anchor: a missing `issuance_txid` and `R == A` refuse
// CHAIN_FRAME_INVALID, an unknown `recent_block` refuses CHAIN_RECENCY_INVALID.
#[test]
fn issuance_anchor_and_recent_block() {
    let reg = reg();
    let mut c = case(&reg, SCREEN);
    remove(&mut c, &["inputs", "peer_ctx"], "issuance_txid");
    refuses_clean(&reg, &c, "CHAIN_FRAME_INVALID", "issuance_txid omitted");

    let base = case(&reg, SCREEN);
    let rb = base.path_str("inputs.grant.payload.recent_block").unwrap().to_string();
    let anchor = base.path_str("inputs.peer_ctx.issuance_txid").unwrap().to_string();
    let a_h = base.get("inputs").unwrap().get("chain").unwrap().get("txs").unwrap().get(&anchor).unwrap().u64_at("confirmed_height").unwrap();
    let mut c = base.clone();
    set(&mut c, &["inputs", "chain", "blocks"], &rb, Value::Int(a_h));
    refuses_clean(&reg, &c, "CHAIN_FRAME_INVALID", "recent_block height == anchor height");
    let mut c = base.clone();
    set(&mut c, &["inputs", "chain", "blocks"], &rb, Value::Int(a_h - 1));
    assert_eq!(verify(&reg, &c).0, Ok(()), "R == A - 1 is the last admissible recent_block");
    let mut c = base;
    remove(&mut c, &["inputs", "chain", "blocks"], &rb);
    refuses_clean(&reg, &c, "CHAIN_RECENCY_INVALID", "recent_block not on the active chain");
}

// Claim: a revocation seal observed spent refuses SEAL_SPENT and durably closes the grant with
// exactly one closure entry; the repeat is answered from the journal with zero further writes.
#[test]
fn spent_seal_writes_one_durable_closure() {
    let reg = reg();
    let mut c = case(&reg, SCREEN);
    let seal_txid = c.path_str("inputs.grant.payload.revocation.seal.txid").unwrap().to_string();
    set(&mut c, &["inputs", "chain", "txs", &seal_txid, "outputs", "0"], "absent_from_utxo", Value::Bool(true));
    let cfg = VCfg::from_case(&reg, &c);
    let inp = c.get("inputs").unwrap();
    let mut j = Journal::from_seed(&cfg, inp.get("journal").unwrap()).unwrap();
    let mut call = |j: &mut Journal| {
        federation::verify_federation_disclosure(
            &cfg,
            inp.opt("chain"),
            Some(j),
            inp.get("grant").unwrap(),
            inp.get("peer_ctx").unwrap(),
            inp.get("policy").unwrap(),
        )
    };
    assert_eq!(call(&mut j), Err("SEAL_SPENT"));
    assert_eq!((j.writes, j.closure_writes), (1, 1));
    assert_eq!(call(&mut j), Err("GRANT_CLOSED"));
    assert_eq!((j.writes, j.closure_writes), (1, 1));
}

// Claim: a configured `policy.local_executor` must equal the grant's concrete executor in name
// AND key; the matching pin admits.
#[test]
fn local_executor_pin() {
    let reg = reg();
    let base = case(&reg, SCREEN);
    let name = base.path_str("inputs.grant.payload.executor.name").unwrap().to_string();
    let key = base.path_str("inputs.grant.payload.executor.key").unwrap().to_string();
    let pin = |n: &str, k: &str| {
        let mut o = Value::obj();
        o.set("name", Value::s(n));
        o.set("key", Value::s(k));
        o
    };
    let mut c = base.clone();
    set(&mut c, &["inputs", "policy"], "local_executor", pin(&name, &key));
    assert_eq!(verify(&reg, &c).0, Ok(()));
    let mut c = base.clone();
    set(&mut c, &["inputs", "policy"], "local_executor", pin(&name, &"11".repeat(32)));
    refuses_clean(&reg, &c, "GRANT_EXECUTOR_MISMATCH", "same name, other receipt key");
    let mut c = base;
    set(&mut c, &["inputs", "policy"], "local_executor", pin("id/other-vault", &key));
    refuses_clean(&reg, &c, "GRANT_EXECUTOR_MISMATCH", "other executor name");
}

// Claim: Phase 2 admits exactly once: the ADMIT appends ONE `nonce` entry
// (`scope = "owner-command"`), and re-presenting the same approval command on that journal
// refuses INVOKE_REPLAY with zero further writes.
#[test]
fn pii_admits_once_then_replay_refuses() {
    let reg = reg();
    let c = case(&reg, PII);
    let cfg = VCfg::from_case(&reg, &c);
    let inp = c.get("inputs").unwrap();
    let mut j = Journal::from_seed(&cfg, inp.get("journal").unwrap()).unwrap();
    let mut call = |j: &mut Journal| {
        federation::verify_federation_disclosure(
            &cfg,
            inp.opt("chain"),
            Some(j),
            inp.get("grant").unwrap(),
            inp.get("peer_ctx").unwrap(),
            inp.get("policy").unwrap(),
        )
    };
    assert_eq!(call(&mut j), Ok(()));
    assert_eq!(j.writes, 1);
    let e = j.entries.last().unwrap();
    assert_eq!(e.str_at("kind"), Some("nonce"));
    assert_eq!(e.path_str("body.scope"), Some("owner-command"));
    assert_eq!(e.path_str("body.nonce"), inp.path_str("peer_ctx.approval_command.payload.nonce"));
    assert_eq!(call(&mut j), Err("INVOKE_REPLAY"));
    assert_eq!(j.writes, 1);
}

// Claim: Contour A is one direct hop to the exact recipient: an extra hop, a foreign actor and
// a relay-class role on the single hop are each denied without consuming the approval nonce.
#[test]
fn pii_contour_a_single_direct_hop() {
    let reg = reg();
    let hop = |actor: &str, role: &str| {
        let mut o = Value::obj();
        o.set("actor", Value::s(actor));
        o.set("role", Value::s(role));
        o
    };
    let mut c = case(&reg, PII);
    set(
        &mut c,
        &["inputs", "peer_ctx"],
        "route_hops",
        Value::Arr(vec![hop("id/relay-1", "relay"), hop("id/peer-b", "counterparty")]),
    );
    refuses_clean(&reg, &c, DENIED, "two hops");
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "peer_ctx"], "route_hops", Value::Arr(vec![hop("id/peer-c", "counterparty")]));
    refuses_clean(&reg, &c, DENIED, "hop actor is not the grant recipient");
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "peer_ctx"], "route_hops", Value::Arr(vec![hop("id/peer-b", "hub")]));
    refuses_clean(&reg, &c, DENIED, "hub role on the single hop");
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "peer_ctx"], "route_hops", Value::Arr(vec![]));
    refuses_clean(&reg, &c, DENIED, "no hop");
}

// Claim: the disclosed field set is bound: `peer_ctx.fields_sha256` must be present and equal
// to the approved `arguments.fields_sha256`; the approval command itself is mandatory.
#[test]
fn pii_fields_commitment_and_approval_presence() {
    let reg = reg();
    let mut c = case(&reg, PII);
    remove(&mut c, &["inputs", "peer_ctx"], "fields_sha256");
    refuses_clean(&reg, &c, DENIED, "fields_sha256 omitted");
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "peer_ctx"], "fields_sha256", Value::s(&"5a".repeat(32)));
    refuses_clean(&reg, &c, DENIED, "fields_sha256 differs from the approved set");
    let mut c = case(&reg, PII);
    remove(&mut c, &["inputs", "peer_ctx"], "approval_command");
    refuses_clean(&reg, &c, DENIED, "approval command omitted");
}

// Claim: the L2 approval is verified against the holder's confirmed manifest and salted
// `sets.devices`: no device proof -> DEVICE_UNAUTHORIZED, no manifest anywhere ->
// MANIFEST_UNAVAILABLE, command outside `[iat, exp)` -> INVOKE_TIME_INVALID.
#[test]
fn pii_device_manifest_and_command_window() {
    let reg = reg();
    let mut c = case(&reg, PII);
    remove(&mut c, &["inputs", "peer_ctx"], "device_proof");
    refuses_clean(&reg, &c, "DEVICE_UNAUTHORIZED", "device proof omitted");

    let mut c = case(&reg, PII);
    let shas: Vec<String> = match at_mut(&mut c, &["inputs", "peer_ctx", "manifests"]) {
        Value::Obj(o) => o.keys().cloned().collect(),
        _ => panic!("manifests"),
    };
    remove(&mut c, &["inputs", "peer_ctx"], "manifests");
    for s in &shas {
        if at_mut(&mut c, &["inputs", "chain", "manifests"]).has(s) {
            remove(&mut c, &["inputs", "chain", "manifests"], s);
        }
    }
    refuses_clean(&reg, &c, "MANIFEST_UNAVAILABLE", "holder manifest unavailable");

    let mut c = case(&reg, PII);
    let exp = c.path_u64("inputs.peer_ctx.approval_command.payload.exp").unwrap();
    set(&mut c, &["inputs", "chain"], "now", Value::Int(exp));
    refuses_clean(&reg, &c, "INVOKE_TIME_INVALID", "now == command exp");
}

// Claim: local policy may only narrow Phase 2: a per-peer `allow_pii = false` and a contour
// other than "A" are denied; `allow_pii = true` leaves the ADMIT intact.
#[test]
fn pii_local_policy_narrows_only() {
    let reg = reg();
    let peer_policy = |allow: bool| {
        let mut pp = Value::obj();
        pp.set("allow_pii", Value::Bool(allow));
        let mut m = Value::obj();
        m.set("id/peer-b", pp);
        m
    };
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "policy"], "peer_policies", peer_policy(false));
    refuses_clean(&reg, &c, DENIED, "allow_pii = false");
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "policy"], "peer_policies", peer_policy(true));
    assert_eq!(verify(&reg, &c).0, Ok(()));
    let mut c = case(&reg, PII);
    set(&mut c, &["inputs", "policy"], "pii_contour", Value::s("B"));
    refuses_clean(&reg, &c, DENIED, "contour other than A");
}

// Claim (characterisation, gaps/federation.md FD-03 / FD-07): a contract-bound grant whose
// contract declares `machine_clause_indices` is denied when no clause disclosure is presented.
// Base: `d16-mut-federation-local-executor-mismatch-refuse` with its executor pin repaired; no
// published federation vector admits a contract-bound grant, so there is no positive control
// for the contract path.
#[test]
fn contract_bound_grant_without_clause_disclosure_is_denied() {
    let reg = reg();
    let mut c = case(&reg, "d16-mut-federation-local-executor-mismatch-refuse");
    let key = c.path_str("inputs.grant.payload.executor.key").unwrap().to_string();
    set(&mut c, &["inputs", "policy", "local_executor"], "key", Value::s(&key));
    refuses_clean(&reg, &c, DENIED, "machine clauses undisclosed");
}

// Claim (characterisation, gaps/federation.md FD-08): the four published refusals that carry
// neither a journal nor an `issuance_txid` do not isolate the gate their note names — once a
// journal is supplied they stop at the mandatory issuance anchor.
#[test]
fn journal_less_policy_vectors_are_not_single_defect() {
    let reg = reg();
    for id in [
        "branch-fed-screening-untrusted-peer",
        "branch-fed-pii-missing-approval-cmd",
        "branch-fed-pii-level1-approval-rejected",
        "bnd-fed-screening-trusted-peer-zero-quota-refuse",
    ] {
        let mut c = case(&reg, id);
        assert_eq!(verify(&reg, &c).0, Err(DENIED), "{} as published", id);
        let mut j = Value::obj();
        j.set("journal_id", Value::s(&"ab".repeat(32)));
        set(&mut c, &["inputs"], "journal", j);
        assert_eq!(verify(&reg, &c).0, Err("CHAIN_FRAME_INVALID"), "{} with a journal", id);
    }
}
