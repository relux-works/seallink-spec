//! Negative controls for the Tier-2 SPV verifier (`tier2_name_history` runner).
//!
//! Every probe starts from an ADMIT vector of `vectors/security-conformance.json`, applies ONE
//! mutation that the published suite does not exercise, and requires the intended refusal. The
//! unmutated vector is asserted to ADMIT first, so a verifier that refuses everything cannot
//! satisfy these tests. Limits: the probes mutate serialized fields only (no re-signing and no
//! re-mining), so they cannot reach checks that need a freshly valid signature or PoW.

use seallink::json::Value;
use seallink::registry::{find_repo_root, Registry};
use seallink::runners;
use seallink::suites::load_vectors;
use seallink::verifier::Outcome;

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

fn run(reg: &Registry, c: &Value) -> Outcome {
    let f = runners::registry()["tier2_name_history"];
    f(reg, c)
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

fn set_str(v: &mut Value, path: &[&str], s: &str) {
    *at_mut(v, path) = Value::Str(s.to_string());
}

fn get_str(v: &mut Value, path: &[&str]) -> String {
    at_mut(v, path).as_str().unwrap().to_string()
}

fn flip_hex(s: &str, pos: usize) -> String {
    let mut b: Vec<u8> = s.bytes().collect();
    b[pos] = if b[pos] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}

const P2WPKH: &str = "d11-tier2-spv-p2wpkh-low-s-admit";

fn assert_admit(reg: &Registry, c: &Value) {
    assert_eq!(run(reg, c), Outcome::admit(), "baseline vector must ADMIT");
}

fn assert_refuse(reg: &Registry, c: &Value, code: &str) {
    assert_eq!(run(reg, c), Outcome::refuse(code));
}

// Claim: the Merkle position is bound — the same branches at a different tx_index do not prove
// the transaction (check 3).
#[test]
fn wrong_tx_index_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    *at_mut(&mut c, &["inputs", "page", "updates", "0", "tx_index"]) = Value::Int(2);
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: the coinbase leg of the witness tree is verified — a tampered wtxid_coinbase_branch
// breaks the BIP-141 commitment binding (check 5).
#[test]
fn tampered_witness_coinbase_branch_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let p = ["inputs", "page", "updates", "0", "wtxid_coinbase_branch", "0"];
    let h = get_str(&mut c, &p);
    set_str(&mut c, &p, &flip_hex(&h, 0));
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: the coinbase witness reserved value participates in the commitment (check 4/5).
#[test]
fn tampered_witness_reserved_value_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let p = ["inputs", "page", "updates", "0", "coinbase_tx_hex"];
    let h = get_str(&mut c, &p);
    // serialized tail: <01> <20> <32B reserved> <locktime 4B>
    let pos = h.len() - 8 - 64;
    assert_eq!(&h[pos - 4..pos], "0120", "unexpected coinbase witness layout");
    set_str(&mut c, &p, &flip_hex(&h, pos + 1));
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: the proof is bound to the page's name — an otherwise valid update of another name
// does not verify.
#[test]
fn foreign_name_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    set_str(&mut c, &["inputs", "page", "name"], "id/someone-else");
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: updates[0] must spend exactly the pinned registration outpoint (no cross-registration
// injection) — both txid and vout are bound.
#[test]
fn foreign_registration_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let mut c1 = c.clone();
    let p = ["inputs", "page", "registration", "txid"];
    let h = get_str(&mut c1, &p);
    set_str(&mut c1, &p, &flip_hex(&h, 0));
    assert_refuse(&reg, &c1, "TICKET_PROOF_INVALID");
    *at_mut(&mut c, &["inputs", "page", "registration", "vout"]) = Value::Int(1);
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: the spent name output must be controlled by the verifier's expected owner policy — a
// valid proof under a different (valid) key does not verify (check 6).
#[test]
fn foreign_owner_policy_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    set_str(
        &mut c,
        &["inputs", "expected_owner_policy", "pk"],
        "03b84841db00e4939dda6577b150c5cbb6f69f5fbe21380b395a0dbdd4475b25bc",
    );
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: the sighash type byte is covered by the BIP-143 digest — relabelling SIGHASH_ALL as
// SIGHASH_NONE without re-signing invalidates the signature (check 7) instead of silently
// downgrading owner_authored.
#[test]
fn relabelled_sighash_type_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let p = ["inputs", "page", "updates", "0", "tx_hex"];
    let h = get_str(&mut c, &p);
    let needle = "012103e138c063c9";
    let pos = h.find(needle).expect("signature tail not found");
    let mutated = format!("{}02{}", &h[..pos], &h[pos + 2..]);
    set_str(&mut c, &p, &mutated);
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: prevout_tx is bound by txid — changing the spent amount (which BIP-143 commits to)
// detaches the proof from the spent outpoint.
#[test]
fn tampered_prevout_tx_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let p = ["inputs", "page", "updates", "0", "prevout_tx_hex"];
    let h = get_str(&mut c, &p);
    let pos = h.find("40420f0000000000").expect("name output amount not found");
    set_str(&mut c, &p, &flip_hex(&h, pos));
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
}

// Claim: Tier-2 SPV is restricted to the verifier's pinned Namecoin network — a page for a
// different pinned network, or for a non-Namecoin qualified network id, refuses CHAIN_MISMATCH.
#[test]
fn network_mismatch_refused() {
    let reg = reg();
    let mut c = case(&reg, P2WPKH);
    assert_admit(&reg, &c);
    let mut c1 = c.clone();
    set_str(&mut c1, &["inputs", "pinned_network"], "main");
    assert_refuse(&reg, &c1, "CHAIN_MISMATCH");
    set_str(&mut c, &["inputs", "page", "network"], "slchain:main");
    assert_refuse(&reg, &c, "CHAIN_MISMATCH");
}

// Claim: an owner-authored 0x13 VOLUNTARY_REBIND fails closed unless the caller explicitly opts
// in via allow_unresolved_voluntary_rebind. Limit: the opt-in ADMIT is an inferred reading of
// RUNNERS.md §4.5 (no published vector sets this input).
#[test]
fn unresolved_rebind_requires_explicit_opt_in() {
    let reg = reg();
    let mut c = case(&reg, "d13-blk8-tier2-0x13-surfaced-refuse-incomplete");
    assert_refuse(&reg, &c, "ORIGIN_STATUS_INCOMPLETE");
    if let Some(Value::Obj(o)) = c.get("inputs").cloned().as_mut() {
        o.insert("allow_unresolved_voluntary_rebind".into(), Value::Bool(true));
        c.set("inputs", Value::Obj(o.clone()));
    }
    assert_eq!(run(&reg, &c), Outcome::admit());
}

// Claim: mainnet pages cannot waive the trust anchor — with current_time supplied but neither
// trusted_checkpoint nor minimum_chainwork, a height > 0 page refuses (isolates the checkpoint
// requirement from the current_time requirement that the published vector also violates).
#[test]
fn mainnet_requires_checkpoint_even_with_current_time() {
    let reg = reg();
    let mut c = case(&reg, "d14-b08-tier2-main-without-trusted-checkpoint-refuse");
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
    if let Some(Value::Obj(o)) = c.get("inputs").cloned().as_mut() {
        o.insert("current_time".into(), Value::Int(1_303_001_000));
        c.set("inputs", Value::Obj(o.clone()));
    }
    assert_refuse(&reg, &c, "TICKET_PROOF_INVALID");
    assert!(seallink::tier2::last_reason().contains("trusted_checkpoint"));
}
