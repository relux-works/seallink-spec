//! Negative controls for `verify_migration` (`migration` runner, SPEC-07 §2).
//!
//! Every probe starts from an ADMIT vector of `vectors/security-conformance.json`, applies ONE
//! defect that the published suite does not exercise in that form, and requires the intended
//! refusal. The unmutated vector is asserted to ADMIT first, so a verifier that refuses
//! everything cannot satisfy these tests. Limits: the probes never re-sign (no private keys), so
//! they only reach checks whose inputs are unsigned carriers, verifier configuration, journal
//! state or chain state; ward (`custody_change`) holders are not covered here.

use seallink::journal::Journal;
use seallink::json::Value;
use seallink::migration::{self, forbidden_export_item, MigrationReq};
use seallink::registry::{find_repo_root, Registry};
use seallink::runners::{self, identity_r::present};
use seallink::suites::load_vectors;
use seallink::verifier::{Outcome, VCfg};

/// Activate-mode ADMIT vector with one predecessor seal that is confirmed spent on chain.
const BASE: &str = "d10-h14-migration-spent-predecessor-seal-and-fence-admit";
const SMI: &str = "SERVICE_MIGRATION_INVALID";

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
    let f = runners::registry()["migration"];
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

fn remove(v: &mut Value, path: &[&str], key: &str) {
    match at_mut(v, path) {
        Value::Obj(o) => {
            o.remove(key).unwrap_or_else(|| panic!("no key {}", key));
        }
        _ => panic!("not an object"),
    }
}

fn flip_hex(s: &str, pos: usize) -> String {
    let mut b: Vec<u8> = s.bytes().collect();
    b[pos] = if b[pos] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}

/// `(txid, vout)` of the first predecessor seal named by the base vector's fence statement.
fn seal_outpoint(c: &mut Value) -> (String, String) {
    let seal = at_mut(
        c,
        &["inputs", "export_bundle", "fencing_statement", "payload", "subject", "predecessor_grant_seals", "0"],
    );
    (seal.str_at("txid").unwrap().to_string(), seal.u64_at("vout").unwrap().to_string())
}

/// The confirmed transaction spending the predecessor seal in the base vector.
fn seal_spender(c: &mut Value) -> String {
    let (txid, vout) = seal_outpoint(c);
    let vout: u64 = vout.parse().unwrap();
    let txs = at_mut(c, &["inputs", "chain", "txs"]).as_obj().unwrap().clone();
    txs.iter()
        .find(|(_, tx)| {
            tx.has("confirmed_height")
                && tx
                    .arr_at("inputs")
                    .map(|ins| ins.iter().any(|i| i.str_at("prev_txid") == Some(txid.as_str()) && i.u64_at("prev_vout") == Some(vout)))
                    .unwrap_or(false)
        })
        .map(|(id, _)| id.clone())
        .expect("base vector carries a confirmed spender")
}

// Claim (positive control for every probe below): the unmutated base vector admits, and the
// runner's own post-condition (exactly one `migration-applied` write) holds.
#[test]
fn baseline_activate_admits() {
    let reg = reg();
    assert_eq!(run(&reg, &case(&reg, BASE)), Outcome::admit());
}

// Claim: the source signature is verified cryptographically, not only by policy equality — one
// flipped signature nibble on the correct receipt key refuses WIRE_SIGNATURE.
#[test]
fn corrupted_source_signature_refuses() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    let p = ["inputs", "migration", "signatures", "sigs", "0", "sig"];
    let sig = at_mut(&mut c, &p).as_str().unwrap().to_string();
    *at_mut(&mut c, &p) = Value::Str(flip_hex(&sig, 10));
    assert_eq!(run(&reg, &c), Outcome::refuse("WIRE_SIGNATURE"));
}

// Claim: `local_executor_pin` equality is exact NamePin equality — the same executor name with a
// different registration outpoint refuses GRANT_EXECUTOR_MISMATCH (activate mode).
#[test]
fn local_pin_same_name_other_registration_refuses() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    *at_mut(&mut c, &["inputs", "local_executor_pin", "registration", "vout"]) = Value::Int(1);
    assert_eq!(run(&reg, &c), Outcome::refuse("GRANT_EXECUTOR_MISMATCH"));
}

// Claim: in stage mode a supplied `local_executor_pin` is still enforced (SPEC-07 §2.2 step 1),
// while the same staged request with the matching pin admits with zero journal writes (the
// runner turns any stage-mode write into a harness error).
#[test]
fn stage_enforces_supplied_local_pin() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    at_mut(&mut c, &["inputs"]).set("mode", Value::s("stage"));
    assert_eq!(run(&reg, &c), Outcome::admit(), "stage control must ADMIT");
    *at_mut(&mut c, &["inputs", "local_executor_pin", "registration", "vout"]) = Value::Int(1);
    assert_eq!(run(&reg, &c), Outcome::refuse("GRANT_EXECUTOR_MISMATCH"));
}

// Claim: the unsigned bundle journal coordinates are bound to the signed fence statement and
// migration — a bundle whose `source_journal_pos` disagrees refuses in activate mode.
#[test]
fn bundle_journal_position_must_match_fence() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    let p = ["inputs", "export_bundle", "source_journal_pos"];
    let pos = at_mut(&mut c, &p).as_u64().unwrap();
    *at_mut(&mut c, &p) = Value::Int(pos + 1);
    assert_eq!(run(&reg, &c), Outcome::refuse(SMI));
}

// Claim: a predecessor seal only counts when its on-chain output equals
// `compile(seal.script_policy)` — a foreign script at the named outpoint refuses even though the
// outpoint is confirmed spent.
#[test]
fn predecessor_seal_output_must_match_script_policy() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    let (txid, vout) = seal_outpoint(&mut c);
    let p = ["inputs", "chain", "txs", txid.as_str(), "outputs", vout.as_str(), "script_pubkey_hex"];
    *at_mut(&mut c, &p) = Value::s("00140000000000000000000000000000000000000000");
    assert_eq!(run(&reg, &c), Outcome::refuse(SMI));
}

// Claim: the spend must be confirmed on the ACTIVE chain — a spender whose claimed height is
// above the observed tip does not satisfy the predecessor-closure proof. (Neighbour of the
// published mempool-only and shallow-depth vectors.)
#[test]
fn predecessor_spend_above_tip_refuses() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    let spender = seal_spender(&mut c);
    let tip = at_mut(&mut c, &["inputs", "chain", "tip_height"]).as_u64().unwrap();
    *at_mut(&mut c, &["inputs", "chain", "txs", spender.as_str(), "confirmed_height"]) = Value::Int(tip + 1);
    // the outpoint keeps its `spent_by_txid` hint: a hint alone is not a confirmed spend
    assert_eq!(run(&reg, &c), Outcome::refuse(SMI));
}

// Claim: with the fence statement removed from an otherwise fully valid activation, the request
// refuses, and the same request in stage mode (which does not need the fence) still admits —
// so the refusal is caused by the missing fence and nothing else.
#[test]
fn activate_requires_fence_but_stage_does_not() {
    let reg = reg();
    let mut c = case(&reg, BASE);
    remove(&mut c, &["inputs", "export_bundle"], "fencing_statement");
    assert_eq!(run(&reg, &c), Outcome::refuse(SMI));
    at_mut(&mut c, &["inputs"]).set("mode", Value::s("stage"));
    assert_eq!(run(&reg, &c), Outcome::admit());
}

// Claim: activation is exactly-once per `migration_id` on one journal — the first call appends
// ONE `migration-applied` entry, an identical second call refuses SERVICE_MIGRATION_INVALID and
// leaves position, commitment and write count unchanged. (The published duplicate vectors seed
// the applied set; this exercises the append -> derived-state path instead.)
#[test]
fn second_activation_on_same_journal_refuses_without_writes() {
    let reg = reg();
    let c = case(&reg, BASE);
    let inp = c.get("inputs").unwrap();
    let cfg = VCfg::from_case(&reg, &c);
    let mut journal = Journal::from_seed(&cfg, inp.get("journal").unwrap()).expect("journal seed");
    let req = MigrationReq {
        migration: inp.get("migration").unwrap(),
        export_bundle: inp.get("export_bundle").unwrap(),
        mode: "activate",
        local_executor_pin: inp.opt("local_executor_pin"),
        holder_assent: inp.opt("holder_assent"),
        dest_accept_stmt: inp.opt("dest_accept_stmt"),
    };
    let p = present(inp);
    {
        let mut j = Some(&mut journal);
        assert_eq!(migration::verify_migration(&cfg, inp.opt("chain"), &mut j, &req, &p), Ok(()));
    }
    assert_eq!(journal.writes, 1);
    assert_eq!(journal.entries.last().and_then(|e| e.str_at("kind")), Some("migration-applied"));
    let (pos, commitment) = (journal.pos, journal.commitment);
    {
        let mut j = Some(&mut journal);
        assert_eq!(migration::verify_migration(&cfg, inp.opt("chain"), &mut j, &req, &p), Err(SMI));
    }
    assert_eq!((journal.writes, journal.pos, journal.commitment), (1, pos, commitment));
}

// Claim: the SPEC-07 §2.1 blocklist is structural (media type, reserved root prefix, key-file
// extension) and does not match prose — every listed credential form is refused, while ordinary
// holder documents (including ones that merely mention keys) are accepted.
#[test]
fn export_item_blocklist_table() {
    // positive controls: must NOT be refused
    for (path, mt) in [
        ("notes/history-of-private-keys.md", "text/markdown"),
        ("mail/2026/msg1.eml", "message/rfc822"),
        ("docs/keys-and-secrets-overview.txt", "text/plain"),
        ("archive/keys/readme.txt", "text/plain"),
        ("photos/environment.jpg", "image/jpeg"),
    ] {
        assert!(!forbidden_export_item(path, mt), "benign item refused: {} ({})", path, mt);
    }
    // every forbidden credential media type on a benign path
    for mt in [
        "application/x-pem-file",
        "application/pkcs8",
        "application/x-pkcs12",
        "application/x-x509-key",
        "application/vnd.seallink.secret",
    ] {
        assert!(forbidden_export_item("docs/readme.txt", mt), "media type admitted: {}", mt);
    }
    // every reserved secret path prefix with a benign media type
    for path in [".seallink/state.bin", "seallink-secrets/a.bin", "secrets/a.txt", "keys/a.txt"] {
        assert!(forbidden_export_item(path, "application/octet-stream"), "prefix admitted: {}", path);
    }
    // every secret key-file extension outside the reserved prefixes
    for ext in [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"] {
        let path = format!("backup/host{}", ext);
        assert!(forbidden_export_item(&path, "application/octet-stream"), "extension admitted: {}", ext);
    }
}
