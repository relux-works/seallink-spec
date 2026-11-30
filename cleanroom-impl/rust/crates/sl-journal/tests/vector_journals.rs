//! Every runner `journal` snapshot object in `vectors/*.json` must construct
//! (`FencedJournal::from_value`), and a journal rebuilt from its own exported entries must
//! reproduce the identical head and derived state.

use sl_core::Value;
use sl_journal::FencedJournal;

fn collect<'a>(v: &'a Value, out: &mut Vec<&'a Value>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter() {
                if k == "journal" && x.is_object() {
                    out.push(x);
                }
                collect(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
        _ => {}
    }
}

#[test]
fn all_vector_journal_snapshots_construct() {
    let mut n = 0;
    let mut bad = Vec::new();
    for name in [
        "refusal-coverage-matrix",
        "security-conformance",
        "trace-01-mail-offline-revoke",
        "trace-02-guardian-succession-assent",
        "trace-03-delegation-pool-single-use",
        "trace-04-agent-guardian-intake",
    ] {
        let doc = sl_core::load_vector(name).expect("vector");
        let mut js = Vec::new();
        collect(&doc, &mut js);
        for j in js {
            n += 1;
            match FencedJournal::from_value(j) {
                Ok(jr) => {
                    if jr.commitment().is_some() && jr.check_continuity().is_ok() {
                        let img = jr.export();
                        let back = FencedJournal::restore(&img, true).expect("restore");
                        assert_eq!(back.commitment(), jr.commitment());
                        assert_eq!(back.pos(), jr.pos());
                    }
                }
                Err(r) => {
                    // Snapshots that deliberately describe a broken journal fail later, in
                    // check_continuity, never in construction; only report construction errors.
                    bad.push(format!("{name}: {r} :: {}", j.to_jcs_string().chars().take(200).collect::<String>()));
                }
            }
        }
    }
    assert!(n > 500, "only {n} journal objects found");
    assert!(bad.is_empty(), "{} journal snapshots failed to construct:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn append_replay_roundtrip_and_fencing() {
    let jid = [7u8; 32];
    let mut a = FencedJournal::new(jid);
    let body = sl_core::obj! { "scope" => "auth", "nonce" => sl_core::to_hex(&[1; 32]), "invocation_id" => sl_core::to_hex(&[2; 32]), "expires_at" => 5u64 };
    let ap = a.append("nonce", body).unwrap();
    assert_eq!(ap.pos, 1);
    assert_eq!(a.check_continuity().unwrap(), sl_journal::Continuity::Intact);
    let img = a.export();
    let r = FencedJournal::restore(&img, true).unwrap();
    assert_eq!(r.state(), a.state());
    assert_eq!(FencedJournal::restore(&img, false).unwrap_err().code, "JOURNAL_FENCED");
    let mut b = a.replica();
    b.fence(Some(9)).unwrap();
    let body2 = sl_core::obj! { "scope" => "auth", "nonce" => sl_core::to_hex(&[3; 32]), "invocation_id" => sl_core::to_hex(&[4; 32]), "expires_at" => 5u64 };
    assert_eq!(a.append("nonce", body2.clone()).unwrap_err().code, "JOURNAL_FENCED");
    assert_eq!(a.check_continuity().unwrap_err().code, "JOURNAL_FENCED");
    b.append("nonce", body2).unwrap();
    assert_eq!(b.pos(), 3);
}

#[test]
fn journal_entry_wire_cases() {
    let doc = sl_core::load_vector("security-conformance").unwrap();
    for c in doc.arr_of("cases").iter().filter(|c| c.str_of("runner") == Some("journal_entry_wire")) {
        let i = c.get("inputs").unwrap();
        let mut j = FencedJournal::new(sl_core::hex32(i.str_of("journal_id").unwrap()).unwrap());
        let got = j.append(i.str_of("kind").unwrap(), i.get("body").unwrap().clone());
        println!("{:<70} {:?}", c.str_of("id").unwrap(), got.as_ref().map(|a| a.bytes.len()).map_err(|r| r.to_string()));
        assert_eq!(got.err().map(|r| r.code), c.str_of("expected_refusal"));
    }
}

#[test]
fn role_closure_idempotency_and_tightening() {
    use sl_journal::ClosureSubject;
    let role = |c: Option<u64>, r: Option<u64>| ClosureSubject::Role {
        name: "id/alice".into(),
        reg_txid: "aa".repeat(32),
        reg_vout: 0,
        role: "grant".into(),
        policy_sha256: "bb".repeat(32),
        cutoff_height: c,
        retired_before_height: r,
    };
    let mut j = FencedJournal::new([5; 32]);
    assert!(j.record_closure(role(Some(749400), None), "CRED_ISSUER_CLOSED", 1, None, None).unwrap());
    assert!(!j.record_closure(role(Some(749400), None), "CRED_ISSUER_CLOSED", 2, None, None).unwrap());
    assert!(!j.record_closure(role(Some(749500), None), "CRED_ISSUER_CLOSED", 2, None, None).unwrap(), "looser cutoff is idempotent");
    assert!(j.record_closure(role(Some(749300), None), "CRED_ISSUER_CLOSED", 3, None, None).unwrap(), "lower cutoff tightens");
    assert!(j.record_closure(role(None, Some(749995)), "NAME_ROLE_CHANGED", 4, None, None).unwrap());
    assert!(!j.record_closure(role(None, Some(749995)), "NAME_ROLE_CHANGED", 5, None, None).unwrap());
    assert!(!j.record_closure(role(None, Some(749990)), "NAME_ROLE_CHANGED", 5, None, None).unwrap(), "earlier retirement is idempotent");
    assert!(j.record_closure(role(None, Some(750000)), "NAME_ROLE_CHANGED", 6, None, None).unwrap(), "later retirement tightens");
    assert_eq!(j.writes(), 4);
    assert_eq!(j.state().closures.len(), 2);
    let bounds: Vec<_> = j
        .state()
        .closures
        .values()
        .map(|c| match &c.subject {
            Some(ClosureSubject::Role { cutoff_height, retired_before_height, .. }) => (*cutoff_height, *retired_before_height),
            _ => unreachable!(),
        })
        .collect();
    assert!(bounds.contains(&(Some(749300), None)) && bounds.contains(&(None, Some(750000))));
    let back = FencedJournal::restore(&j.export(), true).unwrap();
    assert_eq!(back.state(), j.state(), "replay reproduces the merged bounds");
    // Non-role closures never re-write.
    let seal = ClosureSubject::Seal { txid: "cc".repeat(32), vout: 1 };
    assert!(j.record_closure(seal.clone(), "SEAL_SPENT", 7, None, None).unwrap());
    assert!(!j.record_closure(seal, "SEAL_SPENT", 8, None, None).unwrap());
}
