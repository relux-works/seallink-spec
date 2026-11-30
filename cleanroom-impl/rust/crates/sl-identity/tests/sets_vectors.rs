//! Direct checks of the set-entry verifiers against `vectors/security-conformance.json`
//! (`set_entry`, `member_entry_proof`, `cert_entry_proof` cases; all use RUNNERS.md §2 defaults).

use sl_chain::{ChainView, FencedJournal};
use sl_core::Value;
use sl_identity::{parse_set_kind, verify_cert_entry_proof, verify_member_entry_proof, verify_set_entry, CertEntryOptions, IdentityConfig, OwnerOptions, SetEntryOptions};

fn expected(c: &Value) -> Option<String> {
    match c.str_of("expected_verdict") {
        Some("ADMIT") => None,
        _ => c.str_of("expected_refusal").map(String::from),
    }
}

fn owner<'a>(inp: &'a Value, key: &str) -> OwnerOptions<'a> {
    OwnerOptions { owner_manifest: inp.get(key), manifests: inp.get("manifests"), record_manifest_head: false, ..Default::default() }
}

fn journal(inp: &Value) -> Option<FencedJournal> {
    inp.get("journal").map(|j| FencedJournal::from_value(j).expect("journal"))
}

#[test]
fn set_member_cert_vectors() {
    let doc = sl_core::load_vector("security-conformance").expect("vectors");
    let cfg = IdentityConfig::default();
    let mut n = 0;
    for c in doc.arr_of("cases") {
        let runner = c.str_of("runner").unwrap_or_default();
        if c.str_of("module") != Some("core") || !matches!(runner, "set_entry" | "member_entry_proof" | "cert_entry_proof") {
            continue;
        }
        let inp = c.get("inputs").unwrap();
        let view = ChainView::from_value(inp.get("chain").unwrap());
        let mut j = journal(inp);
        let got = match runner {
            "set_entry" => parse_set_kind(inp.str_of("set_kind").unwrap()).and_then(|k| {
                let o = SetEntryOptions { owner: owner(inp, "owner_manifest"), ..Default::default() };
                verify_set_entry(&view, &cfg, inp.get("entry_proof").unwrap(), k, inp.str_of("owner_name").unwrap(), j.as_mut(), &o).map(|_| ())
            }),
            "member_entry_proof" => {
                let o = SetEntryOptions { owner: owner(inp, "operator_manifest"), ..Default::default() };
                verify_member_entry_proof(&view, &cfg, inp.get("member_proof").unwrap(), inp.get("member_pin").unwrap(), inp.str_of("operator_name").unwrap(), j.as_mut(), &o).map(|_| ())
            }
            _ => {
                let mut o = CertEntryOptions { owner: owner(inp, "owner_manifest"), ..Default::default() };
                o.statement.owner = owner(inp, "owner_manifest");
                verify_cert_entry_proof(&view, &cfg, inp.get("cert_proof").unwrap(), inp.get("statement").unwrap(), j.as_mut(), &o).map(|_| ())
            }
        };
        let got = got.err().map(|r| r.code.to_string());
        assert_eq!(got, expected(c), "{}", c.str_of("id").unwrap_or_default());
        n += 1;
    }
    assert_eq!(n, 32);
}
