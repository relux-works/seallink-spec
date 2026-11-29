//! `OriginView` details that the `origin_status` verdict alone does not pin down: slot states,
//! roster revision, emancipation height, and paired negative controls obtained by mutating a
//! known-good vector bundle. Inputs come from `vectors/security-conformance.json` only.

use seallink::json::{parse_file, Value};
use seallink::origin::{verify_origin_and_status, OriginOpts, OriginView};
use seallink::registry::Registry;
use seallink::verifier::VCfg;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repo root")
}

fn case(id: &str) -> Value {
    let doc = parse_file(&root().join("vectors/security-conformance.json")).expect("vectors");
    doc.arr_at("cases")
        .expect("cases")
        .iter()
        .find(|c| c.str_at("id") == Some(id) && c.str_at("runner") == Some("origin_status"))
        .unwrap_or_else(|| panic!("missing vector {}", id))
        .clone()
}

fn run(reg: &Registry, case: &Value) -> Result<OriginView, &'static str> {
    let cfg = VCfg::from_case(reg, case);
    let inp = case.get("inputs").expect("inputs");
    let opts = OriginOpts {
        at_height: inp.opt("at_height").and_then(|v| v.as_u64()),
        at_time: inp.opt("at_time").and_then(|v| v.as_u64()),
        historical_existence_only: inp.opt("historical_existence_only").and_then(|v| v.as_bool()).unwrap_or(false),
        assert_binding_id: None,
    };
    verify_origin_and_status(&cfg, inp.get("chain").expect("chain"), inp.get("origin_bundle").expect("bundle"), None, &opts)
}

/// Replace `inputs.origin_bundle.<key>` of a case.
fn with_bundle(case: &Value, key: &str, v: Value) -> Value {
    let mut c = case.clone();
    let mut inp = c.get("inputs").unwrap().clone();
    let mut b = inp.get("origin_bundle").unwrap().clone();
    b.set(key, v);
    inp.set("origin_bundle", b);
    c.set("inputs", inp);
    c
}

fn slot<'a>(v: &'a OriginView, n: u64) -> &'a seallink::origin::SlotView {
    v.slots.iter().find(|s| s.slot == n).expect("slot")
}

const BASE: &str = "d7-bnd-majority-mtp-lt-t-admit-ward";

// Claim: the base ward bundle yields State 1 at roster revision 1 with slot 1 activated by the
// disclosed initial guardian's 0x12 record and slot 2 still initial_vacant.
#[test]
fn base_ward_slots() {
    let reg = Registry::load(&root()).expect("registry");
    let v = run(&reg, &case(BASE)).expect("admit");
    assert_eq!((v.capacity, v.state, v.revision, v.revision_size), ("ward", 1, 1, 2));
    assert_eq!(v.name, "id/child-leo");
    assert_eq!(v.majority_unix, Some(2000000000));
    let s1 = slot(&v, 1);
    assert_eq!(s1.state, "active");
    assert_eq!(s1.guardian.as_ref().and_then(|g| g.str_at("name")), Some("id/parent-a"));
    assert_eq!(s1.activated_height, Some(749020));
    assert_eq!(s1.outpoint.as_ref().map(|o| o.1), Some(0));
    assert!(s1.guardian_id.is_some());
    let s2 = slot(&v, 2);
    assert_eq!(s2.state, "initial_vacant");
    assert!(s2.guardian.is_none());
}

// Claim: the 0x12 activation depends on each of its three inputs (commitment opening, guardian
// assent, issuer-signed record). Removing or corrupting one leaves the spent initial_vacant
// UTXO as "any other spend" -> contested_burned, while the origin itself still verifies as a
// ward (slot state never changes the origin verdict). Positive control: `base_ward_slots`.
#[test]
fn initial_activation_negative_controls() {
    let reg = Registry::load(&root()).expect("registry");
    let base = case(BASE);
    let bundle = base.path("inputs.origin_bundle").unwrap();

    // wrong salt for the initial guardian commitment
    let mut d = bundle.get("initial_guardian_disclosures").unwrap().clone();
    let mut d1 = d.get("1").unwrap().clone();
    d1.set("salt_hex", Value::s(&"00".repeat(32)));
    d.set("1", d1);
    let v = run(&reg, &with_bundle(&base, "initial_guardian_disclosures", d)).expect("still a ward");
    assert_eq!(slot(&v, 1).state, "contested_burned");

    // guardian assent withheld
    let v = run(&reg, &with_bundle(&base, "guardian_assents", Value::Arr(vec![]))).expect("still a ward");
    assert_eq!(slot(&v, 1).state, "contested_burned");

    // guardian record withheld (the 0x12 commitment has no presented preimage)
    let v = run(&reg, &with_bundle(&base, "guardian_records", Value::Arr(vec![]))).expect("still a ward");
    assert_eq!(slot(&v, 1).state, "contested_burned");
    assert!(slot(&v, 1).guardian.is_none());
}

// Claim: an effective 0x0f transition replaces the roster (revision 2, revision_size 1) and
// recreates the slot as a plain vacant UTXO of the 0x0f transaction; before the roster takes
// effect (historical evaluation inside the delay) revision 1 stays the effective roster.
#[test]
fn roster_transition_effective_and_pending() {
    let reg = Registry::load(&root()).expect("registry");
    let c = case("disposer-rotation-with-new-vacant-admits");
    let v = run(&reg, &c).expect("admit");
    assert_eq!((v.revision, v.revision_size), (2, 1));
    assert_eq!(v.slots.len(), 1);
    assert_eq!(slot(&v, 1).state, "vacant");
    assert_eq!(slot(&v, 1).outpoint.as_ref().map(|o| o.1), Some(1));

    // 0x0f confirmed at 749500 with effective_delay_blocks 144: not effective at 749600
    let mut early = c.clone();
    let mut inp = early.get("inputs").unwrap().clone();
    inp.set("at_height", Value::Int(749600));
    early.set("inputs", inp);
    let v = run(&reg, &early).expect("admit");
    assert_eq!((v.revision, v.revision_size), (1, 2));
    assert_eq!(slot(&v, 1).state, "active");
}

// Claim: completed emancipation closes every guardianship slot, reports the height of the
// subject-authored self-update and advances the effective owner policy to the subject's.
#[test]
fn emancipation_closes_slots() {
    let reg = Registry::load(&root()).expect("registry");
    let c = case("emancipation-handover-completed-admits-autonomous");
    let v = run(&reg, &c).expect("admit");
    assert_eq!((v.capacity, v.state), ("autonomous", 4));
    assert_eq!(v.emancipated_height, Some(750070));
    assert!(v.slots.iter().all(|s| s.state == "closed"));
    let subject = c.path("inputs.origin_bundle.capacity_record.payload.subject_new_owner_policy").unwrap();
    assert_eq!(&v.owner_policy, subject);

    // Negative control: one block before the self-update the handover is still pending.
    let mut early = c.clone();
    let mut inp = early.get("inputs").unwrap().clone();
    inp.set("at_height", Value::Int(750069));
    early.set("inputs", inp);
    assert_eq!(run(&reg, &early).err(), Some("GUARDIAN_TRANSFER_PENDING"));
}

// Claim: `assert_binding_id` distinguishes the admitted binding (ok), a superseded one
// (ORIGIN_BINDING_INVALID) and anything else (RECOVERY_FORBIDDEN), and a promoted recovery
// reports the superseded id.
#[test]
fn assert_binding_id_outcomes() {
    let reg = Registry::load(&root()).expect("registry");
    let c = case("bnd-recovery-cancel-at-exact-deadline-not-cancelled-and-tip-eq-deadline-promotes");
    let cfg = VCfg::from_case(&reg, &c);
    let inp = c.get("inputs").unwrap();
    let go = |a: Option<String>| {
        let opts = OriginOpts {
            assert_binding_id: a,
            ..Default::default()
        };
        verify_origin_and_status(&cfg, inp.get("chain").unwrap(), inp.get("origin_bundle").unwrap(), None, &opts)
    };
    let v = go(None).expect("admit");
    assert_eq!(v.recovery_outcome.as_deref(), Some("promoted"));
    assert_eq!(v.superseded_binding_ids.len(), 1);
    assert!(go(Some(v.binding_id.clone())).is_ok());
    assert_eq!(go(Some(v.superseded_binding_ids[0].clone())).err(), Some("ORIGIN_BINDING_INVALID"));
    assert_eq!(go(Some("ab".repeat(32))).err(), Some("RECOVERY_FORBIDDEN"));
}

/// Every `(slot, guardian_name)` of any `guardian_approvals[]` inside a case's inputs.
fn approvals_of(inp: &Value) -> Vec<(u64, String)> {
    fn collect(x: &Value, out: &mut Vec<(u64, String)>) {
        match x {
            Value::Obj(m) => {
                if let Some(Value::Arr(a)) = m.get("guardian_approvals") {
                    for e in a {
                        if let (Some(n), Some(g)) = (e.u64_at("slot"), e.str_at("guardian_name")) {
                            out.push((n, g.to_string()));
                        }
                    }
                }
                for (k, y) in m {
                    if k != "chain" {
                        collect(y, out);
                    }
                }
            }
            Value::Arr(a) => a.iter().for_each(|y| collect(y, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect(inp, &mut out);
    out
}

/// Live views of every origin bundle a case carries.
fn views_of(reg: &Registry, c: &Value) -> Vec<OriginView> {
    let inp = c.get("inputs").expect("inputs");
    let chain = inp.opt("chain").expect("chain");
    let cfg = VCfg::from_case(reg, c);
    let mut bundles: Vec<&Value> = Vec::new();
    if let Some(b) = inp.opt("origin_bundle") {
        bundles.push(b);
    }
    if let Some(Value::Obj(m)) = inp.opt("origin_bundles_by_oid") {
        bundles.extend(m.values());
    }
    bundles
        .into_iter()
        .filter_map(|b| verify_origin_and_status(&cfg, chain, b, None, &OriginOpts::default()).ok())
        .collect()
}

fn slot_active_for(views: &[OriginView], n: u64, guardian: &str) -> bool {
    views.iter().any(|v| {
        v.slots
            .iter()
            .any(|s| s.slot == n && s.state == "active" && s.guardian.as_ref().and_then(|g| g.str_at("name")) == Some(guardian))
    })
}

// Claim: the slot state machine (0x12, 0x0d -> 0x0e, 0x0f carry-over) agrees with every ward
// action the wider vector set admits: each guardian approval of an ADMIT case of another runner
// names a slot this verifier reports `active` for that guardian. Limit: the view is taken live
// at tip, while anchored contracts are judged at their anchor height; in the current vectors
// both agree. This does not prove the consuming entry points, only their slot inputs.
#[test]
fn admitted_ward_actions_reference_active_slots() {
    let reg = Registry::load(&root()).expect("registry");
    let doc = parse_file(&root().join("vectors/security-conformance.json")).expect("vectors");
    let mut checked = 0;
    for c in doc.arr_at("cases").expect("cases") {
        if c.str_at("runner") == Some("origin_status") || !c.str_at("expected_verdict").unwrap_or("").starts_with("ADMIT") {
            continue;
        }
        let inp = match c.get("inputs") {
            Some(i) if i.opt("chain").is_some() && (i.opt("origin_bundle").is_some() || i.opt("origin_bundles_by_oid").is_some()) => i,
            _ => continue,
        };
        let approvals = approvals_of(inp);
        if approvals.is_empty() {
            continue;
        }
        let views = views_of(&reg, c);
        for (n, g) in approvals {
            assert!(slot_active_for(&views, n, &g), "{}: slot {} not active for {}", c.str_at("id").unwrap_or("?"), n, g);
            checked += 1;
        }
    }
    assert!(checked >= 15, "expected ward ADMIT coverage, checked only {}", checked);
}

// Claim (negative pair of the test above): when a vector refuses a ward action with
// GUARDIAN_INACTIVE because of the slot's own on-chain history or activation material, the
// approved slot is NOT reported active. One case per failure class of SPEC-04 §3.2 / §3.4:
// issuer-forged record, withheld guardian assent, degenerate assent window, term beyond the
// opened majority, 0x12 / 0x0e below operator depth, 0x0e without the BIP-68 lock, 0x0e through
// a veto branch, 0x0d on a new_vacant output before the roster takes effect, active seal spent.
#[test]
fn inactive_slot_classes_are_not_active() {
    let reg = Registry::load(&root()).expect("registry");
    let doc = parse_file(&root().join("vectors/security-conformance.json")).expect("vectors");
    let ids = [
        "stranger-signed-guardian-initial-rejected",
        "missing-guardian-assent-blocks-activation",
        "bnd-guardian-incoming-assent-exp-eq-iat-refuse",
        "branch-ward-guardian-term-exceeds-majority",
        "d7-bnd-slot-0x12-depth-1-lt-2-inactive",
        "d7-bnd-slot-0x0e-depth-1-lt-2-inactive",
        "d7-r3h4-0x0e-without-bip68-csv-sequence-refuse",
        "d8-r2l02-0x0e-spoofed-truthy-selector-refuse",
        "d7-b15-pre-effective-0x0d-on-new-vacant-burns-slot",
        "d8-mk-slot-spend-at-exact-eval-h",
    ];
    for id in ids {
        let c = doc
            .arr_at("cases")
            .expect("cases")
            .iter()
            .find(|c| c.str_at("id") == Some(id))
            .unwrap_or_else(|| panic!("missing vector {}", id));
        assert_eq!(c.str_at("expected_refusal"), Some("GUARDIAN_INACTIVE"), "{}", id);
        let approvals = approvals_of(c.get("inputs").expect("inputs"));
        assert!(!approvals.is_empty(), "{}: no approvals", id);
        let views = views_of(&reg, c);
        assert!(!views.is_empty(), "{}: origin must still verify", id);
        assert!(
            approvals.iter().any(|(n, g)| !slot_active_for(&views, *n, g)),
            "{}: every approved slot is reported active",
            id
        );
    }
}

// Exploratory census (run with `--ignored --nocapture`), not an assertion: every
// `origin_bundle` carried by any other runner's case, verified live at tip against that case's
// own chain and trust pins. It proves nothing by itself; it shows which bundles of the wider
// vector set the origin verifier admits before the consuming entry points exist.
#[test]
#[ignore]
fn census_all_origin_bundles() {
    use std::collections::BTreeMap;
    let reg = Registry::load(&root()).expect("registry");
    let mut table: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
    for file in ["security-conformance.json", "refusal-coverage-matrix.json"] {
        let doc = parse_file(&root().join("vectors").join(file)).expect("vectors");
        for c in doc.arr_at("cases").expect("cases") {
            let runner = c.str_at("runner").unwrap_or("?");
            if runner == "origin_status" {
                continue;
            }
            let inp = match c.get("inputs") {
                Some(i) => i,
                None => continue,
            };
            let chain = match inp.opt("chain") {
                Some(ch) => ch,
                None => continue,
            };
            let mut bundles: Vec<&Value> = Vec::new();
            if let Some(b) = inp.opt("origin_bundle") {
                bundles.push(b);
            }
            if let Some(Value::Obj(m)) = inp.opt("origin_bundles_by_oid") {
                bundles.extend(m.values());
            }
            let cfg = VCfg::from_case(&reg, c);
            let id = c.str_at("id").or(c.str_at("code")).unwrap_or("?").to_string();
            for b in bundles {
                let r = verify_origin_and_status(&cfg, chain, b, None, &OriginOpts::default());
                let got = match &r {
                    Ok(v) => format!("OK:{}", v.capacity),
                    Err(e) => e.to_string(),
                };
                // slot states behind every guardian approval carried by the case
                if let Ok(v) = &r {
                    let mut approvals: Vec<&Value> = Vec::new();
                    fn collect<'a>(x: &'a Value, out: &mut Vec<&'a Value>) {
                        match x {
                            Value::Obj(m) => {
                                if let Some(Value::Arr(a)) = m.get("guardian_approvals") {
                                    out.extend(a.iter());
                                }
                                for (k, y) in m {
                                    if k != "chain" {
                                        collect(y, out);
                                    }
                                }
                            }
                            Value::Arr(a) => a.iter().for_each(|y| collect(y, out)),
                            _ => {}
                        }
                    }
                    collect(inp, &mut approvals);
                    if !approvals.is_empty() && std::env::var("CENSUS_SLOTS").is_ok() {
                        let desc: Vec<String> = approvals
                            .iter()
                            .map(|a| {
                                let n = a.u64_at("slot").unwrap_or(0);
                                let s = v.slots.iter().find(|s| s.slot == n);
                                format!(
                                    "{}:{}{}",
                                    n,
                                    s.map(|s| s.state.as_str()).unwrap_or("absent"),
                                    if s.and_then(|s| s.guardian.as_ref()).and_then(|g| g.str_at("name")) == a.str_at("guardian_name") {
                                        ""
                                    } else {
                                        "(name!)"
                                    }
                                )
                            })
                            .collect();
                        println!(
                            "SLOTS {:<18} {:<34} rev={} approvals=[{}] {}",
                            runner,
                            format!("{}/{}", c.str_at("expected_verdict").unwrap_or("REFUSE"), c.str_at("expected_refusal").unwrap_or("-")),
                            v.revision,
                            desc.join(","),
                            id
                        );
                    }
                }
                let want = format!(
                    "{}/{}",
                    c.str_at("expected_verdict").unwrap_or("REFUSE"),
                    c.str_at("expected_refusal").unwrap_or("-")
                );
                table.entry((runner.to_string(), got, want)).or_default().push(id.clone());
            }
        }
    }
    for ((runner, got, want), ids) in &table {
        println!("{:<22} origin={:<28} case-expects={:<40} n={:<4} e.g. {}", runner, got, want, ids.len(), ids[0]);
    }
}
