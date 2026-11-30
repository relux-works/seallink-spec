//! `ScriptPolicy` rule coverage (SPEC-02 §3.1): canonical ordering, distinct x-coordinates,
//! threshold bounds, `WIRE_KEY` precedence, `BranchKeySpec` form, witness-layout matching, plus
//! cross-checks against every policy object embedded in `vectors/security-conformance.json`.

mod common;

use common::*;
use serde_json::json;
use sl_ledger::hashes::from_hex;
use sl_ledger::*;

const K1: &str = "0369e5deb1493971e5a903489ace178570c135b0c2099e70659654915f5ada1a82";
const K2: &str = "03b6fb5e620f4be7987ea6b240b5f731d5814691dd57429b68eb522a6bc0080b3b";
const K3: &str = "03ea62569de04b55f92d5b24d083d3af186a77cebfcbed75e5530182a36c114546";
const K4: &str = "0317cd08ee1ddf64a42d571d0cc99442f29d550c8b686a22590a637a282c85700f";
const K5: &str = "023b7210e879ce4783889c2a97e0affd7dfd8bc98081e27572181df4fb5e0f4882";
// Off-curve (x = 5).
const OFF: &str = "020000000000000000000000000000000000000000000000000000000000000005";

fn code(v: serde_json::Value) -> Option<&'static str> {
    ScriptPolicy::from_json(&sv(v)).err().map(|e| e.code)
}

fn negate(k: &str) -> String {
    let flip = if &k[..2] == "02" { "03" } else { "02" };
    format!("{flip}{}", &k[2..])
}

#[test]
fn ordering_distinctness_thresholds() {
    const U: Option<&str> = Some("CHAIN_SCRIPT_UNSUPPORTED");
    // multisig
    assert_eq!(
        code(json!({"kind":"multisig","m":2,"pks":[K1,K2,K3]})),
        None
    );
    assert_eq!(code(json!({"kind":"multisig","m":2,"pks":[K2,K1,K3]})), U);
    assert_eq!(code(json!({"kind":"multisig","m":4,"pks":[K1,K2,K3]})), U);
    assert_eq!(code(json!({"kind":"multisig","m":0,"pks":[K1,K2]})), U);
    assert_eq!(code(json!({"kind":"multisig","m":1,"pks":[K1]})), None);
    assert_eq!(code(json!({"kind":"multisig","m":1,"pks":[]})), U);
    assert_eq!(code(json!({"kind":"multisig","m":1,"pks":[K1,K1]})), U);
    // 02X / 03X negated pair (distinct bytes, same x)
    let n1 = negate(K1);
    let mut pair = [n1.clone(), K1.to_string()];
    pair.sort();
    assert_eq!(code(json!({"kind":"multisig","m":1,"pks":pair})), U);
    // either/both: a < b, and canonical JCS order when a BranchKeySpec object is involved
    assert_eq!(
        code(json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":K2}})),
        None
    );
    assert_eq!(
        code(json!({"kind":"branch","template":"both_of_2","keys":{"a":K2,"b":K1}})),
        U
    );
    assert_eq!(
        code(json!({"kind":"branch","template":"both_of_2","keys":{"a":K1,"b":K1}})),
        U
    );
    let obj = json!({"m":2,"pks":[K2,K5,K3]});
    assert_eq!(
        code(json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":obj}})),
        U,
        "unsorted inner pks"
    );
    let obj = json!({"m":2,"pks":[K5,K2]});
    assert_eq!(
        code(json!({"kind":"branch","template":"either_of_2","keys":{"a":obj,"b":K1}})),
        U,
        "string sorts before object"
    );
    let good = json!({"m":2,"pks":[K5,K2]});
    assert_eq!(
        code(json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":good}})),
        None
    );
    // BranchKeySpec forms: 1-of-1 object forbidden, n <= 5, m <= n
    assert_eq!(
        code(
            json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":{"m":1,"pks":[K2]}}})
        ),
        U
    );
    assert_eq!(
        code(
            json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":{"m":3,"pks":[K5,K2]}}})
        ),
        U
    );
    let mut six = vec![
        K5,
        "02513c0df2541b9bcd92e786b23e515ed45926ebab0641caa38965f1e5ae757076",
        "03339a9c2d6f4744be5107a5e80ac54ca0b362577c09765c4a1147812b71c32dcf",
        "03adf396bd8ca79d71046b8f7c7fa70b0b001644b6120fa5ef1782c860b387db2a",
        "03c05023bfc0093b19bd470f3bd1100a8a444484221551828f3887448f660729a0",
        K3,
    ];
    six.sort();
    let a6 = "0249f1b247757bfa314ce4e5afdf883fe47228b183bb37efd9f33d60dcbbea44a1";
    assert_eq!(
        code(
            json!({"kind":"branch","template":"both_of_2","keys":{"a":a6,"b":{"m":2,"pks":six.clone()}}})
        ),
        U,
        "n=6"
    );
    six.pop();
    assert_eq!(
        code(json!({"kind":"branch","template":"both_of_2","keys":{"a":a6,"b":{"m":5,"pks":six}}})),
        None,
        "n=5"
    );
    // arbiter_or_both: a < b and x-coordinates disjoint from the arbiter
    assert_eq!(
        code(
            json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":K1,"b":K2,"arbiter":K3}})
        ),
        None
    );
    assert_eq!(
        code(
            json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":K2,"b":K1,"arbiter":K3}})
        ),
        U
    );
    assert_eq!(
        code(
            json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":K1,"b":K2,"arbiter":negate(K2)}})
        ),
        U
    );
    assert_eq!(
        code(
            json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":K1,"b":K2,"arbiter":{"m":2,"pks":[K5, K1]}}})
        ),
        U
    );
    // single use: no ordering requirement, distinct x
    assert_eq!(
        code(
            json!({"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":K2,"grantee":K1}})
        ),
        None
    );
    assert_eq!(
        code(
            json!({"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":K2,"grantee":negate(K2)}})
        ),
        U
    );
    // guardian_slot_pending: delay bounds
    let g = |d: serde_json::Value| json!({"kind":"branch","template":"guardian_slot_pending","delay_blocks":d,"keys":{"disposer":K2,"challenger":K4,"guardian":K1}});
    assert_eq!(code(g(json!(1))), None);
    assert_eq!(code(g(json!(65535))), None);
    assert_eq!(code(g(json!(0))), U);
    assert_eq!(code(g(json!(65536))), U);
    assert_eq!(code(g(json!(1.5))), U);
    // structure
    assert_eq!(code(json!({"kind":"bad_kind","pk":"00"})), U);
    assert_eq!(code(json!({"kind":"key","pk":K1,"extra":1})), U);
    assert_eq!(code(json!({"kind":"key"})), U);
    assert_eq!(
        code(json!({"kind":"branch","template":"nope","keys":{}})),
        U
    );
    assert_eq!(code(json!({"kind":"key","pk":K1.to_uppercase()})), U);
    assert_eq!(code(json!("key")), U);
}

#[test]
fn wire_key_precedes_semantics() {
    let k = Some("WIRE_KEY");
    assert_eq!(code(json!({"kind":"key","pk":OFF})), k);
    // Off-curve key AND unsorted order: WIRE_KEY wins (Step 9 precedence).
    assert_eq!(code(json!({"kind":"multisig","m":3,"pks":[K2,OFF]})), k);
    assert_eq!(
        code(
            json!({"kind":"branch","template":"guardian_slot_pending","delay_blocks":0,"keys":{"disposer":OFF,"challenger":K4,"guardian":K1}})
        ),
        k
    );
    // parse_structure succeeds, then validate reports WIRE_KEY.
    let p = ScriptPolicy::parse_structure(&sv(json!({"kind":"key","pk":OFF}))).unwrap();
    assert_eq!(p.validate().unwrap_err().code, "WIRE_KEY");
    assert_eq!(p.compile().unwrap_err().code, "WIRE_KEY");
}

#[test]
fn owner_policy_and_tier2_scope() {
    let su = ScriptPolicy::from_json(&sv(
        json!({"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":K2,"grantee":K1}}),
    ))
    .unwrap();
    assert!(!su.is_owner_policy());
    let gp = ScriptPolicy::from_json(&sv(json!({"kind":"branch","template":"guardian_slot_pending","delay_blocks":5,"keys":{"disposer":K2,"challenger":K4,"guardian":K1}}))).unwrap();
    assert!(!gp.is_owner_policy());
    let e2 = ScriptPolicy::from_json(&sv(
        json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":K2}}),
    ))
    .unwrap();
    assert!(e2.is_owner_policy() && !e2.is_tier2_supported());
    let ms =
        ScriptPolicy::from_json(&sv(json!({"kind":"multisig","m":2,"pks":[K1,K2,K3]}))).unwrap();
    assert!(ms.is_tier2_supported());
    // Reverse parse of the multisig witnessScript and spend-witness recovery.
    let ws = ms.witness_script().unwrap();
    assert_eq!(
        ScriptPolicy::from_multisig_witness_script(&ws),
        Some(ms.clone())
    );
    let spk = ms.script_pubkey();
    assert_eq!(
        ScriptPolicy::from_spend_witness(&spk, &[vec![], vec![1], vec![2], ws.clone()]),
        Some(ms.clone())
    );
    assert_eq!(
        ScriptPolicy::from_spend_witness(&spk, &[vec![], ws[1..].to_vec()]),
        None
    );
    let key = ScriptPolicy::from_json(&sv(json!({"kind":"key","pk":K1}))).unwrap();
    let pk = from_hex(K1).unwrap();
    assert_eq!(
        ScriptPolicy::from_spend_witness(&key.script_pubkey(), &[vec![1], pk]),
        Some(key)
    );
}

fn sig() -> Vec<u8> {
    from_hex("3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201").unwrap()
}

#[test]
fn witness_layouts() {
    let s = sig();
    let e = Vec::<u8>::new();
    let one = vec![0x01u8];
    let m = |p: &ScriptPolicy, w: Vec<Vec<u8>>| {
        p.match_witness(&w).map(|x| (x.path, x.signature_indices))
    };
    let pol = |v: serde_json::Value| ScriptPolicy::from_json(&sv(v)).unwrap();

    let key = pol(json!({"kind":"key","pk":K1}));
    assert_eq!(
        m(&key, vec![s.clone(), from_hex(K1).unwrap()]),
        Some((SpendPath::Key, vec![0]))
    );
    assert_eq!(m(&key, vec![s.clone(), from_hex(K2).unwrap()]), None);

    let ms = pol(json!({"kind":"multisig","m":2,"pks":[K1,K2,K3]}));
    let ws = ms.witness_script().unwrap();
    assert_eq!(
        m(&ms, vec![e.clone(), s.clone(), s.clone(), ws.clone()]),
        Some((SpendPath::Multisig, vec![1, 2]))
    );
    assert_eq!(
        m(&ms, vec![one.clone(), s.clone(), s.clone(), ws.clone()]),
        None,
        "NULLDUMMY"
    );
    assert_eq!(
        m(&ms, vec![e.clone(), s.clone(), ws.clone()]),
        None,
        "count"
    );

    let e2s = pol(json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":K2}}));
    assert_eq!(
        m(
            &e2s,
            vec![e.clone(), s.clone(), e2s.witness_script().unwrap()]
        )
        .unwrap()
        .0,
        SpendPath::EitherOf2Single
    );

    let e2 = pol(
        json!({"kind":"branch","template":"either_of_2","keys":{"a":K1,"b":{"m":2,"pks":[K5,K2,K3]}}}),
    );
    let ws = e2.witness_script().unwrap();
    assert_eq!(
        m(&e2, vec![s.clone(), one.clone(), ws.clone()]),
        Some((SpendPath::EitherA, vec![0]))
    );
    assert_eq!(
        m(
            &e2,
            vec![e.clone(), s.clone(), s.clone(), e.clone(), ws.clone()]
        ),
        Some((SpendPath::EitherB, vec![1, 2]))
    );
    // CastToBool: any non-zero selector is true.
    assert_eq!(
        m(&e2, vec![s.clone(), vec![0x02], ws.clone()]).unwrap().0,
        SpendPath::EitherA
    );

    let b2 = pol(
        json!({"kind":"branch","template":"both_of_2","keys":{"a":{"m":1,"pks":[K4,K1]},"b":{"m":2,"pks":[K5,K2,K3]}}}),
    );
    let ws = b2.witness_script().unwrap();
    // [...sigs_of(b), ...sigs_of(a), ws]
    assert_eq!(
        m(
            &b2,
            vec![
                e.clone(),
                s.clone(),
                s.clone(),
                e.clone(),
                s.clone(),
                ws.clone()
            ]
        ),
        Some((SpendPath::Both, vec![1, 2, 4]))
    );
    assert_eq!(
        m(
            &b2,
            vec![
                e.clone(),
                s.clone(),
                e.clone(),
                s.clone(),
                s.clone(),
                ws.clone()
            ]
        ),
        None,
        "dummy position"
    );

    let ab = pol(
        json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":K1,"b":K2,"arbiter":K3}}),
    );
    let ws = ab.witness_script().unwrap();
    assert_eq!(
        m(
            &ab,
            vec![e.clone(), s.clone(), s.clone(), one.clone(), ws.clone()]
        )
        .unwrap()
        .0,
        SpendPath::ArbiterOrBothParties
    );
    assert_eq!(
        m(&ab, vec![s.clone(), e.clone(), ws.clone()]).unwrap().0,
        SpendPath::Arbiter
    );

    let su = pol(
        json!({"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":K2,"grantee":K1}}),
    );
    let ws = su.witness_script().unwrap();
    assert_eq!(
        m(&su, vec![s.clone(), one.clone(), ws.clone()]).unwrap().0,
        SpendPath::Issuer
    );
    assert_eq!(
        m(&su, vec![s.clone(), e.clone(), ws.clone()]).unwrap().0,
        SpendPath::Grantee
    );
    assert_eq!(
        m(&su, vec![s.clone(), vec![0x80], ws.clone()]).unwrap().0,
        SpendPath::Grantee,
        "negative zero is false"
    );

    let gp = pol(
        json!({"kind":"branch","template":"guardian_slot_pending","delay_blocks":144,"keys":{"disposer":K2,"challenger":{"m":1,"pks":[K4,K3]},"guardian":K1}}),
    );
    let ws = gp.witness_script().unwrap();
    assert_eq!(
        m(&gp, vec![s.clone(), one.clone(), ws.clone()]).unwrap().0,
        SpendPath::Disposer
    );
    assert_eq!(
        m(
            &gp,
            vec![e.clone(), s.clone(), one.clone(), e.clone(), ws.clone()]
        )
        .unwrap()
        .0,
        SpendPath::Challenger
    );
    assert_eq!(
        m(&gp, vec![s.clone(), e.clone(), e.clone(), ws.clone()]),
        Some((SpendPath::CsvGuardian, vec![0]))
    );
    assert_eq!(
        m(
            &gp,
            vec![s.clone(), s.clone(), e.clone(), e.clone(), ws.clone()]
        ),
        None,
        "exact 4 items"
    );
    assert_eq!(
        m(&gp, vec![s.clone(), e.clone(), e.clone(), ws[1..].to_vec()]),
        None,
        "wit[-1] == witnessScript"
    );
}

fn walk<'a>(v: &'a Value, out: &mut Vec<&'a Value>) {
    match v {
        Value::Object(o) => {
            if matches!(
                o.get("kind").and_then(Value::as_str),
                Some("key" | "multisig" | "branch")
            ) {
                out.push(v);
            }
            o.values().for_each(|x| walk(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
        _ => {}
    }
}

fn case_inputs(c: &Value) -> Value {
    let inp = c["inputs"].clone();
    if let Some(h) = inp.get("raw_bytes_hex").and_then(Value::as_str) {
        if let Ok(v) = sl_core::parse_json(&from_hex(h).unwrap_or_default()) {
            return Value::object([("decoded", v), ("inputs", inp)]);
        }
    }
    inp
}

#[test]
fn security_conformance_policy_objects() {
    let v = load_json("vectors/security-conformance.json");
    let cases = arr(&v["cases"]);
    // Wire cases whose refusal is a ScriptPolicy rule: some embedded policy must fail with it.
    let mut t = Tally::new("security-conformance ScriptPolicy refusals");
    for id in [
        "d8-r3-b4-unsorted-both-of-2-refuse",
        "d8-r3-b4-shared-xcoord-across-roles-refuse",
        "d7-wire-branch-key-spec-invalid-m-refuse",
    ] {
        let c = cases.iter().find(|c| s(&c["id"]) == id).unwrap();
        let inp = case_inputs(c);
        let mut pols = Vec::new();
        walk(&inp, &mut pols);
        let want = s(&c["expected_refusal"]);
        assert!(
            pols.iter()
                .any(|p| ScriptPolicy::from_json(p).err().map(|e| e.code) == Some(want)),
            "{id}"
        );
        t.ok();
    }
    // Every policy-shaped object in an ADMIT-family case compiles (excluding ChainView
    // `owner_policy` placeholders of kind unknown_*), i.e. no false refusals.
    let mut n = 0usize;
    for c in cases {
        if !s(&c["expected_verdict"]).starts_with("ADMIT") {
            continue;
        }
        let inp = case_inputs(c);
        let mut pols = Vec::new();
        walk(&inp, &mut pols);
        for p in pols {
            if let Err(e) = ScriptPolicy::from_json(p) {
                panic!("{}: {} rejected: {e}", s(&c["id"]), p);
            }
            n += 1;
        }
    }
    println!("[sl-ledger vectors] ADMIT-case policy objects compiled: {n}");
    assert!(n > 100);
}
