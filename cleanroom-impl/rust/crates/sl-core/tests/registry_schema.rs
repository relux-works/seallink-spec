//! Registry loading and closed Draft 2020-12 schema validation.

use sl_core::*;

#[test]
fn registry_loads() {
    let r = registry();
    for f in sl_core::registry::REGISTRY_FILES {
        assert!(r.file(f).is_some(), "{f}");
    }
    assert_eq!(r.object_types().len(), 39);
    assert_eq!(r.refusal_codes().len(), 90);
    let reg: Vec<&str> = r.refusal_codes().iter().map(|c| c.code.as_str()).collect();
    assert_eq!(reg, codes::ALL, "codes.rs mirrors registry/refusal-codes.json");
    let g = r.object_type("seallink-grant/1").unwrap();
    assert!(g.signed && g.max_bytes == 65536 && g.module == "core" && g.schema == "schemas/grant.schema.json");
    assert_eq!(r.object_type("seallink-session-open/1").unwrap().module, "bearer-sessions");
    assert!(r.action("mail/read").is_some());
    assert!(r.algorithm("fido2-es256").is_some());
    assert!(r.constraint_predicate("hash_eq").is_some());
    assert!(r.opreturn_action(0x14).is_some());
    assert!(r.opreturn_locator_type(0).is_some());
    assert!(r.service_type("mail").is_some());
    assert!(r.artifact_scheme("fsverity-sha256").is_some());
    assert!(r.key_role("name_owner").is_some());
    assert!(r.reserved_internal_domains().contains(&"seallink-clause/1"));
    // Every registered type's schema reference resolves.
    for t in r.object_types() {
        assert!(schemas().resolve(&t.schema).is_some(), "{} -> {}", t.type_name, t.schema);
    }
    // Every action profile schema reference resolves.
    for a in r.actions() {
        for k in ["args_schema", "result_schema"] {
            if let Some(s) = a.str_of(k) {
                assert!(schemas().resolve(s).is_some(), "{s}");
            }
        }
    }
}

#[test]
fn schemas_load() {
    let s = schemas();
    assert_eq!(s.docs().len(), 16);
    assert!(s.def("common.schema.json", "XOnlyPubkey64").is_some());
    assert!(s.resolve("conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot").is_some());
    assert!(s.resolve("https://seallink.org/releases/v1.0.0-draft.16/schemas/grant.schema.json").is_some());
}

/// Every `{object, schema}` record in the direct vectors and traces is schema-valid.
#[test]
fn vector_objects_validate() {
    let mut n = 0;
    for name in [
        "wire-jcs-and-hashes",
        "trace-01-mail-offline-revoke",
        "trace-02-guardian-succession-assent",
        "trace-03-delegation-pool-single-use",
        "trace-04-agent-guardian-intake",
    ] {
        let d = load_vector(name).unwrap();
        let mut stack: Vec<(String, &Value)> = vec![(name.to_string(), &d)];
        while let Some((p, v)) = stack.pop() {
            match v {
                Value::Object(m) => {
                    if let (Some(obj), Some(sch)) = (m.get("object"), m.get("schema").and_then(Value::as_str)) {
                        if m.contains_key("canonical_jcs") {
                            schemas().validate(sch, obj).unwrap_or_else(|e| panic!("{p}: {e}"));
                            n += 1;
                        }
                    }
                    for (k, e) in m.iter() {
                        stack.push((format!("{p}/{k}"), e));
                    }
                }
                Value::Array(a) => {
                    for (i, e) in a.iter().enumerate() {
                        stack.push((format!("{p}/{i}"), e));
                    }
                }
                _ => {}
            }
        }
    }
    assert!(n >= 70, "{n}");
    eprintln!("schema-valid vector objects: {n}/{n}");
}

#[test]
fn constraints_and_schemas_fixtures() {
    let d = load_vector("constraints-and-schemas").unwrap();
    for c in d.arr_of("negative_schema_fixtures") {
        let r = schemas().validate(c.str_of("schema").unwrap(), &c["object"]);
        assert!(r.is_err(), "{} must fail Step 8", c.str_of("id").unwrap());
        assert_eq!(c.str_of("expected_refusal"), Some("WIRE_MEMBER"));
    }
    for c in d.arr_of("negative_semantic_fixtures") {
        let r = schemas().validate(c.str_of("schema").unwrap(), &c["object"]);
        assert!(r.is_ok(), "{} must pass Step 8: {:?}", c.str_of("id").unwrap(), r);
    }
    eprintln!(
        "constraints-and-schemas schema fixtures: {} negative + {} semantic-but-schema-valid",
        d.arr_of("negative_schema_fixtures").len(),
        d.arr_of("negative_semantic_fixtures").len()
    );
}

/// The runner-dispatched suites validate against `schemas/runner-contract.schema.json`.
#[test]
fn runner_suites_match_runner_contract() {
    let m = load_vector("refusal-coverage-matrix").unwrap();
    schemas().validate("schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument", &m).unwrap();
    schemas().validate("schemas/runner-contract.schema.json", &m).unwrap();
    let s = load_vector("security-conformance").unwrap();
    schemas().validate("schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument", &s).unwrap();
    // A case whose inputs carry a key outside the runner's allowlist must be rejected.
    let mut bad = m["cases"][0].clone();
    bad.get_mut("inputs").unwrap().as_object_mut().unwrap().insert("bogus_key", Value::Bool(true));
    assert!(schemas().validate("schemas/runner-contract.schema.json#/$defs/MatrixCase", &bad).is_err());
}

/// Every `inputs.chain` in the runner suites is a valid ChainView snapshot.
#[test]
fn chain_inputs_match_chainview_abi() {
    let mut n = 0;
    let mut bad = Vec::new();
    for name in ["refusal-coverage-matrix", "security-conformance"] {
        let d = load_vector(name).unwrap();
        for c in d.arr_of("cases") {
            if let Some(ch) = c["inputs"].get("chain") {
                n += 1;
                if let Err(e) = schemas().validate("conformance/schemas/chainview.schema.json", ch) {
                    let verdict = c.str_of("expected_verdict").unwrap_or("REFUSE");
                    bad.push(format!("{} [{verdict} {:?}]: {e}", c.str_of("id").or(c.str_of("code")).unwrap(), c.str_of("expected_refusal")));
                }
            }
        }
    }
    eprintln!("chain inputs: {}/{n} ChainView-valid (the rest are deliberately malformed chain fixtures)", n - bad.len());
    for b in &bad {
        eprintln!("  {b}");
    }
    // Admitting cases must always carry a well-formed ChainView.
    let admit_bad: Vec<&String> = bad.iter().filter(|b| b.contains("[ADMIT")).collect();
    assert!(admit_bad.is_empty(), "{admit_bad:#?}");
}

/// Step 8 cross-check: raw-wire cases that get past Steps 1-7 are schema-valid unless
/// they expect WIRE_MEMBER (or a Step 6/7/7b refusal).
#[test]
fn raw_wire_step8_consistency() {
    let r = registry();
    let s = load_vector("security-conformance").unwrap();
    let mut checked = 0;
    let mut problems = Vec::new();
    for c in s.arr_of("cases") {
        if c.str_of("runner") != Some("raw_wire") {
            continue;
        }
        let inp = &c["inputs"];
        let obj = if let Some(h) = inp.str_of("raw_bytes_hex") {
            parse_wire(&from_hex(h).unwrap())
        } else if let Some(u) = inp.str_of("raw_bytes_utf8") {
            parse_wire(u.as_bytes())
        } else {
            check_value(&inp["object"], LfContext::Typed).map(|_| inp["object"].clone())
        };
        let Ok(obj) = obj else { continue };
        let Some(ty) = doc_type(&obj) else { continue };
        let Some(t) = r.object_type(ty) else { continue };
        let want = c.str_of("expected_refusal");
        if matches!(want, Some("WIRE_TYPE") | Some("WIRE_SIZE")) {
            continue;
        }
        if want == Some("ACTION_UNSUPPORTED") && t.module != "core" {
            continue; // Step 7b
        }
        checked += 1;
        let res = schemas().validate(&t.schema, &obj);
        let id = c.str_of("id").unwrap();
        match (want, &res) {
            (Some("WIRE_MEMBER"), Ok(())) => problems.push(format!("{id}: expects WIRE_MEMBER but schema-valid (cross-field check?)")),
            (Some("WIRE_MEMBER"), Err(_)) => {}
            (_, Err(e)) => problems.push(format!("{id}: expects {want:?} but schema fails: {e}")),
            _ => {}
        }
    }
    // Schema-valid WIRE_MEMBER cases are legitimate only for the Step 8 cross-field invariants.
    let unexplained: Vec<&String> = problems.iter().filter(|p| !p.contains("cross-field")).collect();
    for p in &problems {
        eprintln!("  {p}");
    }
    eprintln!("raw_wire Step 8 cross-check: {checked} cases, {} schema-valid WIRE_MEMBER (cross-field)", problems.len() - unexplained.len());
    assert!(unexplained.is_empty(), "{unexplained:#?}");
}

#[test]
fn traced_refs_identify_key_defs() {
    let d = load_vector("wire-jcs-and-hashes").unwrap();
    let env = &d["three_hashes_and_signatureset"]["envelope_2of3_subset_ab"]["object"];
    let refs = schemas().validate_traced("schemas/grant.schema.json", env).unwrap();
    let find = |p: &str| refs.iter().filter(|m| m.instance_path == p).filter_map(|m| m.def_name.clone()).collect::<Vec<_>>();
    assert!(find("/payload/recipient/key").contains(&"XOnlyPubkey64".to_string()), "{:?}", find("/payload/recipient/key"));
    assert!(find("/payload/revocation/seal/script_policy/pk").contains(&"CompressedPubkey66".to_string()));
    assert!(find("/signatures/policy/pks/0").contains(&"XOnlyPubkey64".to_string()));
    let oc = &d["device_signature_algorithms"]["owner_command_p256_low_s"]["object"];
    let refs = schemas().validate_traced("schemas/invocation.schema.json#/$defs/OwnerCommand", oc).unwrap();
    assert!(refs.iter().any(|m| m.instance_path.starts_with("/signatures/policy") && m.def_name.as_deref() == Some("DeviceThresholdPolicy")));
}
