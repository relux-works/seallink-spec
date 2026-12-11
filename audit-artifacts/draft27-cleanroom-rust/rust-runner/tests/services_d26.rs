use seallink_cleanroom::dispatch;
use serde_json::{json, Value};
use std::{fs::File, io::BufReader, path::Path, sync::LazyLock};

static CASES: LazyLock<Value> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors/security-conformance-03-grants-sessions-modules.json");
    serde_json::from_reader(BufReader::new(File::open(path).unwrap())).unwrap()
});

fn inputs(id: &str) -> Value {
    let case = CASES["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    let mut inputs = case["inputs"].clone();
    inputs["enabled_modules"] = json!(["core", case["module"]]);
    inputs
}

#[test]
fn executor_aliases_bind_the_same_name_and_key() {
    let mut context = inputs("d26m-s7-fed-p2-valid-admit");
    let policy = context["policy"].as_object_mut().unwrap();
    let name = policy.remove("local_executor_name").unwrap();
    let key = policy.remove("local_executor_key").unwrap();
    policy.insert("local_executor".into(), json!({"name":name,"key":key}));
    assert_eq!(dispatch("federation", &context), Ok("ADMIT"));
    context["policy"]["executor_cfg"] = json!({"name": "id/another-executor"});
    assert_eq!(
        dispatch("federation", &context),
        Err("GRANT_EXECUTOR_MISMATCH".into())
    );
}

#[test]
fn holder_compromise_closure_is_committed_only_after_destination_authentication() {
    let mut step = inputs("d26m-s7-mig-0b-auth-fenced-refuse");
    let seed = json!({"journal_id":step["journal"]["journal_id"]});
    step.as_object_mut().unwrap().remove("journal");
    step["kind"] = "migration".into();
    step["want_verdict"] = "REFUSE".into();
    step["want_refusal"] = "CRED_ISSUER_CLOSED".into();
    step["expect_closures_delta"] = 1.into();
    let mut ctx =
        json!({"enabled_modules":["core","service-migration"],"journal":seed,"steps":[step]});
    assert_eq!(dispatch("multi_step_journal", &ctx), Ok("ADMIT"));
    ctx["steps"][0]["dest_accept_stmt"]["payload"]["subject"]["migration_id"] =
        "ff".repeat(32).into();
    ctx["steps"][0]["expect_closures_delta"] = 0.into();
    ctx["steps"][0]["expect_entries_delta"] = 0.into();
    assert_eq!(dispatch("multi_step_journal", &ctx), Ok("ADMIT"));
}

#[test]
fn bearer_rechecks_root_height_before_the_notary_act() {
    for (id, notary_result) in [
        ("d26m-s7-bs-req-notary-missing-refuse", "NOTARY_REQUIRED"),
        ("d26m-s7-bs-req-notary-badsig-refuse", "NOTARY_REQUIRED"),
        (
            "d26m-s7-bs-req-notary-shallow-propagates-refuse",
            "CHAIN_DEPTH_INSUFFICIENT",
        ),
    ] {
        let mut context = inputs(id);
        let hash = context["parent_grant_env"]["payload"]["recent_block"]
            .as_str()
            .unwrap();
        let observed = context["chain"]["blocks"][hash].clone();
        let persisted = &context["journal"]["initial_entries"][0]["body"]["root_recent_height"];
        assert_eq!(*persisted, observed);
        assert_eq!(
            dispatch("bearer_session", &context),
            Err(notary_result.into())
        );
        context["journal"]["initial_entries"][0]["body"]["root_recent_height"] =
            json!(observed.as_u64().unwrap() + 5);
        assert_eq!(
            dispatch("bearer_session", &context),
            Err("SESSION_INVALID".into())
        );
    }
}
