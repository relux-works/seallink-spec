use super::{str_at, Journal, Witness};
use crate::{ledger, name, Decision};
use serde_json::{json, Value};

pub fn manifest_body(
    c: &Value,
    pin: &Value,
    manifests: &Value,
) -> Result<(Value, Value, Value), String> {
    let n = str_at(pin, "name")?;
    let upd = name::resolve(
        c,
        n,
        &pin["registration"],
        &pin["owner_policy"],
        None,
        false,
    )?;
    let m = name::manifest(c, &upd, manifests, &[])?;
    let hash = upd["value"]["m"]["h"]
        .as_str()
        .ok_or("MANIFEST_UNAVAILABLE")?;
    let mut b = json!({"name":n,"registration":c["names"][n]["registration"],"seq":m["seq"],"manifest_sha256":hash,"anchoring_txid":upd["txid"]});
    if let Some(s) = m.get("sets") {
        b["sets"] = s.clone()
    }
    Ok((m.clone(), b, upd))
}
pub fn record(j: &mut Journal, w: &mut Witness, c: &Value, b: Value) -> Result<(), String> {
    let n = str_at(&b, "name")?;
    let current = j.manifest(n, &b["registration"]);
    let active = current.is_some_and(|h| {
        c["names"][n]["updates"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|u| u["txid"] == h["anchoring_txid"])
    });
    Ok(j.record_manifest(w, b, active)?)
}

fn step(s: &Value, j: &mut Journal, w: &mut Witness, mods: &[&str]) -> Decision {
    let kind = s["kind"].as_str().unwrap_or("");
    let c = &s["chain"];
    if kind == "invocation" {
        return crate::name::decision(crate::protocol::admit_with_journal(s, mods, j, w));
    }
    for run in [
        crate::auth::run_with_journal,
        crate::state::run_with_journal,
        crate::services::run_with_journal,
    ] {
        if let Some(d) = run(kind, s, mods, j, w) {
            return d;
        }
    }
    if kind == "origin_status" {
        if let Some(d) = crate::origin::run(kind, s, mods) {
            return d;
        }
    }
    let result = (|| -> Result<(), String> {
        match kind {
            "replay_restart" => {
                *j = j.restart(w)?;
                Ok(())
            }
            "manifest" => {
                ledger::active_chain(c)?;
                let n = str_at(s, "name")?;
                let registration = s
                    .get("expected_registration")
                    .unwrap_or(&c["names"][n]["registration"]);
                let pin = json!({"name":n,"registration":registration,"owner_policy":s["expected_owner_policy"]});
                let (_, b, _) = manifest_body(c, &pin, &s["manifests"])?;
                record(j, w, c, b)
            }
            "record_closure" => {
                let mut body = json!({"subject":s["subject"],"cause":s["cause"],"observed_at":s["observed_at"]});
                for k in ["spend_txid", "observed_height"] {
                    if let Some(v) = s.get(k) {
                        body[k] = v.clone()
                    }
                }
                j.close(w, body)?;
                Ok(())
            }
            _ => Err("UNSUPPORTED".into()),
        }
    })();
    if result.as_ref().err().map(String::as_str) == Some("UNSUPPORTED") {
        return Decision::unsupported(format!(
            "multi-step journal {kind} with durable state ({} enabled modules)",
            mods.len()
        ));
    }
    match result {
        Ok(()) => Decision::admit(),
        Err(e) => Decision::refuse(e),
    }
}
pub(super) fn execute(i: &Value, mods: &[&str]) -> Decision {
    let Some(steps) = i["steps"].as_array() else {
        return Decision::unsupported("missing multi-step inputs");
    };
    let network = i["journal"]["network"].as_str().unwrap_or("main");
    let genesis = i["journal"]["genesis"]
        .as_str()
        .unwrap_or(super::journal::MAIN);
    let (mut j, mut w) = match Journal::from_seed(&i["journal"], network, genesis) {
        Ok(pair) => pair,
        Err(e) => return Decision::refuse(e),
    };
    for raw_step in steps {
        let mut step_input = raw_step.clone();
        step_input["journal"] = i["journal"].clone();
        for k in ["executor_cfg", "trusted_origin_issuer_pins"] {
            if step_input.get(k).is_none() {
                if let Some(v) = i.get(k) {
                    step_input[k] = v.clone();
                }
            }
        }
        let s = &step_input;
        let before = j.entries.len();
        let old_closures = j.closure_count();
        let decision = step(s, &mut j, &mut w, mods);
        let Decision::Verdict(v, code) = decision else {
            return decision;
        };
        if v != s["want_verdict"].as_str().unwrap_or("ADMIT")
            || code.as_deref() != s["want_refusal"].as_str()
            || s["expect_entries_delta"]
                .as_u64()
                .is_some_and(|n| n != (j.entries.len() - before) as u64)
            || s["expect_closures_delta"]
                .as_u64()
                .is_some_and(|n| n != (j.closure_count() - old_closures) as u64)
        {
            return Decision::unsupported(format!(
                "step {} observed {v} {code:?}, writes {}, closures {}",
                s["label"],
                j.entries.len() - before,
                j.closure_count() - old_closures
            ));
        }
    }
    if i.get("expect_head_commitment")
        .is_some_and(|v| *v != j.witness.head)
    {
        return Decision::unsupported("multi-step journal head differs");
    }
    Decision::admit()
}
