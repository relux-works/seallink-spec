use serde_json::{json, Value};
use std::collections::HashSet;

pub(super) fn check_integers(g: &Value) -> Result<(), String> {
    let Some(size @ 1..=32) = g["revision_size"].as_u64() else {
        return Err("WIRE_INTEGER".into());
    };
    let slots = g["slots"].as_array().ok_or("WIRE_INTEGER")?;
    let mut indices = HashSet::new();
    if slots.len() as u64 != size
        || !slots.iter().all(|s| {
            s["slot"]
                .as_u64()
                .is_some_and(|i| (1..=size).contains(&i) && indices.insert(i))
        })
    {
        return Err("WIRE_INTEGER".into());
    }
    let mut previous = 0;
    for kind in [
        "routine_read",
        "effect_grant",
        "contract_assent",
        "custody_change",
    ] {
        let q = &g["quorums"][kind];
        let (Some(num), Some(den), Some(min)) =
            (q["num"].as_u64(), q["den"].as_u64(), q["min"].as_u64())
        else {
            return Err("WIRE_INTEGER".into());
        };
        if !(1..=32).contains(&den) || !(1..=den).contains(&num) || !(1..=size).contains(&min) {
            return Err("WIRE_INTEGER".into());
        }
        let required = min.max((size * num).div_ceil(den));
        if required < previous {
            return Err("WIRE_INTEGER".into());
        }
        previous = required;
    }
    Ok(())
}

pub(super) fn key_list(v: &Value) -> Vec<&str> {
    if let Some(s) = v.as_str() {
        vec![s]
    } else {
        v["pks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    }
}

fn disjoint(g: &Value) -> bool {
    let d = key_list(&g["disposer_pk"]);
    let a = key_list(&g["arbiter_pk"]);
    !d.iter().any(|x| a.iter().any(|y| x.get(2..) == y.get(2..)))
}

fn policy_for(g: &Value) -> Value {
    let mut keys = [&g["disposer_pk"], &g["arbiter_pk"]];
    keys.sort_by_key(|v| serde_json::to_string(v).expect("key JCS"));
    json!({"kind":"branch","template":"both_of_2","keys":{"a":keys[0],"b":keys[1]}})
}

fn unique_outpoints<'a>(outpoints: impl IntoIterator<Item = &'a Value>) -> bool {
    let mut seen = HashSet::new();
    outpoints
        .into_iter()
        .filter(|v| !v.is_null())
        .all(|v| seen.insert((v["txid"].as_str(), v["vout"].as_u64())))
}

pub(super) fn structural(g: &Value, previous: Option<&Value>) -> Result<(), String> {
    if !disjoint(g) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let slots = g["slots"].as_array().into_iter().flatten();
    if !unique_outpoints(
        std::iter::once(&g["roster_seal"]).chain(slots.clone().map(|s| &s["vacant_utxo"])),
    ) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    let rotated = previous.is_some_and(|p| {
        p["disposer_pk"] != g["disposer_pk"] || p["arbiter_pk"] != g["arbiter_pk"]
    });
    let both = policy_for(g);
    if g.pointer("/roster_seal/script_policy")
        .is_some_and(|p| p != &both)
        || g.get("next_roster_policy").is_some_and(|p| p != &both)
        || slots
            .clone()
            .any(|s| s.get("new_vacant_policy").is_some_and(|p| p != &both))
        || (rotated && slots.clone().any(|s| s["action"] != "new_vacant"))
    {
        return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
    }
    Ok(())
}

pub(super) fn origin(p: &Value) -> Result<(), String> {
    let guardian = &p["guardian_policy"];
    let recovery = &p["name_recovery"];
    if !unique_outpoints(
        [
            &p["binding_seal"],
            &p["status_seal"],
            &guardian["roster_seal"],
            &recovery["recovery_seal"],
        ]
        .into_iter()
        .chain(
            guardian["slots"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| &s["vacant_utxo"]),
        ),
    ) {
        return Err("ORIGIN_UNVERIFIED".into());
    }
    if !guardian.is_null() {
        structural(guardian, None)?;
    }
    if recovery["mode"] == "dual_party_delayed" {
        if !disjoint(recovery) {
            return Err("ORIGIN_UNVERIFIED".into());
        }
        if recovery["recovery_seal"]["script_policy"] != policy_for(recovery) {
            return Err("CHAIN_SCRIPT_UNSUPPORTED".into());
        }
    }
    Ok(())
}
