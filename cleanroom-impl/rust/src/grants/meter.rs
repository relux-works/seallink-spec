use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn integer(v: &Value) -> R<u64> {
    v.as_u64()
        .or_else(|| v.as_str()?.parse().ok())
        .ok_or_else(|| refusal("WIRE_MEMBER"))
}
fn qkey(v: &Value, kind: &str) -> [String; 4] {
    [
        st(&v[kind]).into(),
        st(&v["resource"]).into(),
        st(&v["unit"]).into(),
        st(&v["window"]).into(),
    ]
}
fn linekey(v: &Value, kind: &str) -> (String, Option<u64>, [String; 4]) {
    (
        st(&v["account"]).into(),
        v["row_ordinal"].as_u64(),
        qkey(v, kind),
    )
}
fn legacy(key: &[String; 4]) -> Option<String> {
    (!key.iter().any(|k| k.contains('|'))).then(|| key.join("|"))
}
fn amount(i: &Value, q: &Value) -> R<u64> {
    let p = &i["invocation"]["payload"];
    let args = &p["arguments"];
    let need = |fields: &[&str]| {
        fields
            .iter()
            .find_map(|k| args.get(k))
            .and_then(|v| integer(v).ok())
            .ok_or_else(|| refusal("QUOTA_EXCEEDED"))
    };
    match st(&q["kind"]) {
        "seallink/count" => Ok(u64::from(
            !(p["action"] == "agent/session"
                && q["unit"] == "starts"
                && matches!(args["op"].as_str(), Some("checkpoint" | "halt"))),
        )),
        "seallink/bytes" => {
            let n = need(&["size_bytes", "max_output_bytes", "max_bytes"])?;
            if i["actual_message_meta"]
                .get("size_bytes")
                .is_some_and(|v| integer(v).is_ok_and(|x| x > n))
            {
                return Err(refusal("QUOTA_EXCEEDED"));
            }
            Ok(n)
        }
        "seallink/duration" => need(&["max_duration_sec", "max_wall_sec"]),
        "seallink/tokens" => need(&["max_tokens"]),
        "seallink/cost" => need(&["max_cost"]),
        "seallink/coins" => need(&["amount"]),
        _ => Err(refusal("QUOTA_EXCEEDED")),
    }
}
fn bucket(q: &Value, now: u64, tip: u64, start: u64) -> R<String> {
    let w = st(&q["window"]);
    if w == "term" {
        return Ok("term".into());
    }
    let (kind, n) = w.split_once(':').ok_or_else(|| refusal("WIRE_MEMBER"))?;
    let n = n
        .parse::<u64>()
        .ok()
        .filter(|n| *n != 0)
        .ok_or_else(|| refusal("WIRE_MEMBER"))?;
    match kind {
        "blocks" if tip >= start => Ok(format!("blk:{}", start + (tip - start) / n * n)),
        "seconds" => Ok(format!("sec:{}", now / n * n)),
        _ => Err(refusal("WIRE_MEMBER")),
    }
}
pub(super) fn reserve(
    i: &Value,
    j: &Journal,
    grants: &[&Value],
    cap: &Value,
    now: u64,
) -> R<Vec<Value>> {
    let p = &grants.last().ok_or_else(|| refusal("WIRE_MEMBER"))?["payload"];
    let root = &grants[0]["payload"];
    let gid = oid(p);
    let rid = oid(root);
    let qs = list(&cap["quotas"]);
    let tip = nums(&i["chain"]["tip_height"]);
    let group = if grants.len() == 2 {
        Some(
            super::delegation::group(root, nums(&p["parent"]["ordinal"]))
                .ok_or_else(|| refusal("GRANT_ROW_INVALID"))?,
        )
    } else {
        None
    };
    for q in qs {
        let key = qkey(q, "kind");
        let tuple = json!(key);
        let tuple_key = String::from_utf8(wire::jcs(&tuple)).map_err(|_| refusal("WIRE_MEMBER"))?;
        let marks = &j.state["quota_watermarks"];
        let recorded = marks
            .get(&tuple_key)
            .or_else(|| legacy(&key).and_then(|k| marks.get(&k)));
        if key[3].starts_with("seconds:") && recorded.is_some_and(|v| nums(v) > now) {
            return Err(refusal("QUOTA_CLOCK_REGRESSION"));
        }
    }
    if let Some(g) = group {
        let tmpl = list(&g["template"]["capabilities"])
            .iter()
            .find(|c| c["action"] == cap["action"] && c["target"] == cap["target"])
            .ok_or_else(|| refusal("GRANT_CHILD_WIDER"))?;
        if let Some(a) = super::admission::action(i, st(&cap["action"])) {
            for req in list(&a["required_quotas"]) {
                if !list(&tmpl["quotas"]).iter().any(|q| {
                    q["kind"] == req["kind"]
                        && q["unit"] == req["unit"]
                        && q["resource"] == cap["target"]
                }) {
                    return Err(refusal("QUOTA_EXCEEDED"));
                }
            }
        }
    }
    let mut lines = vec![];
    for q in qs {
        let key = qkey(q, "kind");
        let debit = amount(i, q)?;
        let qmax = integer(&q["max"])?;
        let mut accs = vec![("own", &gid, nums(&p["not_before_height"]), qmax)];
        if let Some(g) = group {
            let rowcap = list(&g["template"]["capabilities"])
                .iter()
                .filter(|c| c["action"] == cap["action"] && c["target"] == cap["target"])
                .flat_map(|c| list(&c["quotas"]))
                .find(|x| qkey(x, "kind") == key)
                .ok_or_else(|| refusal("QUOTA_EXCEEDED"))?;
            accs.push((
                "row",
                &rid,
                nums(&root["not_before_height"]),
                integer(&rowcap["max"])?,
            ));
        } else if let Some(pool) = list(&root["delegate"]["pools"])
            .iter()
            .find(|p| qkey(p, "kind") == key)
        {
            accs[0].3 = qmax.saturating_sub(integer(&pool["max"])?);
        }
        for (acct, id, start, ceiling) in accs {
            let bucket = bucket(q, now, tip, start)?;
            let ordinal = nums(&p["parent"]["ordinal"]);
            let scope = if acct == "row" {
                format!("row:{id}:{ordinal}")
            } else {
                format!("own:{id}")
            };
            let used = list(&j.state["quotas_used"])
                .iter()
                .find(|b| {
                    b["scope"] == scope
                        && b["bucket_id"] == bucket
                        && (b["quota_tuple"] == json!(key)
                            || legacy(&key).is_some_and(|k| b["quota_key"] == k))
                })
                .map(|b| integer(&b["used"]))
                .transpose()?
                .unwrap_or(0);
            if used.checked_add(debit).is_none_or(|v| v > ceiling) {
                return Err(refusal("QUOTA_EXCEEDED"));
            }
            let mut line = json!({"grant_id":id,"account":acct,"quota_kind":key[0],"resource":key[1],"unit":key[2],"window":key[3],"bucket_id":bucket,"amount":debit.to_string()});
            if acct == "row" {
                line["row_ordinal"] = json!(ordinal);
            }
            lines.push(line);
        }
    }
    Ok(lines)
}

pub(super) fn commit(i: &Value, j: &mut Journal) -> R<()> {
    check(j.continuity())?;
    let env = &i["receipt_env"];
    let p = &env["payload"];
    let ip = &i["invocation"]["payload"];
    let id = if ip.is_object() {
        oid(ip)
    } else {
        st(&p["invocation_id"]).to_string()
    };
    let res = j.state["reservations"]
        .get(&id)
        .ok_or_else(|| refusal("INVOKE_REPLAY"))?;
    let digest = oid(env);
    let old = &j.state["settlements"][&id];
    if old["receipt_sha256"] == digest {
        return Ok(());
    }
    if old.is_object() && (old["outcome"] != "uncertain" || p["outcome"] == "uncertain") {
        return Err(refusal("INVOKE_REPLAY"));
    }
    check(wire::validate(env, Some("seallink-receipt/1"), i))?;
    let cfg = &i["executor_cfg"];
    if env["signatures"]["policy"] != json!({"m":1,"pks":[cfg["key"]]}) {
        return Err(refusal("WIRE_SIGNATURE"));
    }
    super::admission::pin_chain(p, i)?;
    if p["invocation_id"] != id
        || p["executor_name"] != cfg["name"]
        || p["action"] != res["action"]
        || p["grant_id"] != res["grant_id"]
        || i.get("override_grant_id")
            .is_some_and(|x| x != &res["grant_id"])
    {
        return Err(refusal("WIRE_MEMBER"));
    }
    let spec = list(&res["reservations"]);
    let lines = list(&p["settlements"]);
    let indexed: BTreeMap<_, _> = spec.iter().map(|r| (linekey(r, "quota_kind"), r)).collect();
    let requested: BTreeSet<_> = lines.iter().map(|r| linekey(r, "kind")).collect();
    if indexed.len() != spec.len()
        || requested.len() != lines.len()
        || !indexed.keys().eq(requested.iter())
    {
        return Err(refusal("WIRE_MEMBER"));
    }
    let mut actual = BTreeMap::new();
    if let Some(v) = i.get("actual_quota_usage") {
        for (k, v) in v.as_object().ok_or_else(|| refusal("WIRE_MEMBER"))? {
            let candidates: BTreeSet<_> = indexed
                .keys()
                .map(|(_, _, q)| q)
                .filter(|q| legacy(q).as_ref() == Some(k))
                .collect();
            if candidates.len() != 1 {
                return Err(refusal("WIRE_MEMBER"));
            }
            let key = (*candidates.first().ok_or_else(|| refusal("WIRE_MEMBER"))?).clone();
            actual.insert(key, v);
        }
    }
    for l in lines {
        let key = linekey(l, "kind");
        let r = indexed[&key];
        let n = integer(&r["amount"])?;
        if integer(&l["settled"])? > n
            || actual
                .get(&key.2)
                .is_some_and(|v| integer(v).is_err() || integer(v).is_ok_and(|x| x > n))
        {
            return Err(refusal("QUOTA_EXCEEDED"));
        }
    }
    let mut by_key = BTreeMap::new();
    let mut out = vec![];
    for l in lines {
        let key = linekey(l, "kind");
        let r = indexed[&key];
        let n = integer(&r["amount"])?;
        let settled = integer(&l["settled"])?;
        let released = integer(&l["released"])?;
        if integer(&l["reserved"])? != n
            || settled.checked_add(released) != Some(n)
            || p["outcome"] == "uncertain" && released != 0
            || actual
                .get(&key.2)
                .is_some_and(|v| integer(v).ok() != Some(settled))
            || by_key.insert(key.2, settled).is_some_and(|v| v != settled)
        {
            return Err(refusal("WIRE_MEMBER"));
        }
        let mut line = r.clone().clone();
        line.as_object_mut()
            .ok_or_else(|| refusal("WIRE_MEMBER"))?
            .remove("amount");
        line["settled"] = l["settled"].clone();
        line["released"] = l["released"].clone();
        out.push(line);
    }
    let mut body = json!({"invocation_id":id,"grant_id":p["grant_id"],"outcome":p["outcome"],"receipt_sha256":digest,"recorded_at":p["recorded_at"],"settlements":out});
    if !old.is_object() && res["single_use"] == true {
        body["single_use_consumed"] = json!(true);
        body["closes_grant_id"] = p["grant_id"].clone();
        body["use_txid"] = res["use_txid"].clone();
    }
    j.state["receipt_store"][&digest] = env.clone();
    check(j.append("settlement", &body))
}
