//! Phase 2 for an authenticated local reservation (SPEC-06 §2.2).
use super::*;

fn amount(v: &V) -> R<u64> {
    v.as_str()
        .and_then(|n| n.parse().ok())
        .ok_or("WIRE_MEMBER".into())
}
fn qkey(line: &V, kind: &str) -> String {
    format!(
        "{}|{}|{}|{}",
        s(&line[kind]),
        s(&line["resource"]),
        s(&line["unit"]),
        s(&line["window"])
    )
}
fn same(r: &V, l: &V) -> bool {
    ["account", "row_ordinal", "resource", "unit", "window"]
        .iter()
        .all(|k| r[*k] == l[*k])
        && r["quota_kind"] == l["kind"]
}
pub(super) fn commit(root: &Path, i: &V, cfg: &V, j: &mut V, receipt: &V) -> R<String> {
    crate::journal::continuity(j)?;
    wire_obj(root, receipt, "seallink-receipt/1", cfg)?;
    let p = &receipt["payload"];
    let exec = &i["executor_cfg"];
    let c = &i["chain"];
    matching_chain(p, c)?;
    for k in ["network", "genesis"] {
        guard(j.get(k).is_none_or(|n| n == &p[k]), "JOURNAL_LOST")?;
    }
    guard(
        receipt["signatures"]["policy"] == threshold(&exec["key"]),
        "WIRE_SIGNATURE",
    )?;
    guard(
        p["executor_name"] == exec["name"],
        "GRANT_EXECUTOR_MISMATCH",
    )?;
    let iid = &p["invocation_id"];
    let ca = hash(receipt);
    let entries = array(&j["entries"]);
    let mut reservations = entries
        .iter()
        .filter(|e| e["kind"] == "reservation" && e["body"]["invocation_id"] == *iid);
    let res = reservations
        .next()
        .map(|x| &x["body"])
        .ok_or("INVOKE_REPLAY")?;
    guard(reservations.next().is_none(), "JOURNAL_LOST")?;
    guard(
        res["grant_id"] == p["grant_id"] && res["action"] == p["action"],
        "WIRE_MEMBER",
    )?;
    if let Some(g) = i.get("override_grant_id") {
        guard(g == &res["grant_id"], "WIRE_MEMBER")?;
    }
    let prior = entries
        .iter()
        .rev()
        .find(|e| e["kind"] == "settlement" && e["body"]["invocation_id"] == *iid)
        .map(|e| &e["body"]);
    if let Some(old) = prior {
        if old["receipt_sha256"] == ca {
            guard(j["receipt_store"][&ca] == *receipt, "INVOKE_REPLAY")?;
            return Ok("ADMIT".into());
        }
        guard(
            old["outcome"] == "uncertain" && p["outcome"] != "uncertain",
            "INVOKE_REPLAY",
        )?;
    }
    let planned = array(&res["reservations"]);
    let signed = array(&p["settlements"]);
    guard(planned.len() == signed.len(), "WIRE_MEMBER")?;
    // Pass 0: unique and complete 1:1 key pairing, independent of magnitude.
    let mut matched = HashSet::new();
    let mut pairs = vec![];
    for l in signed {
        let mut candidates = planned.iter().enumerate().filter(|(_, r)| same(r, l));
        let (ix, plan) = candidates.next().ok_or("WIRE_MEMBER")?;
        guard(
            candidates.next().is_none() && matched.insert(ix),
            "WIRE_MEMBER",
        )?;
        pairs.push((plan, l));
    }
    let meter = &i["actual_quota_usage"];
    // Pass 1: every over-reservation rejection precedes any residual arithmetic error.
    for (r, l) in &pairs {
        let reserved = amount(&r["amount"])?;
        guard(amount(&l["settled"])? <= reserved, "QUOTA_EXCEEDED")?;
        if let Some(actual) = meter.get(qkey(l, "kind")) {
            guard(
                actual
                    .as_u64()
                    .or_else(|| s(actual).parse().ok())
                    .is_some_and(|n| n <= reserved),
                "QUOTA_EXCEEDED",
            )?;
        }
    }
    let mut next = j.clone();
    let mut settlement = vec![];
    for (r, l) in pairs {
        let (reserved, settled, released) = (
            amount(&r["amount"])?,
            amount(&l["settled"])?,
            amount(&l["released"])?,
        );
        guard(
            l["reserved"] == r["amount"] && settled.checked_add(released) == Some(reserved),
            "WIRE_MEMBER",
        )?;
        if let Some(actual) = meter.get(qkey(l, "kind")) {
            guard(
                actual.as_u64().or_else(|| s(actual).parse().ok()) == Some(settled),
                "WIRE_MEMBER",
            )?;
        }
        guard(p["outcome"] != "uncertain" || released == 0, "WIRE_MEMBER")?;
        guard(r["account"] == "own", TODO)?;
        if released > 0 {
            let scope = format!("own:{}", s(&r["grant_id"]));
            let q = qkey(r, "quota_kind");
            let u = next["quotas_used"]
                .as_array_mut()
                .and_then(|a| {
                    a.iter_mut().find(|u| {
                        u["scope"] == scope
                            && u["quota_key"] == q
                            && u["bucket_id"] == r["bucket_id"]
                    })
                })
                .ok_or("JOURNAL_LOST")?;
            let new = u["used"]
                .as_u64()
                .and_then(|v| v.checked_sub(released))
                .ok_or("JOURNAL_LOST")?;
            u["used"] = new.into();
        }
        let mut line = r.clone();
        line.as_object_mut().ok_or("JOURNAL_LOST")?.remove("amount");
        line["settled"] = l["settled"].clone();
        line["released"] = l["released"].clone();
        settlement.push(line);
    }
    let mut body = json!({"invocation_id":iid,"grant_id":res["grant_id"],"outcome":p["outcome"],"receipt_sha256":ca,"recorded_at":p["recorded_at"],"settlements":settlement});
    if res["single_use"] == true && prior.is_none() {
        body["single_use_consumed"] = true.into();
        body["use_txid"] = res["use_txid"].clone();
        body["closes_grant_id"] = res["grant_id"].clone();
        let subject = format!("grant:{}", s(&res["grant_id"]));
        next["closures"][subject] = json!({"cause":"SINGLE_USE_CONSUMED","subject":{"subject_kind":"grant","subject_id":res["grant_id"]}});
        next["single_use_consumed"][s(iid)] = res["use_txid"].clone();
    }
    // The journal entry is linked only after the verified receipt is in the content-addressed store.
    next["receipt_store"][&ca] = receipt.clone();
    crate::journal::append(root, &mut next, "settlement", &body, cfg)?;
    *j = next;
    Ok("ADMIT".into())
}
