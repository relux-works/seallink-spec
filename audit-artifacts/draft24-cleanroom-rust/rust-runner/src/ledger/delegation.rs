//! SPEC-06 §3 whole-parent budget accounting and row/stop/linkage disjointness.
use serde_json::Value;
use std::collections::BTreeMap;

const WIDER: &str = "GRANT_CHILD_WIDER";
const ROW: &str = "GRANT_ROW_INVALID";
const WIRE: &str = "WIRE_MEMBER";
pub type QuotaKey = [String; 4];
type Table = BTreeMap<QuotaKey, u64>;
fn elements(v: &Value) -> Result<&[Value], String> {
    v.as_array().map(Vec::as_slice).ok_or(WIRE.into())
}
fn quota(q: &Value) -> Result<(QuotaKey, u64), String> {
    let s = |k: &str| q[k].as_str().map(str::to_string).ok_or(WIRE);
    Ok((
        [s("kind")?, s("resource")?, s("unit")?, s("window")?],
        q["max"].as_str().ok_or(WIRE)?.parse().map_err(|_| WIDER)?,
    ))
}
pub fn budget(delegate: &Value, ceilings: &[Value]) -> Result<Table, String> {
    let d = delegate;
    let mut pools = Table::new();
    for q in elements(&d["pools"])? {
        let (k, n) = quota(q)?;
        if pools.insert(k, n).is_some() {
            return Err("WIRE_CONSTRAINT".into());
        }
    }
    let mut root_bounds = Table::new();
    for c in ceilings {
        for q in c["quotas"].as_array().into_iter().flatten() {
            let (k, n) = quota(q)?;
            if pools.keys().any(|p| p[..3] == k[..3]) && pools.get(&k).is_none_or(|pool| *pool > n)
            {
                return Err(WIDER.into());
            }
            root_bounds.insert(k, n);
        }
    }
    let mut totals = Table::new();
    for group in elements(&d["groups"])? {
        let count = elements(&group["ranges"])?
            .iter()
            .try_fold(0u64, |acc, r| {
                acc.checked_add(r["count"].as_u64().ok_or(ROW)?).ok_or(ROW)
            })?;
        for c in elements(&group["template"]["capabilities"])? {
            let quota_list = c["quotas"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let window_caps = quota_list.iter().map(quota).collect::<Result<Table, _>>()?;
            for k in root_bounds.keys() {
                if window_caps.keys().any(|q| q[..3] == k[..3]) && !window_caps.contains_key(k) {
                    return Err(WIDER.into());
                }
            }
            for (k, n) in window_caps {
                let limit = *pools.get(&k).ok_or(WIDER)?;
                let total = totals.entry(k).or_default();
                *total = total
                    .checked_add(count.checked_mul(n).ok_or(WIDER)?)
                    .ok_or(WIDER)?;
                if *total > limit {
                    return Err(WIDER.into());
                }
            }
        }
    }
    Ok(totals)
}

pub fn allocations<'a>(parent: &'a Value) -> Result<Table, String> {
    let d = &parent["delegate"];
    let totals = budget(d, elements(&parent["capabilities"])?)?;
    let mut intervals: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    let mut range = |tx: &'a str, first: u64, n: u64| -> Result<(), String> {
        let end = first
            .checked_add(n)
            .filter(|e| *e <= 1u64 << 32 && n > 0)
            .ok_or(ROW)?;
        let list = intervals.entry(tx).or_default();
        if list
            .iter()
            .any(|(start, stop)| first < *stop && *start < end)
        {
            return Err(ROW.into());
        }
        list.push((first, end));
        Ok(())
    };
    if let Some(s) = parent.pointer("/revocation/seal") {
        range(
            s["txid"].as_str().ok_or(ROW)?,
            s["vout"].as_u64().ok_or(ROW)?,
            2,
        )?;
    }
    for g in elements(&d["groups"])? {
        for r in elements(&g["ranges"])? {
            let count = r["count"].as_u64().ok_or(ROW)?;
            range(
                r["txid"].as_str().ok_or(ROW)?,
                r["first"].as_u64().ok_or(ROW)?,
                count,
            )?;
            if let Some(tx) = r.get("stop_txid") {
                range(
                    tx.as_str().ok_or(ROW)?,
                    r["stop_first"].as_u64().ok_or(ROW)?,
                    count,
                )?;
            }
        }
    }
    Ok(totals)
}
