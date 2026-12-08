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
    // Assign whole template capabilities, including their row multiplicity, to
    // mechanically covering parent capabilities. Ambiguous assignments require
    // backtracking: a broad parent can be the sole fit for a later template.
    let bounds = ceilings
        .iter()
        .map(|cap| quotas(cap))
        .collect::<Result<Vec<_>, _>>()?;
    let mut demands = Vec::new();
    let mut totals = Table::new();
    for group in elements(&d["groups"])? {
        let count = elements(&group["ranges"])?
            .iter()
            .try_fold(0u64, |acc, r| {
                acc.checked_add(r["count"].as_u64().ok_or(ROW)?)
                    .ok_or(WIDER)
            })?;
        for template in elements(&group["template"]["capabilities"])? {
            let mut amounts = quotas(template)?;
            for (key, amount) in &mut amounts {
                *amount = amount.checked_mul(count).ok_or(WIDER)?;
                let total = totals.entry(key.clone()).or_insert(0u64);
                *total = total.checked_add(*amount).ok_or(WIDER)?;
                if *total > *pools.get(key).ok_or(WIDER)? {
                    return Err(WIDER.into());
                }
            }
            let candidates: Vec<_> = ceilings
                .iter()
                .enumerate()
                .filter_map(|(index, cap)| {
                    (crate::services::cap_narrows(template, cap)
                        && bounds[index].keys().all(|key| pools.contains_key(key)))
                    .then_some(index)
                })
                .collect();
            if candidates.is_empty() {
                return Err(WIDER.into());
            }
            demands.push((amounts, candidates));
        }
    }
    demands.sort_by_key(|(_, candidates)| candidates.len());
    if !assign(
        &demands,
        &bounds,
        &mut bounds.clone(),
        &mut vec![0; ceilings.len()],
        &pools,
        &totals,
    ) {
        return Err(WIDER.into());
    }
    Ok(totals)
}

fn quotas(cap: &Value) -> Result<Table, String> {
    let mut table = Table::new();
    for q in cap["quotas"].as_array().into_iter().flatten() {
        let (key, amount) = quota(q)?;
        if table.insert(key, amount).is_some() {
            return Err("WIRE_CONSTRAINT".into());
        }
    }
    Ok(table)
}

fn assign(
    demands: &[(Table, Vec<usize>)],
    bounds: &[Table],
    remaining: &mut [Table],
    matched: &mut [usize],
    pools: &Table,
    totals: &Table,
) -> bool {
    let Some(((amounts, candidates), tail)) = demands.split_first() else {
        return pools.iter().all(|(key, max)| {
            let orphan = !totals.contains_key(key);
            let covering = bounds
                .iter()
                .zip(matched.iter())
                .filter(|(_, count)| orphan || **count > 0)
                .filter_map(|(caps, _)| caps.get(key));
            let mut sum = None;
            for limit in covering {
                sum = Some(sum.unwrap_or(0u128) + u128::from(*limit));
            }
            sum.is_some_and(|bound| u128::from(*max) <= bound)
        });
    };
    for &index in candidates {
        if remaining[index]
            .iter()
            .any(|(key, available)| amounts.get(key).is_none_or(|n| n > available))
        {
            continue;
        }
        for (key, available) in &mut remaining[index] {
            *available -= amounts[key];
        }
        matched[index] += 1;
        if assign(tail, bounds, remaining, matched, pools, totals) {
            return true;
        }
        matched[index] -= 1;
        for (key, available) in &mut remaining[index] {
            *available += amounts[key];
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allocated_pool_requires_enough_matching_parent_capacity() {
        let quota = |max: &str| json!({"kind":"seallink/count","resource":"mail/read","unit":"calls","window":"term","max":max});
        let mut cap = json!({"action":"mail/read","target":"mailbox:id/alice:work"});
        let mut template = cap.clone();
        template["quotas"] = json!([quota("5")]);
        let d = json!({"pools":[quota("10")], "groups":[{"ranges":[{"count":2}], "template":{"capabilities":[template]}}]});
        assert_eq!(budget(&d, &[cap.clone()]).unwrap_err(), WIDER);
        cap["quotas"] = json!([quota("10")]);
        assert!(budget(&d, &[cap.clone()]).is_ok());
        cap["quotas"] = json!([quota("9")]);
        assert_eq!(budget(&d, &[cap]).unwrap_err(), WIDER);
    }
}
