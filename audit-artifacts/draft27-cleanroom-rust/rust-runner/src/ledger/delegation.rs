//! SPEC-06 §3 whole-parent budget accounting and row/stop/linkage disjointness.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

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
    budget_with_profile(delegate, ceilings, &Value::Null)
}

pub(crate) fn budget_with_profile(
    d: &Value,
    ceilings: &[Value],
    cfg: &Value,
) -> Result<Table, String> {
    let mut pools = Table::new();
    for q in elements(&d["pools"])? {
        let (k, n) = quota(q)?;
        if pools.insert(k, n).is_some() {
            return Err("WIRE_CONSTRAINT".into());
        }
    }
    let bounds = ceilings.iter().map(quotas).collect::<Result<Vec<_>, _>>()?;
    let mut totals = Table::new();
    let mut classes = BTreeMap::<(Table, Vec<usize>), u64>::new();
    for group in elements(&d["groups"])? {
        let rows = elements(&group["ranges"])?
            .iter()
            .try_fold(0u64, |acc, range| {
                acc.checked_add(range["count"].as_u64().ok_or(ROW)?)
                    .ok_or(WIDER)
            })?;
        for template in elements(&group["template"]["capabilities"])? {
            let qmap = quotas(template)?;
            let cost = scaled(&qmap, rows)?;
            for (q, amount) in &cost {
                let total = totals.entry(q.clone()).or_default();
                *total = total.checked_add(*amount).ok_or(WIDER)?;
                if *total > *pools.get(q).ok_or(WIDER)? {
                    return Err(WIDER.into());
                }
            }
            let cands: Vec<_> = ceilings
                .iter()
                .enumerate()
                .filter(|(j, parent)| {
                    crate::services::cap_narrows(template, parent, cfg) && fits(&cost, &bounds[*j])
                })
                .map(|(j, _)| j)
                .collect();
            if cands.is_empty() {
                return Err(WIDER.into());
            }
            let count = classes.entry((qmap, cands)).or_default();
            *count = count.checked_add(rows).ok_or(WIDER)?;
        }
    }
    if pools.keys().any(|q| !totals.contains_key(q)) {
        return Err(WIDER.into());
    }

    let mut remaining = bounds.clone();
    let mut matched = vec![false; bounds.len()];
    let mut ambiguous = Vec::new();
    for ((qmap, cands), rows) in classes {
        let cost = scaled(&qmap, rows)?;
        if cands.len() == 1 {
            bind(&cost, &mut remaining[cands[0]])?;
            matched[cands[0]] = true;
        } else {
            ambiguous.push(Class {
                qmap,
                rows,
                cost,
                cands,
            });
        }
    }
    // Each propagation round evaluates all candidates against one snapshot.
    loop {
        for class in &mut ambiguous {
            class.cands.retain(|&j| fits(&class.cost, &remaining[j]));
            if class.cands.is_empty() {
                return Err(WIDER.into());
            }
        }
        let (forced, rest): (Vec<_>, Vec<_>) =
            ambiguous.into_iter().partition(|c| c.cands.len() == 1);
        ambiguous = rest;
        if forced.is_empty() {
            break;
        }
        for class in forced {
            let j = class.cands[0];
            bind(&class.cost, &mut remaining[j])?;
            matched[j] = true;
        }
    }
    if ambiguous.len() > 8 {
        return Err(WIDER.into());
    }
    ambiguous.sort_by(|a, b| {
        (a.cands.len(), &a.cands, &a.qmap, a.rows).cmp(&(b.cands.len(), &b.cands, &b.qmap, b.rows))
    });
    if !assign(
        &ambiguous,
        &bounds,
        &remaining,
        &matched,
        &pools,
        &mut BTreeSet::new(),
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
struct Class {
    qmap: Table,
    rows: u64,
    cost: Table,
    cands: Vec<usize>,
}
fn scaled(qmap: &Table, rows: u64) -> Result<Table, String> {
    qmap.iter()
        .map(|(q, amount)| Ok((q.clone(), amount.checked_mul(rows).ok_or(WIDER)?)))
        .collect()
}
fn fits(cost: &Table, remaining: &Table) -> bool {
    remaining
        .iter()
        .all(|(q, limit)| cost.get(q).is_some_and(|amount| amount <= limit))
}
fn bind(cost: &Table, remaining: &mut Table) -> Result<(), String> {
    for (q, limit) in remaining {
        *limit = limit.checked_sub(*cost.get(q).ok_or(WIDER)?).ok_or(WIDER)?;
    }
    Ok(())
}
fn within_matched_bounds(bounds: &[Table], matched: &[bool], pools: &Table) -> bool {
    pools.iter().all(|(q, pool_max)| {
        let parents = bounds
            .iter()
            .zip(matched)
            .filter(|(_, used)| **used)
            .map(|(limits, _)| limits);
        let mut exact = None::<u64>;
        let mut axis = false;
        let mut covered_axis = false;
        for limits in parents {
            let mut windows = limits.iter().filter(|(k, _)| k[..3] == q[..3]).peekable();
            if windows.peek().is_none() {
                continue;
            }
            axis = true;
            if let Some(max) = limits.get(q) {
                if !windows.all(|(k, _)| pools.contains_key(k)) {
                    return false;
                }
                exact = Some(exact.unwrap_or(0).max(*max));
            } else if windows.all(|(k, limit)| pools.get(k).is_some_and(|n| n <= limit)) {
                covered_axis = true;
            }
        }
        exact.map_or(!axis || covered_axis, |max| *pool_max <= max)
    })
}

// Equal residual capacities are interchangeable only if original capacities,
// matched status, and eligibility in *every remaining class* also agree.
type Bucket = (Table, Table, bool, u8);
type Memo = BTreeSet<(usize, Vec<Bucket>)>;
fn assign(
    classes: &[Class],
    bounds: &[Table],
    rem: &[Table],
    matched: &[bool],
    pools: &Table,
    memo: &mut Memo,
) -> bool {
    let Some((next, tail)) = classes.split_first() else {
        return within_matched_bounds(bounds, matched, pools);
    };
    let buckets: Vec<_> = (0..rem.len())
        .map(|j| {
            let mask = classes.iter().enumerate().fold(0, |mask, (n, c)| {
                mask | (u8::from(c.cands.binary_search(&j).is_ok()) << n)
            });
            (bounds[j].clone(), rem[j].clone(), matched[j], mask)
        })
        .collect();
    let mut canonical = buckets.clone();
    canonical.sort();
    if !memo.insert((classes.len(), canonical)) {
        return false;
    }
    let mut tried = BTreeSet::new();
    for &j in &next.cands {
        if !tried.insert(&buckets[j]) || !fits(&next.cost, &rem[j]) {
            continue;
        }
        let mut rem = rem.to_vec();
        let mut matched = matched.to_vec();
        if bind(&next.cost, &mut rem[j]).is_err() {
            continue;
        }
        matched[j] = true;
        if assign(tail, bounds, &rem, &matched, pools, memo) {
            return true;
        }
    }
    false
}

pub fn allocations(parent: &Value) -> Result<Table, String> {
    allocations_with_profile(parent, &Value::Null)
}

pub(crate) fn allocations_with_profile<'a>(
    parent: &'a Value,
    cfg: &Value,
) -> Result<Table, String> {
    let d = &parent["delegate"];
    let totals = budget_with_profile(d, elements(&parent["capabilities"])?, cfg)?;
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
        assert!(budget(&d, &[cap.clone()]).is_ok());
        cap["quotas"] = json!([quota("10")]);
        assert!(budget(&d, &[cap.clone()]).is_ok());
        cap["quotas"] = json!([quota("9")]);
        assert_eq!(budget(&d, &[cap]).unwrap_err(), WIDER);
    }
}
