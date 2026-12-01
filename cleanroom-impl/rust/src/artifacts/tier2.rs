//! PROFILE-artifact-v1 §§3–3.2. Internal hashes are SHA256d bytes. RPC hex
//! reverses those bytes only at the serialization boundary.
use crate::{identity, ledger, wire};
use serde_json::{json, Value};
mod header;
mod tx;
const BAD: &str = "TICKET_PROOF_INVALID";
type R<T> = Result<T, &'static str>;
fn ensure(b: bool) -> R<()> {
    if b {
        Ok(())
    } else {
        Err(BAD)
    }
}
fn bytes(v: &Value) -> R<Vec<u8>> {
    v.as_str().and_then(wire::unhex).ok_or(BAD)
}
fn num(v: &Value) -> R<u64> {
    v.as_u64()
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or(BAD)
}
fn arr(v: &Value) -> R<&Vec<Value>> {
    v.as_array().ok_or(BAD)
}
fn dhash(b: &[u8]) -> [u8; 32] {
    wire::sha(&wire::sha(b))
}
fn display(mut h: [u8; 32]) -> String {
    h.reverse();
    wire::hex(&h)
}
fn fold(mut hash: [u8; 32], mut index: u64, branch: &Value) -> R<[u8; 32]> {
    let branch = arr(branch)?;
    ensure(branch.len() <= 32 && index < (1u64 << branch.len()))?;
    for v in branch {
        let mut sibling: [u8; 32] = bytes(v)?.try_into().map_err(|_| BAD)?;
        sibling.reverse();
        let mut block = [0; 64];
        let (left, right) = if index & 1 == 1 {
            ensure(hash != sibling)?;
            (sibling, hash)
        } else {
            (hash, sibling)
        };
        block[..32].copy_from_slice(&left);
        block[32..].copy_from_slice(&right);
        hash = dhash(&block);
        index >>= 1;
    }
    Ok(hash)
}
fn script_policy(p: &Value) -> R<Vec<u8>> {
    if !matches!(p["kind"].as_str(), Some("key" | "multisig")) {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    ledger::compile(p).map(|(s, _)| s)
}

fn membership(u: &Value, hdr: &[u8], tx: &tx::Tx) -> R<()> {
    let cb = tx::Tx::from(&bytes(&u["coinbase_tx_hex"])?)?;
    let idx = num(&u["tx_index"])?;
    let depth = arr(&u["coinbase_merkle_branch"])?.len();
    ensure(
        cb.stripped_len != 64
            && cb.vin.len() == 1
            && cb.vin[0].prev == [0; 32]
            && cb.vin[0].vout == u32::MAX,
    )?;
    ensure(
        depth > 0
            && idx > 0
            && ["txid_branch", "wtxid_branch", "wtxid_coinbase_branch"]
                .iter()
                .all(|k| u[*k].as_array().is_some_and(|a| a.len() == depth)),
    )?;
    ensure(
        fold(cb.id, 0, &u["coinbase_merkle_branch"])? == hdr[36..68]
            && fold(tx.id, idx, &u["txid_branch"])? == hdr[36..68],
    )?;
    let wroot = fold(tx.wid, idx, &u["wtxid_branch"])?;
    ensure(wroot == fold([0; 32], 0, &u["wtxid_coinbase_branch"])?)?;
    let reserved = &cb.vin[0].wit;
    ensure(reserved.len() == 1 && reserved[0].len() == 32)?;
    let commitment = cb
        .vout
        .iter()
        .rev()
        .find(|o| {
            o.script.len() >= 38 && o.script.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed])
        })
        .ok_or(BAD)?;
    ensure(dhash(&[wroot.as_slice(), &reserved[0]].concat()) == commitment.script[6..38])
}

struct Step {
    id: String,
    vout: usize,
    prev: String,
    spent: u32,
    first: bool,
    policy: Value,
    out_program: Vec<u8>,
    authored: bool,
}
fn update(i: &Value, u: &Value, hdr: &[u8], expected_spk: &[u8], name: &str) -> R<Step> {
    ensure(u["block_hash"] == display(dhash(hdr)) && bytes(&u["block_header_hex"])? == hdr)?;
    let t = tx::Tx::from(&bytes(&u["tx_hex"])?)?;
    let prev = tx::Tx::from(&bytes(&u["prevout_tx_hex"])?)?;
    ensure(
        t.ver == 0x7100
            && t.segwit
            && t.size != 64
            && t.stripped_len != 64
            && prev.stripped_len != 64,
    )?;
    membership(u, hdr, &t)?;
    let mut outs = t.vout.iter().enumerate().filter_map(|(idx, o)| {
        ledger::parse_name(&o.script)
            .ok()
            .filter(|v| v["name"] == name)
            .map(|v| (idx, v))
    });
    let (vout, n) = outs.next().ok_or(BAD)?;
    ensure(outs.next().is_none())?;
    let out_program = bytes(&n["trailing_script_pubkey"])?;
    let first = n["op"] == "NAME_FIRSTUPDATE";
    let mut spends = t.vin.iter().enumerate().filter_map(|(idx, input)| {
        let out = prev.vout.get(input.vout as usize)?;
        (input.prev == prev.id).then_some(())?;
        let pn = ledger::parse_name(&out.script).ok()?;
        ((first && pn["op"] == "NAME_NEW")
            || (!first
                && pn["name"] == name
                && matches!(pn["op"].as_str(), Some("NAME_UPDATE" | "NAME_FIRSTUPDATE"))))
        .then_some((idx, input.vout, out, pn))
    });
    let (idx, spent, old, pn) = spends.next().ok_or(BAD)?;
    ensure(spends.next().is_none())?;
    let prev_program = bytes(&pn["trailing_script_pubkey"])?;
    if first {
        let mut m = bytes(&n["rand"])?;
        m.extend(name.as_bytes());
        ensure(pn["hash20"] == wire::hex(&tx::hash160(&m)) && out_program == expected_spk)?;
    } else {
        ensure(prev_program == expected_spk)?;
    }
    let (policy, all) = t.authenticate(idx, old, &prev_program).map_err(|_| BAD)?;
    let same = prev_program == out_program;
    let authored = all && same;
    let val = n["value"].as_str().ok_or(BAD)?;
    if authored && !val.is_empty() {
        let obj = identity::name_value(val).map_err(|_| BAD)?;
        identity::disjoint(&obj, &policy, &Value::Null, None).map_err(|_| BAD)?;
    }
    if (first && authored) || (!first && all) {
        let mut frames = t
            .vout
            .iter()
            .filter(|o| o.script.starts_with(b"\x6a\x05SLNK"));
        if let Some(o) = frames.next() {
            ensure(o.value == 0 && frames.next().is_none())?;
            let f = ledger::decode_frame(&o.script)
                .map_err(|_| BAD)?
                .ok_or(BAD)?;
            if f["action"] == "0x0b" {
                ensure(num(&f["h_c"])? <= num(&u["block_height"])?)?
            }
            if same
                && ((f["action"] == "0x13" && i["allow_unresolved_voluntary_rebind"] != true)
                    || f["critical_scope"] == "forward_only")
            {
                return Err("ORIGIN_STATUS_INCOMPLETE");
            }
        }
    }
    Ok(Step {
        id: display(t.id),
        vout,
        prev: display(prev.id),
        spent,
        first,
        policy,
        out_program,
        authored,
    })
}

pub(super) fn verify(i: &Value) -> R<()> {
    let p = &i["page"];
    wire::validate(p, Some("seallink-tier2-name-history/1"), i)?;
    let network = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"]
        .as_str()
        .unwrap_or("000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770");
    if !matches!(network, "main" | "regtest") || p["network"] != network || p["genesis"] != genesis
    {
        return Err("CHAIN_MISMATCH");
    }
    let reg = network == "regtest";
    let expiry = if reg { 30 } else { 36000 };
    let hs = header::check(i, p, reg)?;
    let updates = arr(&p["updates"])?;
    ensure(updates.len() <= num(&p["limit"])? as usize)?;
    let cursor = i.get("expected_cursor").filter(|v| !v.is_null());
    let mut policy = Some(i["expected_owner_policy"].clone());
    script_policy(&i["expected_owner_policy"])?;
    let mut pos = None;
    let mut last_idx = None;
    if let Some(c) = cursor {
        for k in ["txid", "height", "vout"] {
            ensure(c.get(k).is_some() && p[format!("cursor_{k}")] == c[k])?;
        }
        let spk = script_policy(&c["owner_policy"])?;
        if let Some(reveal) = p.get("cursor_owner_policy") {
            ensure(script_policy(reveal)? == spk)?;
        }
        pos = Some((
            c["txid"].as_str().ok_or(BAD)?.to_owned(),
            num(&c["vout"])?,
            num(&c["height"])?,
        ));
        policy = Some(c["owner_policy"].clone());
    } else {
        ensure(
            !updates.is_empty()
                && ![
                    "cursor_height",
                    "cursor_txid",
                    "cursor_vout",
                    "cursor_owner_policy",
                ]
                .iter()
                .any(|k| p.get(k).is_some()),
        )?;
    }
    let mut spk = script_policy(policy.as_ref().ok_or(BAD)?)?;
    let mut authored = Vec::new();
    for u in updates {
        let h = num(&u["block_height"])?;
        let idx = num(&u["tx_index"])?;
        let step = update(
            i,
            u,
            hs.rows.get(&h).ok_or(BAD)?,
            &spk,
            p["name"].as_str().ok_or(BAD)?,
        )?;
        if let Some((id, vout, old_h)) = &pos {
            ensure(
                !step.first
                    && &step.prev == id
                    && u64::from(step.spent) == *vout
                    && h >= *old_h
                    && h < old_h + expiry,
            )?;
            if h == *old_h {
                ensure(last_idx.is_none_or(|v| idx > v))?
            }
        } else {
            ensure(
                step.first
                    && p["registration"]["txid"] == step.id
                    && p["registration"]["vout"] == step.vout as u64,
            )?;
        }
        // Continuity is pinned by the previous output program; a following
        // witness can reveal the preimage of a previously hidden rotated key.
        if step.out_program != spk {
            policy = None
        } else if !step.first {
            policy = Some(step.policy)
        }
        spk = step.out_program;
        authored.push(step.authored);
        last_idx = Some(idx);
        pos = Some((step.id, step.vout as u64, h));
    }
    let (id, vout, h) = pos.ok_or(BAD)?;
    ensure(hs.tip >= h)?;
    if hs.tip >= h + expiry {
        return Err("NAME_EXPIRED");
    }
    let more = p["has_more"].as_bool().ok_or(BAD)?;
    let reveal = if more {
        p["next_cursor"].get("owner_policy")
    } else {
        p.get("final_owner_policy")
    };
    if let Some(reveal) = reveal {
        ensure(script_policy(reveal)? == spk)?;
        policy = Some(reveal.clone())
    }
    let next = if more {
        let next =
            json!({"txid":id,"vout":vout,"height":h,"owner_policy":policy.as_ref().ok_or(BAD)?});
        ensure(p["next_cursor"] == next)?;
        Some(next)
    } else {
        None
    };
    for (key, actual) in [
        ("expect_owner_authored", json!(authored)),
        ("expect_next_cursor", json!(next)),
        ("expect_next_cursor_owner_policy", json!(policy)),
        ("expect_final_owner_policy_is_none", json!(policy.is_none())),
    ] {
        if i.get(key).is_some_and(|expect| *expect != actual) {
            return Err("HARNESS_POSTCONDITION");
        }
    }
    Ok(())
}
