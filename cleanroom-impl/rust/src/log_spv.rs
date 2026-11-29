//! Namecoin Tier-2 page proofs, with headers and BIP-143 witnesses verified locally.
use crate::{
    ledger::{
        compile, decode_frame, parse_name,
        pow::{
            compact, compact_size, compact_target, dsha, pow_limit, take, u32le, verify_envelope,
        },
    },
    wire,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use num_bigint::BigUint;
use serde_json::{Value as V, json};
use sha2::Digest;
use std::{collections::BTreeMap, path::Path};
const BAD: &str = "TICKET_PROOF_INVALID";
type H = [u8; 32];
fn text(v: &V) -> Result<&str> {
    v.as_str().context(BAD)
}
fn arr(v: &V) -> Result<&Vec<V>> {
    v.as_array().context(BAD)
}
fn n(v: &V) -> Result<u64> {
    v.as_u64().context(BAD)
}
fn b(v: &V) -> Result<Vec<u8>> {
    Ok(hex::decode(text(v)?)?)
}
fn disp(mut h: H) -> String {
    h.reverse();
    hex::encode(h)
}
fn h160(b: &[u8]) -> Vec<u8> {
    ripemd::Ripemd160::digest(sha2::Sha256::digest(b)).to_vec()
}
fn vsize(n: usize) -> Vec<u8> {
    if n < 253 {
        vec![n as u8]
    } else if n <= 65535 {
        [&[253][..], &(n as u16).to_le_bytes()].concat()
    } else {
        [&[254][..], &(n as u32).to_le_bytes()].concat()
    }
}
fn sized(b: &[u8]) -> Vec<u8> {
    [vsize(b.len()), b.to_vec()].concat()
}
#[derive(Default)]
struct In {
    out: Vec<u8>,
    sig: Vec<u8>,
    seq: Vec<u8>,
    wit: Vec<Vec<u8>>,
}
struct Out {
    amt: Vec<u8>,
    spk: Vec<u8>,
}
impl Out {
    fn raw(&self) -> Vec<u8> {
        [self.amt.clone(), sized(&self.spk)].concat()
    }
}
struct Tx {
    ins: Vec<In>,
    outs: Vec<Out>,
    ver: Vec<u8>,
    lock: Vec<u8>,
    wid: H,
    id: H,
    seg: bool,
    stripped: usize,
}
fn parse(raw: &[u8]) -> Result<Tx> {
    let mut s = raw;
    let ver = take(&mut s, 4)?.to_vec();
    let seg = s.starts_with(&[0, 1]);
    if seg {
        take(&mut s, 2)?;
    }
    let begin = s;
    let mut ins = vec![];
    for _ in 0..compact_size(&mut s)? {
        let out = take(&mut s, 36)?.to_vec();
        let sz = compact_size(&mut s)?;
        let sig = take(&mut s, sz)?.to_vec();
        let seq = take(&mut s, 4)?.to_vec();
        ins.push(In {
            out,
            sig,
            seq,
            ..Default::default()
        })
    }
    let mut outs = vec![];
    for _ in 0..compact_size(&mut s)? {
        let amt = take(&mut s, 8)?.to_vec();
        let sz = compact_size(&mut s)?;
        outs.push(Out {
            amt,
            spk: take(&mut s, sz)?.to_vec(),
        });
    }
    let core = &begin[..begin.len() - s.len()];
    if seg {
        for i in &mut ins {
            for _ in 0..compact_size(&mut s)? {
                let k = compact_size(&mut s)?;
                i.wit.push(take(&mut s, k)?.to_vec())
            }
        }
    }
    let lock = take(&mut s, 4)?.to_vec();
    ensure!(s.is_empty(), BAD);
    let stripped = [ver.as_slice(), core, lock.as_slice()].concat();
    Ok(Tx {
        ins,
        outs,
        ver,
        lock,
        wid: dsha(raw),
        id: dsha(&stripped),
        seg,
        stripped: stripped.len(),
    })
}
fn bip143(tx: &Tx, i: usize, code: &[u8], amount: &[u8], typ: u8) -> H {
    let mode = typ & 31;
    let acp = typ & 128 != 0;
    let prev = if acp {
        [0; 32]
    } else {
        dsha(
            &tx.ins
                .iter()
                .flat_map(|x| x.out.iter().copied())
                .collect::<Vec<_>>(),
        )
    };
    let seq = if acp || matches!(mode, 2 | 3) {
        [0; 32]
    } else {
        dsha(
            &tx.ins
                .iter()
                .flat_map(|x| x.seq.iter().copied())
                .collect::<Vec<_>>(),
        )
    };
    let out = match mode {
        2 => [0; 32],
        3 => tx.outs.get(i).map(|o| dsha(&o.raw())).unwrap_or([0; 32]),
        _ => dsha(&tx.outs.iter().flat_map(Out::raw).collect::<Vec<_>>()),
    };
    dsha(
        &[
            tx.ver.as_slice(),
            &prev,
            &seq,
            &tx.ins[i].out,
            &sized(code),
            amount,
            &tx.ins[i].seq,
            &out,
            &tx.lock,
            &(typ as u32).to_le_bytes(),
        ]
        .concat(),
    )
}
fn verify_sig(tx: &Tx, idx: usize, code: &[u8], amt: &[u8], sig: &[u8], pk: &[u8]) -> Result<bool> {
    let (&typ, der) = sig.split_last().context(BAD)?;
    let s = Signature::from_der(der)?;
    ensure!(s.to_der().as_bytes() == der, BAD);
    let s = s.normalize_s().unwrap_or(s);
    Ok(VerifyingKey::from_sec1_bytes(pk)?
        .verify_prehash(&bip143(tx, idx, code, amt, typ), &s)
        .is_ok())
}
fn branch_order(h: H, proof: &V, mut idx: u64, display_order: bool) -> Result<H> {
    let mut h = h;
    for item in arr(proof)? {
        let mut peer = b(item)?;
        ensure!(peer.len() == 32, BAD);
        if display_order {
            peer.reverse();
        }
        h = if idx & 1 != 0 {
            ensure!(&h[..] != peer, BAD);
            dsha(&[&peer[..], &h].concat())
        } else {
            dsha(&[&h[..], &peer].concat())
        };
        idx >>= 1;
    }
    ensure!(idx == 0, BAD);
    Ok(h)
}
fn spend(tx: &Tx, idx: usize, prev: &Out, spk: &[u8]) -> Result<(V, bool)> {
    let w = &tx.ins[idx].wit;
    ensure!(tx.ins[idx].sig.is_empty(), BAD);
    match spk {
        [0, 20, ..] if spk.len() == 22 => {
            ensure!(w.len() == 2 && h160(&w[1]) == spk[2..], BAD);
            let code = [&[0x76, 0xa9, 20][..], &spk[2..], &[0x88, 0xac]].concat();
            ensure!(verify_sig(tx, idx, &code, &prev.amt, &w[0], &w[1])?, BAD);
            let policy = json!({"kind":"key","pk":hex::encode(&w[1])});
            ensure!(compile(&policy)?.0 == spk, BAD);
            Ok((policy, w[0].last() == Some(&1)))
        }
        [0, 32, ..] if spk.len() == 34 => {
            ensure!(w.len() >= 3 && w[0].is_empty(), BAD);
            let scr = w.last().context(BAD)?;
            let (&m, s) = scr.split_first().context(BAD)?;
            ensure!(
                (0x51..=0x5f).contains(&m)
                    && w.len() == (m - 0x50) as usize + 2
                    && s.len() >= 36
                    && s[s.len() - 1] == 0xae,
                BAD
            );
            let pkops = &s[..s.len() - 2];
            ensure!(
                pkops.len() % 34 == 0
                    && pkops.len() / 34 <= 15
                    && s[s.len() - 2] == 0x50 + (pkops.len() / 34) as u8,
                BAD
            );
            let mut keys = vec![];
            for push in pkops.chunks_exact(34) {
                ensure!(push[0] == 33, BAD);
                keys.push(push[1..].to_vec())
            }
            let policy = json!({"kind":"multisig","m":m-0x50,"pks":keys.iter().map(hex::encode).collect::<Vec<_>>()});
            let (out, ws) = compile(&policy)?;
            ensure!(out == spk && ws == *scr, BAD);
            let mut pos = 0usize;
            let mut all = true;
            for sig in &w[1..w.len() - 1] {
                let mut ok = false;
                while pos < keys.len() {
                    let pk = &keys[pos];
                    pos += 1;
                    if verify_sig(tx, idx, scr, &prev.amt, sig, pk)? {
                        ok = true;
                        break;
                    }
                }
                ensure!(ok, BAD);
                all &= sig.last() == Some(&1)
            }
            Ok((policy, all))
        }
        _ => bail!(BAD),
    }
}
struct VerifiedUpdate {
    txid: String,
    vout: usize,
    spend_txid: String,
    spend_vout: u32,
    pre_spk: Vec<u8>,
    post_spk: Vec<u8>,
    signer: V,
    all: bool,
    first: bool,
    value: String,
    frames: Vec<(Vec<u8>, Vec<u8>)>,
}
fn is_name(s: &[u8]) -> bool {
    matches!(s.first(), Some(0x51..=0x53))
        && !(s.len() >= 4 && (2..=40).contains(&s[1]) && s.len() == 2 + s[1] as usize)
}
fn update(v: &V, hdr: &[u8], name: &V, display_order: bool) -> Result<VerifiedUpdate> {
    let branch = |h: H, p: &V, n: u64| branch_order(h, p, n, display_order);
    let raw = b(&v["tx_hex"])?;
    let tx = parse(&raw)?;
    let cb = parse(&b(&v["coinbase_tx_hex"])?)?;
    let prev = parse(&b(&v["prevout_tx_hex"])?)?;
    ensure!(
        tx.seg
            && tx.ver == 0x7100u32.to_le_bytes()
            && raw.len() != 64
            && [tx.stripped, cb.stripped, prev.stripped]
                .iter()
                .all(|n| *n != 64),
        BAD
    );
    let idx = n(&v["tx_index"])?;
    let cb_in = cb.ins.first().context(BAD)?;
    ensure!(
        cb.ins.len() == 1
            && cb_in.out[..32] == [0; 32]
            && cb_in.out[32..] == [255; 4]
            && cb_in.wit.len() == 1
            && cb_in.wit[0].len() == 32,
        BAD
    );
    let depth = arr(&v["coinbase_merkle_branch"])?.len();
    ensure!(
        (1..=32).contains(&depth)
            && idx >= 1
            && ["txid_branch", "wtxid_branch", "wtxid_coinbase_branch"]
                .iter()
                .all(|k| v[k].as_array().is_some_and(|x| x.len() == depth)),
        BAD
    );
    ensure!(
        branch(cb.id, &v["coinbase_merkle_branch"], 0)? == hdr[36..68]
            && branch(tx.id, &v["txid_branch"], idx)? == hdr[36..68],
        BAD
    );
    let root = branch(tx.wid, &v["wtxid_branch"], idx)?;
    ensure!(
        root == branch([0; 32], &v["wtxid_coinbase_branch"], 0)?,
        BAD
    );
    let commit = cb
        .outs
        .iter()
        .rev()
        .find(|x| x.spk.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]) && x.spk.len() >= 38)
        .context(BAD)?;
    ensure!(
        commit.spk[6..38] == dsha(&[&root[..], &cb_in.wit[0]].concat()),
        BAD
    );
    let mut ni = tx.outs.iter().enumerate().filter(|(_, x)| is_name(&x.spk));
    let (vout, out) = ni.next().context(BAD)?;
    ensure!(ni.next().is_none(), BAD);
    let parsed = parse_name(&out.spk)?;
    ensure!(parsed["name"] == *name, BAD);
    let first = parsed["op"] == "NAME_FIRSTUPDATE";
    ensure!(first || parsed["op"] == "NAME_UPDATE", BAD);
    let mut inputs = tx.ins.iter().enumerate().filter(|(_, x)| {
        x.out[..32] == prev.id
            && u32le(&x.out[32..])
                .ok()
                .and_then(|n| prev.outs.get(n as usize))
                .is_some_and(|out| is_name(&out.spk))
    });
    let (j, prev_in) = inputs.next().context(BAD)?;
    ensure!(inputs.next().is_none(), BAD);
    let spend_vout = u32le(&prev_in.out[32..])?;
    let prevout = &prev.outs[spend_vout as usize];
    let pp = parse_name(&prevout.spk)?;
    if first {
        ensure!(
            pp["op"] == "NAME_NEW"
                && h160(&[b(&parsed["rand"])?, text(name)?.as_bytes().to_vec()].concat())
                    == b(&pp["hash20"])?,
            BAD
        )
    } else {
        ensure!(
            matches!(pp["op"].as_str(), Some("NAME_FIRSTUPDATE" | "NAME_UPDATE"))
                && pp["name"] == *name,
            BAD
        )
    }
    let pre_spk = b(&pp["trailing_script_pubkey"])?;
    let (signer, all) = spend(&tx, j, prevout, &pre_spk)?;
    let frames = tx
        .outs
        .iter()
        .filter(|x| x.spk.get(2..6) == Some(b"SLNK"))
        .map(|x| (x.spk.clone(), x.amt.clone()))
        .collect();
    Ok(VerifiedUpdate {
        txid: disp(tx.id),
        vout,
        spend_txid: disp(prev.id),
        spend_vout,
        pre_spk,
        post_spk: b(&parsed["trailing_script_pubkey"])?,
        signer,
        all,
        first,
        value: text(&parsed["value"])?.into(),
        frames,
    })
}
fn strerr<T>(r: std::result::Result<T, String>) -> Result<T> {
    r.map_err(|s| anyhow!(s))
}
fn page_headers(root: &Path, i: &V, cfg: &V) -> Result<(BTreeMap<u64, Vec<u8>>, V)> {
    let p = &i["page"];
    let reg = p["network"] == "regtest";
    let tc = i.get("trusted_checkpoint");
    let now = i["current_time"].as_u64();
    let min_work = n(&cfg["minimum_chainwork"])?;
    let hs = arr(&p["headers"])?;
    let first = n(&hs.first().context(BAD)?["height"])?;
    if !reg {
        ensure!(
            now.is_some() && (tc.is_some() || (first == 0 && min_work > 0)),
            BAD
        )
    }
    if let Some(tc) = tc {
        ensure!(
            strerr(wire::schema_valid(
                root,
                "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint",
                tc
            ))?,
            BAD
        )
    }
    let mut work = BigUint::default();
    let mut map = BTreeMap::new();
    let mut last_hash = String::new();
    let mut timeline: Vec<u64> = vec![];
    let mut prev_bits = 0;
    let mut epoch = 0;
    let mut prev_time = 0;
    let mut cp = V::Null;
    for (j, h) in hs.iter().enumerate() {
        let height = n(&h["height"])?;
        ensure!(height == first + j as u64, BAD);
        let header = b(&h["header_hex"])?;
        ensure!(header.len() == 80, BAD);
        let id = disp(dsha(&header));
        let time = u32le(&header[68..72])? as u64;
        let bits = u32le(&header[72..76])?;
        let target = compact_target(bits)?;
        ensure!(target <= pow_limit(reg), BAD);
        if let Some(now) = now {
            ensure!(time <= now.saturating_add(7200), BAD)
        }
        if height == 0 {
            ensure!(id == cfg["pinned_genesis"], BAD)
        } else {
            let mut hv = h.clone();
            hv["network"] = p["network"].clone();
            verify_envelope(&hv)?
        }
        if j == 0 {
            epoch = tc
                .map(|c| n(&c["epoch_start_time"]))
                .transpose()?
                .unwrap_or(time);
            if let Some(tc) = tc {
                ensure!(
                    tc["height"] == height
                        && tc["block_hash"] == id
                        && tc["nbits_hex"] == format!("{bits:08x}"),
                    BAD
                );
                if let Some(t) = tc.get("recent_11_times") {
                    timeline = arr(t)?.iter().map(n).collect::<Result<_>>()?;
                    ensure!(timeline.pop() == Some(time), BAD)
                }
            }
        } else {
            ensure!(disp(header[4..36].try_into()?) == last_hash, BAD);
            let next_bits = if !reg && height % 2016 == 0 {
                let span = (prev_time as i128 - epoch as i128).clamp(302400, 4838400) as u64;
                let next = (compact_target(prev_bits)? * span / 1209600u32).min(pow_limit(false));
                compact(&next)
            } else {
                prev_bits
            };
            ensure!(bits == next_bits, BAD);
            if height % 2016 == 0 {
                epoch = if !reg && height + 2016 - 1 >= 19200 {
                    prev_time
                } else {
                    time
                }
            }
            if timeline.len() == 11 {
                let mut sorted = timeline.clone();
                sorted.sort_unstable();
                ensure!(time > sorted[5], BAD)
            }
        }
        work += (BigUint::from(1u8) << 256usize) / (&target + 1u8);
        timeline.push(time);
        if timeline.len() > 11 {
            timeline.remove(0);
        }
        cp = json!({"height":height,"block_hash":id,"epoch_start_time":epoch,"nbits_hex":format!("{bits:08x}"),"recent_11_times":timeline});
        last_hash = id;
        prev_time = time;
        prev_bits = bits;
        map.insert(height, header);
    }
    ensure!(work >= BigUint::from(min_work), BAD);
    if let Some(cp_on_wire) = p.get("next_header_checkpoint") {
        let mut check = cp.clone();
        if cp_on_wire.get("recent_11_times").is_none() {
            check.as_object_mut().unwrap().remove("recent_11_times");
        }
        ensure!(&check == cp_on_wire, BAD)
    }
    Ok((map, cp))
}
fn compare_roles(val: &V, policy: &V) -> Result<()> {
    let mut keys = std::collections::BTreeSet::new();
    for key in policy
        .get("pk")
        .into_iter()
        .chain(policy["pks"].as_array().into_iter().flatten())
    {
        let p = text(key)?;
        ensure!(keys.insert(p.get(2..).context(BAD)?.to_owned()), BAD)
    }
    let mut pins = std::collections::BTreeSet::new();
    for role in ["grant", "notary", "release", "cred"] {
        if let Some(pk) = val["link"].get(role) {
            if let Some(s) = pk.as_str() {
                ensure!(keys.insert(s.into()), BAD)
            } else {
                ensure!(pins.insert(text(&pk["p"])?.to_owned()), BAD)
            }
        }
    }
    if let Some(nostr) = val.get("nostr") {
        if let Some(s) = nostr.as_str().or_else(|| nostr["names"]["_"].as_str()) {
            ensure!(keys.insert(s.into()), BAD)
        }
    }
    for k in keys {
        let pin = hex::encode(sha2::Sha256::digest(wire::canonical(
            &json!({"m":1,"pks":[k]}),
        )));
        ensure!(!pins.contains(&pin), BAD)
    }
    Ok(())
}
fn verify_page(root: &Path, i: &V, cfg: &V, display_order: bool) -> Result<V> {
    let p = &i["page"];
    ensure!(
        cfg["enabled_modules"]
            .as_array()
            .is_some_and(|a| a.contains(&json!("artifact-notarization"))),
        "ACTION_UNSUPPORTED"
    );
    strerr(wire::verify(root, &wire::canonical(p), cfg))?;
    ensure!(
        matches!(p["network"].as_str(), Some("main" | "regtest"))
            && p["network"] == cfg["pinned_network"]
            && p["genesis"] == cfg["pinned_genesis"],
        "CHAIN_MISMATCH"
    );
    let expected = &i["expected_owner_policy"];
    for policy in [
        Some(expected),
        p.get("cursor_owner_policy"),
        p.get("final_owner_policy"),
        p["next_cursor"].get("owner_policy"),
    ]
    .into_iter()
    .flatten()
    {
        ensure!(
            matches!(policy["kind"].as_str(), Some("key" | "multisig")),
            "CHAIN_SCRIPT_UNSUPPORTED"
        );
        compile(policy)?;
    }
    ensure!(
        p.get("cursor_owner_policy").is_none_or(|q| q == expected),
        BAD
    );
    let (map, checkpoint) = page_headers(root, i, cfg)?;
    let mut policy = expected.clone();
    let mut last_spk = compile(expected)?.0;
    let mut last_height = p["cursor_height"].as_u64();
    let mut prev_hash = V::Null;
    let mut prev_index = 0;
    let has_cursor = p.get("cursor_txid").is_some();
    let mut outpoint = if has_cursor {
        json!({"txid":p["cursor_txid"],"vout":p["cursor_vout"]})
    } else {
        p["registration"].clone()
    };
    let mut authored = vec![];
    let updates = arr(&p["updates"])?;
    let limit = n(&p["limit"])?;
    ensure!(updates.len() as u64 <= limit, BAD);
    let expiry = if p["network"] == "regtest" { 30 } else { 36000 };
    for (ix, v) in updates.iter().enumerate() {
        let height = n(&v["block_height"])?;
        let hdr = map.get(&height).context(BAD)?;
        ensure!(
            *hdr == b(&v["block_header_hex"])? && disp(dsha(hdr)) == v["block_hash"],
            BAD
        );
        let index = n(&v["tx_index"])?;
        if let Some(prev) = last_height {
            ensure!(height >= prev && height < prev + expiry, BAD);
            if ix != 0 && prev == height {
                ensure!(prev_hash == v["block_hash"] && index > prev_index, BAD)
            }
        }
        let u = update(v, hdr, &p["name"], display_order)?;
        let current = json!({"txid":u.txid,"vout":u.vout});
        if u.first {
            ensure!(
                !has_cursor && ix == 0 && outpoint == current && u.post_spk == last_spk,
                BAD
            )
        } else {
            ensure!(
                outpoint == json!({"txid":u.spend_txid,"vout":u.spend_vout})
                    && u.pre_spk == last_spk,
                BAD
            )
        }
        let same = u.pre_spk == u.post_spk;
        let writer = same && u.all;
        authored.push(writer);
        if same {
            policy = u.signer.clone()
        } else if !u.first {
            policy = V::Null
        }
        ensure!(u.value.len() <= 520, BAD);
        let val = strerr(wire::parse(u.value.as_bytes())).map_err(|_| anyhow!(BAD))?;
        ensure!(
            wire::canonical(&val) == u.value.as_bytes()
                && strerr(wire::schema_valid(
                    root,
                    "schemas/name-value.schema.json",
                    &val
                ))?,
            BAD
        );
        if writer {
            compare_roles(&val, &policy)?
        }
        // An owner who transfers the output still authorized this transaction's frames.
        let frame_auth = u.all && (!u.first || same);
        if frame_auth {
            ensure!(u.frames.len() <= 1, BAD);
            for (frame, amount) in u.frames {
                ensure!(amount == [0; 8], BAD);
                let decoded = decode_frame(&frame).map_err(|_| anyhow!(BAD))?;
                if decoded["critical_scope"] == "forward_only"
                    || (decoded["action"] == "0x13"
                        && i["allow_unresolved_voluntary_rebind"] != true)
                {
                    bail!("ORIGIN_STATUS_INCOMPLETE")
                }
                if decoded["action"] == "0x0b" {
                    ensure!(n(&decoded["h_c"])? <= height, BAD)
                }
            }
        }
        last_spk = u.post_spk;
        last_height = Some(height);
        prev_hash = v["block_hash"].clone();
        prev_index = index;
        outpoint = current;
    }
    if let Some(h) = last_height {
        ensure!(
            map.keys().next_back().copied().context(BAD)? < h + expiry,
            BAD
        )
    }
    if let Some(next) = p.get("next_cursor") {
        ensure!(
            next["height"].as_u64() == last_height
                && next["txid"] == outpoint["txid"]
                && next["vout"] == outpoint["vout"]
                && compile(&next["owner_policy"])?.0 == last_spk,
            BAD
        );
        policy = next["owner_policy"].clone()
    }
    if let Some(final_policy) = p.get("final_owner_policy") {
        ensure!(compile(final_policy)?.0 == last_spk, BAD);
        policy = final_policy.clone()
    }
    Ok(
        json!({"owner_authored":authored,"next_cursor_owner_policy":policy,"next_header_checkpoint":checkpoint}),
    )
}
pub fn run(
    root: &Path,
    runner: &str,
    i: &V,
    cfg: &V,
) -> Option<std::result::Result<String, String>> {
    if runner != "tier2_name_history" {
        return logs::run(root, runner, i, cfg);
    }
    let classify = |order: bool| {
        verify_page(root, i, cfg, order).map_err(|e| {
            let s = e.to_string();
            match s.as_str() {
                m if m.starts_with("UNVERIFIED:") => s,
                "CHAIN_MISMATCH"
                | "CHAIN_SCRIPT_UNSUPPORTED"
                | "ACTION_UNSUPPORTED"
                | "ORIGIN_STATUS_INCOMPLETE"
                | "WIRE_MEMBER"
                | "WIRE_SIZE" => s,
                _ => BAD.into(),
            }
        })
    };
    let primary = classify(true);
    if i["page"]["updates"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
        && primary != classify(false)
    {
        return Some(Err("UNVERIFIED: SPEC-GAP Ledger 6: transaction Merkle sibling JSON byte order changes the observed verdict".into()));
    }
    Some(primary.and_then(|out| {
        for (f, key) in [
            ("expect_owner_authored", "owner_authored"),
            (
                "expect_next_cursor_owner_policy",
                "next_cursor_owner_policy",
            ),
            ("expect_next_header_checkpoint", "next_header_checkpoint"),
        ] {
            if let Some(expected) = i.get(f) {
                if expected != &out[key] {
                    return Err(format!("ASSERTION {f}: computed {}", out[key]));
                }
            }
        }
        if let Some(want) = i["expect_final_owner_policy_is_none"].as_bool() {
            if want != out["next_cursor_owner_policy"].is_null() {
                return Err("ASSERTION final owner policy".into());
            }
        }
        Ok("ADMIT".into())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    // A two-entry Merkle branch commits to the chosen position; corrupting either
    // supplied sibling bytes or the position changes the root. Odd duplicates fail.
    #[test]
    fn transaction_tree_commits_to_the_branch() {
        let branch = |h: H, p: &V, n: u64| branch_order(h, p, n, true);
        let leaf = dsha(b"left");
        let peer = dsha(b"right");
        let root = dsha(&[leaf, peer].concat());
        let path = json!([disp(peer)]);
        assert_eq!(branch(leaf, &path, 0).unwrap(), root);
        assert_ne!(branch(leaf, &path, 1).unwrap(), root);
        assert_ne!(
            branch(leaf, &json!([disp(dsha(b"changed"))]), 0).unwrap(),
            root
        );
        assert!(branch(leaf, &json!([disp(leaf)]), 1).is_err());
    }
}

#[path = "ledger_logs.rs"]
mod logs;
