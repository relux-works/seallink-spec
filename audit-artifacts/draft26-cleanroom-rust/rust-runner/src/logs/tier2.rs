//! Stateless proof replay. The owner cursor belongs to the caller, never to the page.
use super::headers::{self, display, fold, hash};
use bitcoin::{
    consensus::deserialize,
    hashes::{hash160, Hash},
    secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1},
    sighash::{EcdsaSighashType, SighashCache},
    Script, Transaction,
};
use serde_json::{json, Value};
pub(super) const INVALID: &str = "TICKET_PROOF_INVALID";
pub(super) type Proof<T> = Result<T, &'static str>;
pub(super) fn require(ok: bool) -> Proof<()> {
    if ok {
        Ok(())
    } else {
        Err(INVALID)
    }
}
pub(super) fn uint(v: &Value) -> Proof<u64> {
    v.as_u64().ok_or(INVALID)
}
pub(super) fn bytes(v: &Value) -> Proof<Vec<u8>> {
    hex::decode(v.as_str().ok_or(INVALID)?).map_err(|_| INVALID)
}
pub(super) fn array(v: &Value) -> Proof<&[Value]> {
    v.as_array().map(Vec::as_slice).ok_or(INVALID)
}
fn tx(v: &Value) -> Proof<Transaction> {
    deserialize(&bytes(v)?).map_err(|_| INVALID)
}
fn cursor_script(v: &Value) -> Proof<Vec<u8>> {
    if v["kind"] == "unknown_unspent_spk" {
        let raw = bytes(&v["spk_hex"])?;
        let script = Script::from_bytes(&raw);
        require(script.is_p2wpkh() || script.is_p2wsh())?;
        return Ok(raw);
    }
    if v["kind"] == "branch" {
        return Err("CHAIN_SCRIPT_UNSUPPORTED");
    }
    crate::ledger::compile(v).map(|p| p.0).map_err(|_| INVALID)
}
fn multisig(raw: &[u8]) -> Proof<Value> {
    require(raw.len() >= 37 && raw[raw.len() - 1] == 0xae)?;
    let n = usize::from(raw[raw.len() - 2].checked_sub(0x50).ok_or(INVALID)?);
    let m = raw[0].checked_sub(0x50).ok_or(INVALID)?;
    require(n <= 15 && m > 0 && usize::from(m) <= n && raw.len() == 34 * n + 3)?;
    let mut keys = Vec::new();
    for push in raw[1..raw.len() - 2].chunks_exact(34) {
        require(push[0] == 33)?;
        keys.push(hex::encode(&push[1..]));
    }
    let pol = json!({"kind":"multisig","m":m,"pks":keys});
    require(crate::ledger::compile(&pol).map_err(|_| INVALID)?.1 == raw)?;
    Ok(pol)
}
fn witness_policy(input: &bitcoin::TxIn, tail: &[u8]) -> Proof<Value> {
    let w = input.witness.last().ok_or(INVALID)?;
    let pol = if Script::from_bytes(tail).is_p2wpkh() {
        require(w.len() == 33 && input.witness.len() == 2)?;
        json!({"kind":"key","pk":hex::encode(w)})
    } else {
        require(Script::from_bytes(tail).is_p2wsh())?;
        multisig(w)?
    };
    require(cursor_script(&pol)? == tail)?;
    Ok(pol)
}
fn witness(
    tx: &Transaction,
    vin: usize,
    prev: &bitcoin::TxOut,
    tail: &[u8],
    pol: &Value,
) -> Proof<bool> {
    let input = &tx.input[vin];
    require(input.script_sig.is_empty())?;
    let stack: Vec<_> = input.witness.iter().collect();
    let script = Script::from_bytes(tail);
    let is_key = pol["kind"] == "key";
    let (keys, sigs) = if is_key {
        require(stack.len() == 2)?;
        (vec![&pol["pk"]], &stack[..1])
    } else {
        let count = uint(&pol["m"])? as usize;
        require(stack.len() == count + 2 && stack[0].is_empty())?;
        (array(&pol["pks"])?.iter().collect(), &stack[1..count + 1])
    };
    let mut key_iter = keys.into_iter();
    let secp = Secp256k1::verification_only();
    let mut all = true;
    for item in sigs {
        let (flag, der) = item.split_last().ok_or(INVALID)?;
        all &= *flag == 1;
        // Consensus chooses hashed fields using the masked type but serializes
        // the entire original four-byte sighash word at the end of BIP-143.
        let ty = EcdsaSighashType::from_consensus(u32::from(*flag));
        let code = if is_key {
            script.p2wpkh_script_code().ok_or(INVALID)?
        } else {
            Script::from_bytes(stack[stack.len() - 1]).to_owned()
        };
        let mut preimage = Vec::new();
        SighashCache::new(tx)
            .segwit_v0_encode_signing_data_to(&mut preimage, vin, &code, prev.value, ty)
            .map_err(|_| INVALID)?;
        let at = preimage.len().checked_sub(4).ok_or(INVALID)?;
        preimage[at..].copy_from_slice(&u32::from(*flag).to_le_bytes());
        let digest = hash(&preimage);
        let mut sig = Signature::from_der(der).map_err(|_| INVALID)?;
        require(sig.serialize_der().as_ref() == der)?;
        sig.normalize_s();
        let msg = Message::from_digest(digest);
        let mut matched = false;
        for k in key_iter.by_ref() {
            let pk = PublicKey::from_slice(&bytes(k)?).map_err(|_| INVALID)?;
            if secp.verify_ecdsa(&msg, &sig, &pk).is_ok() {
                matched = true;
                break;
            }
        }
        require(matched)?;
    }
    Ok(all)
}
fn verify_merkle(
    proof: &Value,
    raw_header: &[u8],
    t: &Transaction,
    prev: &Transaction,
) -> Proof<()> {
    let cb = tx(&proof["coinbase_tx_hex"])?;
    require(
        cb.is_coinbase()
            && cb.base_size() != 64
            && t.total_size() != 64
            && t.base_size() != 64
            && prev.base_size() != 64,
    )?;
    let ix = uint(&proof["tx_index"])?;
    let depth = array(&proof["coinbase_merkle_branch"])?.len();
    require(
        ix > 0
            && (1..=32).contains(&depth)
            && ix < (1u64 << depth)
            && proof["txid_branch"]
                .as_array()
                .is_some_and(|b| b.len() == depth)
            && (proof["proof_kind"] == "legacy_firstupdate"
                || ["wtxid_branch", "wtxid_coinbase_branch"]
                    .iter()
                    .all(|k| proof[k].as_array().is_some_and(|b| b.len() == depth))),
    )?;
    require(
        fold(
            cb.compute_txid().to_byte_array(),
            0,
            &proof["coinbase_merkle_branch"],
            true,
        )? == raw_header[36..68]
            && fold(
                t.compute_txid().to_byte_array(),
                ix,
                &proof["txid_branch"],
                true,
            )? == raw_header[36..68],
    )?;
    if proof["proof_kind"] == "legacy_firstupdate" {
        return Ok(());
    }
    let witness_root = fold(
        t.compute_wtxid().to_byte_array(),
        ix,
        &proof["wtxid_branch"],
        true,
    )?;
    require(fold([0; 32], 0, &proof["wtxid_coinbase_branch"], true)? == witness_root)?;
    let commitment = cb
        .output
        .iter()
        .rev()
        .map(|o| o.script_pubkey.as_bytes())
        .find(|s| s.len() >= 38 && s.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]))
        .ok_or(INVALID)?;
    let w = &cb.input[0].witness;
    let reserved = w.last().ok_or(INVALID)?;
    require(w.len() == 1 && reserved.len() == 32)?;
    let mut preimage = [0; 64];
    preimage[..32].copy_from_slice(&witness_root);
    preimage[32..].copy_from_slice(reserved);
    require(hash(&preimage) == commitment[6..38])
}
fn prefix(s: &[u8]) -> Proof<Value> {
    crate::ledger::name_prefix_raw(s).map_err(|_| INVALID)
}
struct Update {
    tx: Transaction,
    prev: Transaction,
    vin: usize,
    vout: usize,
    new: Value,
    old: Value,
    height: u64,
    index: u64,
    legacy: bool,
}
impl Update {
    fn read(v: &Value, h: &headers::Headers, name: &Value) -> Proof<Self> {
        let height = uint(&v["block_height"])?;
        let raw = h.map.get(&height).ok_or(INVALID)?;
        require(bytes(&v["block_header_hex"])? == *raw && v["block_hash"] == display(hash(raw)))?;
        let txraw = bytes(&v["tx_hex"])?;
        let legacy = v["proof_kind"] == "legacy_firstupdate";
        require((txraw.get(4..6) == Some(&[0, 1])) != legacy)?;
        let t: Transaction = deserialize(&txraw).map_err(|_| INVALID)?;
        let prev = tx(&v["prevout_tx_hex"])?;
        require(t.version.0 == 0x7100)?;
        verify_merkle(v, raw, &t, &prev)?;
        let mut outputs = t.output.iter().enumerate().filter_map(|(j, o)| {
            prefix(o.script_pubkey.as_bytes())
                .ok()
                .map(|name| (j, name))
        });
        let (vout, new) = outputs.next().ok_or(INVALID)?;
        require(outputs.next().is_none())?;
        require(&new["name"] == name)?;
        let mut matches = t.input.iter().enumerate().filter_map(|(j, input)| {
            if input.previous_output.txid != prev.compute_txid() {
                return None;
            }
            let o = prev.output.get(input.previous_output.vout as usize)?;
            prefix(o.script_pubkey.as_bytes()).ok().map(|old| (j, old))
        });
        let (vin, old) = matches.next().ok_or(INVALID)?;
        require(matches.next().is_none())?;
        Ok(Self {
            tx: t,
            prev,
            vin,
            vout,
            new,
            old,
            height,
            index: uint(&v["tx_index"])?,
            legacy,
        })
    }
}
fn check_name_value(value: &str, policy: &Value, terminal: bool) -> Proof<()> {
    require(!value.contains('\n'))?;
    crate::origin::value_from(&json!({"value":value}), policy, terminal)
        .map(|_| ())
        .map_err(|_| INVALID)
}

fn snapshot(cursor: &Value, at: u64) -> Value {
    json!({"at_height":at, "height":cursor["height"], "owner_policy":cursor["owner_policy"],
        "writer_verified":cursor["writer_verified"], "tip_value_validated":cursor["tip_value_validated"],
        "custody_broken":cursor["custody_broken"]})
}
fn apply_frames(
    u: &Update,
    reg_h: u64,
    broken_segment: Option<u64>,
    allow_rebind: bool,
) -> Proof<Option<Value>> {
    let mut accepted = None;
    let mut seen = false;
    for o in &u.tx.output {
        let s = o.script_pubkey.as_bytes();
        if !crate::ledger::slnk(s) {
            continue;
        }
        require(!seen && o.value.to_sat() == 0)?;
        seen = true;
        let frame = crate::ledger::decode_frame(s).map_err(|_| INVALID)?;
        match frame["action"].as_str().ok_or(INVALID)? {
            "0x0b" => {
                let cut = uint(&frame["h_c"])?;
                require(cut <= u.height)?;
                if broken_segment.is_some_and(|floor| cut < floor) {
                    continue;
                }
                require(cut >= reg_h)?;
            }
            action
                if (action == "0x13" && !allow_rebind)
                    || matches!(u8::from_str_radix(&action[2..], 16), Ok(0x15..=0x1f)) =>
            {
                return Err("ORIGIN_STATUS_INCOMPLETE")
            }
            _ => {}
        }
        accepted = Some(frame);
    }
    Ok(accepted)
}
fn verify(page: &Value, i: &Value, historical_prefix: &mut Option<Value>) -> Proof<Value> {
    let net = i["pinned_network"].as_str().unwrap_or("main");
    let genesis = i["pinned_genesis"].as_str().unwrap_or(crate::MAIN_GENESIS);
    if page["network"] != net || page["genesis"] != genesis || !matches!(net, "regtest" | "main") {
        return Err("CHAIN_MISMATCH");
    }
    require(
        i.get("expected_registration")
            .is_none_or(|r| &page["registration"] == r),
    )?;
    let expected_owner = &i["expected_owner_policy"];
    let expected_script = cursor_script(expected_owner)?;
    let cursor = &i["expected_cursor"];
    let has_cursor = !cursor.is_null();
    let mut last = cursor.clone();
    let mut owner = if has_cursor {
        cursor["owner_policy"].clone()
    } else {
        Value::Null
    };
    if has_cursor {
        let old_script = cursor_script(&owner)?;
        if owner["kind"] == "unknown_unspent_spk" {
            require(
                cursor.get("at_height_snapshot").is_some()
                    && i["at_height"]
                        .as_u64()
                        .is_some_and(|at| cursor["height"].as_u64().is_some_and(|h| h > at)),
            )?;
        }
        crate::wire::schema(
            "schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor",
            cursor,
        )
        .map_err(|_| INVALID)?;
        let reg_h = uint(&cursor["registration_height"])?;
        let floor = uint(&cursor["h_seg"])?;
        require(
            reg_h <= floor
                && floor <= uint(&cursor["height"])?
                && (cursor["custody_broken"] == true || floor == reg_h)
                && uint(&cursor["last_tx_index"])? >= 1,
        )?;
        for (k, j) in [
            ("name", "name"),
            ("registration", "registration"),
            ("cursor_height", "height"),
            ("cursor_txid", "txid"),
            ("cursor_vout", "vout"),
        ] {
            require(page[k] == cursor[j])?;
        }
        if let Some(p) = page.get("cursor_owner_policy") {
            require(cursor_script(p)? == old_script)?;
        }
    } else {
        require(
            [
                "cursor_height",
                "cursor_txid",
                "cursor_vout",
                "cursor_owner_policy",
            ]
            .iter()
            .all(|k| page.get(*k).is_none()),
        )?;
    }
    let h = headers::verify(page, i)?;
    if has_cursor {
        if let Some(raw) = h.map.get(&uint(&cursor["height"])?) {
            require(cursor["last_block_hash"] == display(hash(raw)))?;
        }
    }
    let proofs = array(&page["updates"])?;
    let more = page["has_more"] == true;
    require(proofs.len() as u64 <= uint(&page["limit"])?)?;
    if proofs.is_empty() && more {
        require(h.map.len() >= 2)?;
    }
    if proofs.is_empty() && !has_cursor {
        require(
            more && page.get("next_header_checkpoint").is_some()
                && page.get("next_cursor").is_none()
                && page.get("final_owner_policy").is_none(),
        )?;
        return Ok(
            json!({"bridged_pre_registration":true,"next_header_checkpoint":h.checkpoint,"next_cursor":null,"final_owner_policy":null,"entries_seen":0,"writer_verified":false,"owner_authored":[],"slnk_frames":[]}),
        );
    }
    let expiry = if net == "regtest" { 30 } else { 36000 };
    let historical = i.get("at_height").map(uint).transpose()?;
    let mut historical_tip = historical_prefix.clone();
    if let Some(at) = historical {
        if has_cursor {
            if uint(&cursor["height"])? <= at {
                historical_tip = Some(snapshot(cursor, at));
            } else if let Some(saved) = cursor.get("at_height_snapshot") {
                require(
                    saved["at_height"] == at
                        && uint(&cursor["registration_height"])? <= uint(&saved["height"])?
                        && uint(&saved["height"])? <= at,
                )?;
                historical_tip = Some(saved.clone());
            } else if historical_tip.is_none() {
                return Err(INVALID);
            }
        }
    }
    let mut stopped_at_h_seg = None;
    let limit = i["max_history_steps"].as_u64().unwrap_or(16384).min(16384);
    // Decode on demand. A verified historical stop must not parse the suffix.
    let mut updates = proofs
        .iter()
        .map(|p| Update::read(p, &h, &page["name"]))
        .peekable();
    let mut authored = Vec::new();
    let mut slnk_frames = Vec::new();
    let mut count = if has_cursor {
        uint(&cursor["entries_seen"])?
    } else {
        0
    };
    if historical.is_none() && count + proofs.len() as u64 > limit {
        return Err("NAME_HISTORY_UNAVAILABLE");
    }
    let mut writer = cursor["writer_verified"].as_bool().unwrap_or(false);
    let mut custody_broken = cursor["custody_broken"].as_bool().unwrap_or(false);
    while let Some(update) = updates.next() {
        let u = update?;
        if count >= limit && historical.is_none_or(|at| u.height <= at) {
            return Err("NAME_HISTORY_UNAVAILABLE");
        }
        let first = last.is_null();
        let prev_input = &u.tx.input[u.vin];
        let op = prev_input.previous_output;
        let prev = u.prev.output.get(op.vout as usize).ok_or(INVALID)?;
        let old = bytes(&u.old["trailing_script_pubkey"])?;
        let new = bytes(&u.new["trailing_script_pubkey"])?;
        require(!new.is_empty())?;
        let txid = u.tx.compute_txid().to_string();
        let rotated = old != new;
        if first {
            require(
                u.new["op"] == "NAME_FIRSTUPDATE"
                    && u.old["op"] == "NAME_NEW"
                    && txid == page["registration"]["txid"]
                    && u.vout as u64 == page["registration"]["vout"],
            )?;
            let mut pre = bytes(&u.new["rand"])?;
            pre.extend_from_slice(page["name"].as_str().ok_or(INVALID)?.as_bytes());
            require(hex::encode(hash160::Hash::hash(&pre).to_byte_array()) == u.old["hash20"])?;
        } else {
            require(
                u.new["op"] == "NAME_UPDATE"
                    && u.old["name"] == page["name"]
                    && op.txid.to_string() == last["txid"]
                    && u64::from(op.vout) == last["vout"],
            )?;
            let last_height = uint(&last["height"])?;
            require(u.height >= last_height && u.height < last_height + expiry)?;
            require(cursor_script(&owner)? == old)?;
            if last_height == u.height {
                require(u.index > uint(&last["last_tx_index"])?)?;
                require(
                    last["last_block_hash"]
                        == display(hash(h.map.get(&last_height).ok_or(INVALID)?)),
                )?;
            }
        }
        let reg_h = if first {
            u.height
        } else {
            uint(&last["registration_height"])?
        };
        let native = Script::from_bytes(&old).is_p2wpkh() || Script::from_bytes(&old).is_p2wsh();
        let mut spent_policy = Value::Null;
        let all = if u.legacy {
            require(first && rotated && !native)?;
            false
        } else if native {
            spent_policy = witness_policy(prev_input, &old)?;
            witness(&u.tx, u.vin, prev, &old, &spent_policy)?
        } else {
            require(first && rotated)?;
            false
        };
        let new_script = Script::from_bytes(&new);
        let supported = new_script.is_p2wpkh() || new_script.is_p2wsh();
        let broke = !first && rotated && (!all || !supported);
        let segment_floor = if first || broke {
            u.height
        } else {
            uint(&last["h_seg"])?
        };
        if broke && historical.is_some_and(|at| at < u.height) {
            stopped_at_h_seg = Some(u.height);
            break;
        }
        let post_history = historical.is_some_and(|at| u.height > at);
        let next_owner = if !rotated {
            spent_policy
        } else if let Some(next) = updates.peek() {
            let next = next.as_ref().map_err(|err| *err)?;
            witness_policy(&next.tx.input[next.vin], &new)?
        } else if more {
            page["next_cursor"]["owner_policy"].clone()
        } else if post_history {
            require(supported)?;
            json!({"kind":"unknown_unspent_spk","spk_hex":hex::encode(&new)})
        } else {
            page.get("final_owner_policy")
                .unwrap_or(expected_owner)
                .clone()
        };
        require(next_owner["kind"] != "unknown_unspent_spk" || post_history)?;
        require(cursor_script(&next_owner)? == new)?;
        let self_authored = all && !rotated;
        custody_broken |= broke;
        let mut tip_valid = false;
        if self_authored {
            if !post_history {
                require(u.new["minimal_pushes"] == true)?;
                check_name_value(u.new["value"].as_str().ok_or(INVALID)?, &next_owner, false)?;
                tip_valid =
                    check_name_value(u.new["value"].as_str().ok_or(INVALID)?, &next_owner, true)
                        .is_ok();
            }
            let frames = apply_frames(
                &u,
                reg_h,
                custody_broken.then_some(segment_floor),
                i["allow_unresolved_voluntary_rebind"] == true,
            );
            let accepted = if historical.is_some_and(|at| u.height > at) {
                frames.ok().flatten().filter(|f| f["action"] == "0x0b")
            } else {
                frames?
            };
            slnk_frames.extend(accepted);
        }
        authored.push(self_authored);
        writer = self_authored;
        // SPEC-02 §3.3 charges only the prefix at or before at_height.
        // Later renewals still participate in linkage and compromise checks.
        if historical.is_none_or(|at| u.height <= at) {
            count += 1;
        } else if first {
            return Err("NAME_HISTORY_UNAVAILABLE");
        }
        owner = next_owner;
        last = json!({
            "name": page["name"],
            "registration": page["registration"],
            "txid": txid,
            "vout": u.vout,
            "height": u.height,
            "registration_height": reg_h,
            "h_seg": segment_floor,
            "last_block_hash": display(hash(h.map.get(&u.height).ok_or(INVALID)?)),
            "last_tx_index": u.index,
            "owner_policy": owner,
            "entries_seen": count,
            "writer_verified": writer,
            "tip_value_validated": tip_valid,
            "custody_broken": custody_broken
        });
        if let Some(at) = historical.filter(|at| u.height <= *at) {
            historical_tip = Some(snapshot(&last, at));
        }
    }
    require(uint(&last["height"])? <= h.tip)?;
    let finished_history = stopped_at_h_seg.is_some() || (historical.is_some() && !more);
    let evaluated_at = if finished_history {
        require(historical.is_some_and(|at| at <= h.tip))?;
        last = historical_tip.clone().ok_or("NAME_HISTORY_UNAVAILABLE")?;
        owner = last["owner_policy"].clone();
        writer = last["writer_verified"] == true;
        custody_broken = last["custody_broken"] == true;
        historical.ok_or(INVALID)?
    } else {
        h.tip
    };
    let height = uint(&last["height"])?;
    require(height <= evaluated_at && evaluated_at <= h.tip)?;
    if (historical.is_none() || finished_history) && evaluated_at - height >= expiry {
        return Err("NAME_EXPIRED");
    }
    if more && !finished_history {
        if let Some(saved) = historical_tip.as_ref() {
            last["at_height_snapshot"] = saved.clone();
        }
        require(page["next_cursor"] == last)?;
    } else {
        if let Some(now) = i["current_time"]
            .as_u64()
            .filter(|_| stopped_at_h_seg.is_none())
        {
            if now.saturating_sub(h.tip_time) > i["max_tip_age_seconds"].as_u64().unwrap_or(5400) {
                return Err("CHAIN_TIP_STALE");
            }
        }
        if let Some(declared) = page.get("final_owner_policy").filter(|_| !finished_history) {
            require(cursor_script(declared)? == cursor_script(&owner)?)?;
        }
        require(cursor_script(&owner)? == expected_script)?;
        require(!writer || last["tip_value_validated"] == true)?;
        if (i["require_writer"] == true && !writer)
            || (i["require_custody_chain"] == true && custody_broken)
        {
            return Err("NAME_WRITER_UNVERIFIED");
        }
    }
    *historical_prefix = historical_tip;
    Ok(json!({
        "bridged_pre_registration": false,
        "next_header_checkpoint": h.checkpoint,
        "stopped_at_h_seg": stopped_at_h_seg,
        "next_cursor": if more && !finished_history { last } else { Value::Null },
        "final_owner_policy": owner,
        "entries_seen": count,
        "writer_verified": writer,
        "slnk_frames": slnk_frames,
        "owner_authored": authored
    }))
}
/// Replay one SPV page from the caller's checkpoint and cursor.
pub fn verify_tier2_name_history_page(i: &Value) -> Result<Value, String> {
    replay_page(i, &mut None)
}

fn replay_page(i: &Value, historical_prefix: &mut Option<Value>) -> Result<Value, String> {
    let page = &i["page"];
    if crate::primitives::jcs(page).len() > 4 * 1024 * 1024 {
        return Err("WIRE_SIZE".into());
    }
    crate::wire::schema(
        "schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage",
        page,
    )?;
    verify(page, i, historical_prefix).map_err(str::to_owned)
}

/// Carries authenticated state across a historical multi-page query. The
/// checkpoint, current cursor and last cursor at/before the requested height
/// are bounded independently of the number of verified transactions.
pub struct Tier2HistoricalQuery {
    height: u64,
    query_id: Option<String>,
    checkpoint: Value,
    cursor: Value,
    historical_prefix: Option<Value>,
    complete: bool,
}

impl Tier2HistoricalQuery {
    pub fn new(height: u64) -> Self {
        Self {
            height,
            query_id: None,
            checkpoint: Value::Null,
            cursor: Value::Null,
            historical_prefix: None,
            complete: false,
        }
    }

    /// The first page uses the caller's trusted checkpoint. Later pages use
    /// only the authenticated continuation returned by the preceding page.
    pub fn verify_page(&mut self, input: &Value) -> Result<Value, String> {
        let mut args = input.clone();
        require(
            !self.complete
                && args.is_object()
                && args
                    .get("at_height")
                    .is_none_or(|h| h.as_u64() == Some(self.height)),
        )?;
        let page = &args["page"];
        let query_id = crate::primitives::object_id(&json!({
            "name":page["name"], "registration":page["registration"], "genesis":page["genesis"],
            "network":page["network"], "expected_owner_policy":args["expected_owner_policy"],
            "require_writer":args["require_writer"] == true,
            "require_custody_chain":args["require_custody_chain"] == true,
            "allow_unresolved_voluntary_rebind":args["allow_unresolved_voluntary_rebind"] == true
        }));
        if let Some(previous_id) = &self.query_id {
            require(
                previous_id == &query_id
                    && args
                        .get("trusted_checkpoint")
                        .is_none_or(|c| c == &self.checkpoint)
                    && args
                        .get("expected_cursor")
                        .is_none_or(|c| c == &self.cursor),
            )?;
            args["trusted_checkpoint"] = self.checkpoint.clone();
            args["expected_cursor"] = self.cursor.clone();
        }
        args["at_height"] = json!(self.height);
        let mut prefix = self.historical_prefix.clone();
        let result = replay_page(&args, &mut prefix)?;
        self.query_id = Some(query_id);
        self.historical_prefix = prefix;
        self.checkpoint = result["next_header_checkpoint"].clone();
        self.cursor = result["next_cursor"].clone();
        self.complete = args["page"]["has_more"] != true || !result["stopped_at_h_seg"].is_null();
        Ok(result)
    }
}

pub(super) fn run(i: &Value) -> crate::Outcome {
    let result = verify_tier2_name_history_page(i)?;
    for (arg, field) in [
        ("expect_stopped_at_h_seg", "stopped_at_h_seg"),
        ("expect_entries_seen", "entries_seen"),
        ("expect_writer_verified", "writer_verified"),
        ("expect_owner_authored", "owner_authored"),
        ("expect_slnk_frames", "slnk_frames"),
        ("expect_next_cursor", "next_cursor"),
        ("expect_next_header_checkpoint", "next_header_checkpoint"),
        (
            "expect_bridged_pre_registration",
            "bridged_pre_registration",
        ),
        ("expect_final_owner_policy", "final_owner_policy"),
    ] {
        if i.get(arg).is_some_and(|want| want != &result[field]) {
            return Err(format!("RUNNER_ASSERTION: {field}"));
        }
    }
    if i.get("expect_next_cursor_owner_policy").is_some_and(|p| {
        p != &result["next_cursor"]["owner_policy"]
            && !(result["next_cursor"].is_null() && p == &result["final_owner_policy"])
    }) {
        return Err("RUNNER_ASSERTION: next_cursor_owner_policy".into());
    }
    if let Some(want) = i["expect_final_owner_policy_is_none"].as_bool() {
        require(result["final_owner_policy"].is_null() == want)
            .map_err(|_| "RUNNER_ASSERTION: final_owner_policy")?;
    }
    Ok("ADMIT")
}
