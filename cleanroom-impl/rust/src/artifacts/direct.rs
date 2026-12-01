use super::primitives::*;
use crate::wire::{hex, unhex};
use crate::{Case, Outcome};
use serde_json::{json, Value};
fn check(id: &str, actual: Option<Value>, want: &Value) -> Case {
    Case::check(
        id,
        actual
            .map(Outcome::Value)
            .unwrap_or_else(|| Outcome::Refuse("INVALID_PRIMITIVE".into())),
        Outcome::Value(want.clone()),
    )
}
fn hashes(xs: &[Hash]) -> Value {
    Value::Array(xs.iter().map(|h| json!(hex(h))).collect())
}
fn as_hex(h: Option<Hash>) -> Option<Value> {
    h.map(|v| json!(hex(&v)))
}
fn data(v: &Value) -> Option<Vec<u8>> {
    const MAX: usize = 1 << 24;
    let size = usize::try_from(v["data_len"].as_u64()?).ok()?;
    if size > MAX {
        return None;
    }
    if let Some(blob) = v.get("data_hex") {
        let bytes = bytes(blob)?;
        return (size == bytes.len()).then_some(bytes);
    }
    let mut parts = vec![];
    if let Some(p) = v.get("data_pattern") {
        parts.push(p)
    } else {
        parts.extend(v["data_segments"].as_array()?);
    }
    let mut blob = Vec::with_capacity(size);
    for p in parts {
        let byte = u8::try_from(p["byte"].as_u64()?).ok()?;
        let stop = blob
            .len()
            .checked_add(p["length"].as_u64()?.try_into().ok()?)?;
        if stop > size {
            return None;
        }
        blob.resize(stop, byte);
    }
    (size == blob.len()).then_some(blob)
}
fn encode_frame(f: &Value) -> Option<Value> {
    let a = u8::from_str_radix(f["action"].as_str()?.strip_prefix("0x")?, 16).ok()?;
    let c = hash(&f["commitment"])?;
    let loc = u8::try_from(f["loc_type_byte"].as_u64()?).ok()?;
    let l = bytes(&f["locator_hex"])?;
    if !(a == 1 || a == 2) || loc > 5 || l.len() != if loc == 0 { 0 } else { 32 } {
        return None;
    }
    let mut frame = vec![0x6a, 5, b'S', b'L', b'N', b'K', a, (34 + l.len()) as u8, 1];
    frame.extend(c);
    frame.push(loc);
    frame.extend(l);
    Some(json!(hex(&frame)))
}
pub fn run(doc: &Value) -> Vec<Case> {
    let p = &doc["artifact_and_log_primitives"];
    let mut checks = Vec::new();
    for f in p["fsverity_sha256_linux"].as_array().into_iter().flatten() {
        checks.push(check(
            f["id"].as_str().unwrap_or("fsverity"),
            as_hex(data(f).map(|d| verity(&d))),
            &f["digest"],
        ));
    }
    for f in p["artifact_target_ids"].as_array().into_iter().flatten() {
        checks.push(check(
            f["id"].as_str().unwrap_or("target"),
            as_hex(target(&f["artifact_identity"])),
            &f["target_id"],
        ));
    }
    for f in p["loc_type_frames"].as_array().into_iter().flatten() {
        checks.push(check(
            f["id"].as_str().unwrap_or("locator"),
            encode_frame(f),
            &f["script_pubkey_hex"],
        ));
    }
    for key in ["log_id_golden", "log_id_with_predecessor"] {
        let f = &p[key];
        checks.push(check(
            key,
            as_hex(log_id(f, f.get("predecessor_terminal_denials_root"))),
            &f["log_id"],
        ));
    }
    let f = &p["log_entry_digests"];
    for kind in 1..=3 {
        let k = format!("entry_0x{kind:02x}");
        checks.push(check(
            &k,
            as_hex(hash(&f["input_content_addr"]).map(|a| entry(kind, a))),
            &f[k.as_str()],
        ));
    }
    let f = &p["rfc9162_checkpoints_tree"];
    let states = f["checkpoint_state_ids"]
        .as_array()
        .and_then(|a| a.iter().map(hash).collect::<Option<Vec<_>>>());
    let leaves = states.as_ref().map(|a| {
        a.iter()
            .enumerate()
            .map(|(k, s)| ck_leaf((k + 1) as u64, s))
            .collect::<Vec<_>>()
    });
    checks.push(check(
        "rfc9162_empty_root",
        as_hex(Some(ck_empty())),
        &f["empty_root"],
    ));
    for (k, field) in [(3, "mth_3"), (4, "mth_4"), (5, "mth_5")] {
        checks.push(check(
            field,
            as_hex(
                leaves
                    .as_ref()
                    .and_then(|a| a.get(..k))
                    .map(|a| root(&peaks(a))),
            ),
            &f[field],
        ));
    }
    checks.push(check(
        "peaks_3",
        leaves
            .as_ref()
            .and_then(|a| a.get(..3))
            .map(|a| hashes(&peaks(a))),
        &f["peaks_3"],
    ));
    checks.push(check(
        "inclusion_idx2_in_5",
        as_hex(
            states
                .as_ref()
                .and_then(|a| ck_proof(&f["inclusion_idx2_in_5"], a.get(2)?, 3, 5)),
        ),
        &f["mth_5"],
    ));
    let defaults = smt_defaults();
    let f = &p["smt256_fixed_depth"];
    for (h, field) in [(0, "D0"), (1, "D1"), (256, "D256_empty_root")] {
        checks.push(check(field, as_hex(Some(defaults[h])), &f[field]));
    }
    for group in ["smt256_fixed_depth", "smt256_multi_leaf"] {
        let f = &p[group];
        let root = smt_root(&f["kv"], &defaults);
        checks.push(check(group, as_hex(root), &f["root"]));
        let mut proofs = vec![];
        if let Some(xs) = f["proofs"].as_array() {
            proofs.extend(xs)
        } else {
            proofs.extend([&f["absence_proof"], &f["inclusion_proof"]])
        }
        for (idx, proof) in proofs.into_iter().enumerate() {
            let key = proof["key_str"].as_str();
            let calc = key
                .and_then(|k| smt_proof(proof, k, &defaults))
                .filter(|h| Some(*h) == root);
            checks.push(check(
                &format!("{group}/proof/{idx}"),
                as_hex(calc),
                &proof["root"],
            ));
        }
    }
    for f in p["salted_set_merkle_construction"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let calc = masked_set(f).and_then(|(h, proofs, slots)| {
            if let Some(i) = f["slot_index"].as_u64() {
                if slots.as_slice() != [i] {
                    return None;
                }
            }
            Some(json!({"root":hex(&h),"proofs":proofs}))
        });
        checks.push(check(
            f["id"].as_str().unwrap_or("masked_set"),
            calc,
            &json!({"root":f["root"],"proofs":f["proofs"]}),
        ));
    }
    let parent = &p["auxpow_parent_is_auxpow_reject"]["auxpow"]["parent_header_hex"];
    let acceptable = parent
        .as_str()
        .and_then(unhex)
        .filter(|b| b.len() == 80)
        .and_then(|b| {
            Some(json!(
                u32::from_le_bytes(b[..4].try_into().ok()?) & 0x100 == 0
            ))
        });
    checks.push(check(
        "auxpow_parent_is_auxpow_reject",
        acceptable,
        &json!(false),
    ));
    checks
}
