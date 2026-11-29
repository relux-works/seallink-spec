//! Namecoin script policy, framing, compact targets and direct ledger suites.
use crate::wire::canonical;
use anyhow::{Context, Result, anyhow, bail, ensure};
use num_bigint::BigUint;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[path = "ledger_pow.rs"]
pub mod pow;
#[path = "ledger_trees.rs"]
mod trees;
pub type Results = Vec<(String, std::result::Result<(), String>)>;
pub(crate) type Hash = [u8; 32];
fn hash(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}
fn tag(t: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    let p = hash(t.as_bytes());
    h.update(p);
    h.update(p);
    for b in parts {
        h.update(b)
    }
    h.finalize().into()
}
fn txt(v: &Value) -> Result<&str> {
    v.as_str().context("expected string")
}
fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().context("expected array")
}
fn num(v: &Value) -> Result<u64> {
    v.as_u64().context("expected unsigned integer")
}
fn bytes(v: &Value) -> Result<Vec<u8>> {
    Ok(hex::decode(txt(v)?)?)
}
fn h32(v: &Value) -> Result<Hash> {
    bytes(v)?
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte hash"))
}
fn num8(v: &Value) -> Result<u8> {
    Ok(num(v)?.try_into()?)
}
fn require(got: Value, want: &Value) -> Result<()> {
    ensure!(&got == want, "computed {got}, vector {want}");
    Ok(())
}
fn check(out: &mut Results, id: &str, run: impl FnOnce() -> Result<()>) {
    out.push((id.into(), run().map_err(|e| format!("{e:#}"))))
}
fn rows(out: &mut Results, group: &str, v: &Value, run: impl Fn(&Value) -> Result<()>) {
    match array(v) {
        Ok(a) => {
            for (i, x) in a.iter().enumerate() {
                check(
                    out,
                    x["id"].as_str().unwrap_or(&format!("{group}/{i}")),
                    || run(x),
                );
            }
        }
        Err(e) => out.push((group.into(), Err(e.to_string()))),
    }
}
fn cnum(n: u64) -> Result<Vec<u8>> {
    ensure!((1..=65535).contains(&n), "CHAIN_SCRIPT_UNSUPPORTED");
    if n <= 16 {
        return Ok(vec![0x50 + n as u8]);
    }
    let mut b = n.to_le_bytes().to_vec();
    while b.last() == Some(&0) {
        b.pop();
    }
    if b[b.len() - 1] & 0x80 != 0 {
        b.push(0)
    }
    let mut p = vec![b.len() as u8];
    p.extend(b);
    Ok(p)
}
fn hash160(pk: &[u8]) -> [u8; 20] {
    ripemd::Ripemd160::digest(hash(pk)).into()
}
const SCRIPT: &str = "CHAIN_SCRIPT_UNSUPPORTED";
const FRAME: &str = "CHAIN_FRAME_INVALID";
fn key(v: &Value, seen: &mut BTreeSet<Vec<u8>>) -> Result<Vec<u8>> {
    let b = bytes(v).map_err(|_| anyhow!("WIRE_KEY"))?;
    ensure!(
        b.len() == 33 && matches!(b[0], 2 | 3) && hex::encode(&b) == txt(v)?,
        "WIRE_KEY"
    );
    ensure!(k256::PublicKey::from_sec1_bytes(&b).is_ok(), "WIRE_KEY");
    ensure!(seen.insert(b[1..].to_vec()), SCRIPT);
    Ok(b)
}
fn clause(v: &Value, verify: bool, plain: bool, seen: &mut BTreeSet<Vec<u8>>) -> Result<Vec<u8>> {
    if v.is_string() {
        let mut s = vec![33];
        s.extend(key(v, seen)?);
        s.push(if verify { 0xad } else { 0xac });
        return Ok(s);
    }
    let pks = array(&v["pks"])?;
    let m = num(&v["m"])?;
    ensure!(
        (if plain { 1..=15 } else { 2..=5 }).contains(&pks.len())
            && (1..=pks.len() as u64).contains(&m),
        SCRIPT
    );
    let mut s = cnum(m)?;
    let mut last = vec![];
    for p in pks {
        let b = key(p, seen)?;
        ensure!(last < b, SCRIPT);
        last = b.clone();
        s.push(33);
        s.extend(b)
    }
    s.extend(cnum(pks.len() as u64)?);
    s.push(if verify { 0xaf } else { 0xae });
    Ok(s)
}
pub fn compile(v: &Value) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut seen = BTreeSet::new();
    let mut w = vec![];
    match txt(&v["kind"])? {
        "key" => {
            let mut out = vec![0, 20];
            out.extend(hash160(&key(&v["pk"], &mut seen)?));
            return Ok((out, w));
        }
        "multisig" => w = clause(v, false, true, &mut seen)?,
        "branch" => {
            let k = &v["keys"];
            let t = txt(&v["template"])?;
            let (a, b) = (&k["a"], &k["b"]);
            if matches!(t, "either_of_2" | "both_of_2" | "arbiter_or_both") {
                ensure!(canonical(a) < canonical(b), SCRIPT)
            }
            match t {
                "either_of_2" | "both_of_2" | "arbiter_or_both"
                    if a.is_string() && b.is_string() =>
                {
                    if t == "arbiter_or_both" {
                        w.push(0x63)
                    }
                    w.push(if t == "either_of_2" { 0x51 } else { 0x52 });
                    for v in [a, b] {
                        w.push(33);
                        w.extend(key(v, &mut seen)?)
                    }
                    w.extend([0x52, 0xae]);
                    if t == "arbiter_or_both" {
                        w.push(0x67);
                        w.extend(clause(&k["arbiter"], false, false, &mut seen)?);
                        w.push(0x68)
                    }
                }
                "both_of_2" => {
                    w = clause(a, true, false, &mut seen)?;
                    w.extend(clause(b, false, false, &mut seen)?)
                }
                "either_of_2" | "single_use_1_of_2" => {
                    let (a, b) = if t == "either_of_2" {
                        (a, b)
                    } else {
                        ensure!(k["issuer"].is_string() && k["grantee"].is_string(), SCRIPT);
                        (&k["issuer"], &k["grantee"])
                    };
                    w.push(0x63);
                    w.extend(clause(a, false, false, &mut seen)?);
                    w.push(0x67);
                    w.extend(clause(b, false, false, &mut seen)?);
                    w.push(0x68);
                }
                "guardian_slot_pending" => {
                    w.push(0x63);
                    w.extend(clause(&k["disposer"], false, false, &mut seen)?);
                    w.extend([0x67, 0x63]);
                    w.extend(clause(&k["challenger"], false, false, &mut seen)?);
                    w.push(0x67);
                    w.extend(cnum(num(&v["delay_blocks"])?)?);
                    w.extend([0xb2, 0x75]);
                    ensure!(k["guardian"].is_string(), SCRIPT);
                    w.extend(clause(&k["guardian"], false, false, &mut seen)?);
                    w.extend([0x68, 0x68])
                }
                _ => bail!(SCRIPT),
            }
        }
        _ => bail!(SCRIPT),
    }
    let mut out = vec![0, 32];
    out.extend(hash(&w));
    Ok((out, w))
}
fn read_push<'a>(s: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (op, tail) = s.split_first().context(SCRIPT)?;
    let (len, skip) = match op {
        0..=75 => (*op as usize, 0),
        76 => {
            let n = *tail.first().context(SCRIPT)? as usize;
            ensure!(n >= 76, SCRIPT);
            (n, 1)
        }
        77 => {
            let n = u16::from_le_bytes(tail.get(..2).context(SCRIPT)?.try_into()?) as usize;
            ensure!((256..=520).contains(&n), SCRIPT);
            (n, 2)
        }
        _ => bail!(SCRIPT),
    };
    let data = tail.get(skip..skip + len).context(SCRIPT)?;
    *s = &tail[skip + len..];
    Ok(data)
}
pub fn parse_name(s: &[u8]) -> Result<Value> {
    if s.len() >= 4
        && s.len() == s[1] as usize + 2
        && (2..=40).contains(&s[1])
        && (s[0] == 0 || (0x51..=0x60).contains(&s[0]))
    {
        return Ok(Value::Null);
    }
    let (op, mut tail) = s.split_first().context(SCRIPT)?;
    let mut item = match op {
        0x51 => {
            let h = read_push(&mut tail)?;
            ensure!(h.len() == 20, SCRIPT);
            tail = tail.strip_prefix(&[0x6d]).context(SCRIPT)?;
            json!({"op":"NAME_NEW","hash20":hex::encode(h)})
        }
        0x52 | 0x53 => {
            let name = std::str::from_utf8(read_push(&mut tail)?).map_err(|_| anyhow!(SCRIPT))?;
            let mut v =
                json!({"op":if *op==0x52{"NAME_FIRSTUPDATE"}else{"NAME_UPDATE"},"name":name});
            if *op == 0x52 {
                v["rand"] = hex::encode(read_push(&mut tail)?).into()
            }
            v["value"] = std::str::from_utf8(read_push(&mut tail)?)
                .map_err(|_| anyhow!(SCRIPT))?
                .into();
            tail = tail
                .strip_prefix(&[0x6d, if *op == 0x52 { 0x6d } else { 0x75 }])
                .context(SCRIPT)?;
            v
        }
        _ => bail!(SCRIPT),
    };
    ensure!(
        matches!(tail,[0,20,..] if tail.len()==22) || matches!(tail,[0,32,..] if tail.len()==34),
        SCRIPT
    );
    item["trailing_script_pubkey"] = hex::encode(tail).into();
    Ok(item)
}
pub fn decode_frame(s: &[u8]) -> Result<Value> {
    if s.get(..6) == Some(&b"\x6a\x05SLSC"[..]) {
        return Ok(Value::Null);
    }
    ensure!(
        (9..=83).contains(&s.len())
            && s.starts_with(b"\x6a\x05SLNK")
            && (1..=75).contains(&s[7])
            && s.len() == 8 + s[7] as usize,
        FRAME
    );
    let act = s[6];
    let action = format!("0x{act:02x}");
    if (0x15..=0x1f).contains(&act) {
        return Ok(json!({"action":action,"critical_scope":"forward_only"}));
    }
    let advisory = (0x20..=0x2f).contains(&act);
    ensure!(((1..=0x14).contains(&act) && act != 6) || advisory, FRAME);
    ensure!(s[8] == 1, FRAME);
    let loc = if act == 11 {
        ensure!(s.len() == 50, FRAME);
        s[49]
    } else {
        ensure!(s.len() == 42 || s.len() == 74, FRAME);
        s[41]
    };
    ensure!(
        loc <= 5
            && if act == 11 {
                loc == 0
            } else {
                (loc == 0) == (s.len() == 42)
            },
        FRAME
    );
    if !advisory {
        static REG: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        let reg = REG.get_or_init(|| {
            serde_json::from_str(include_str!("../../../registry/opreturn-actions.json"))
                .expect("normative registry")
        });
        ensure!(
            array(&reg["actions"])?
                .iter()
                .find(|x| x["code"] == action)
                .and_then(|x| x["allowed_locators"].as_array())
                .is_some_and(|a| a.contains(&json!(format!("0x{loc:02x}")))),
            FRAME
        )
    }
    let mut v = json!({"action":action,"version":1,"commitment":hex::encode(&s[9..41]),"loc_type":format!("0x{loc:02x}")});
    if advisory {
        v["advisory"] = true.into()
    }
    if act == 11 {
        v["h_c"] = u64::from_le_bytes(s[41..49].try_into()?).into()
    } else if loc != 0 {
        v["pointer"] = hex::encode(&s[42..]).into()
    }
    Ok(v)
}
fn want_error<T>(r: Result<T>, code: &Value) -> Result<()> {
    match r {
        Err(e) => require(json!(e.to_string()), code),
        Ok(_) => bail!("unexpected acceptance"),
    }
}
pub fn suite(d: &Value) -> Results {
    let mut o = vec![];
    for n in ["script_policies", "bip68_csv_golden"] {
        rows(&mut o, n, &d[n], |x| {
            let (s, w) = compile(&x["policy"])?;
            require(json!(hex::encode(&s)), &x["script_pubkey_hex"])?;
            require(json!(hex::encode(w)), &x["witness_script_hex"])?;
            if n == "script_policies" {
                require(json!(s.len()), &x["script_pubkey_bytes"])
            } else {
                require(
                    json!(hex::encode(cnum(num(&x["delay_blocks"])?)?)),
                    &x["script_int_hex"],
                )
            }
        })
    }
    for k in ["positive", "negative"] {
        rows(&mut o, k, &d["namecoin_prefix_scripts"][k], |x| {
            let r = parse_name(&bytes(&x["script_hex"])?);
            if k == "positive" {
                require(r?, &x["parsed"])
            } else {
                want_error(r, &x["expected_refusal"])
            }
        })
    }
    for k in [
        "opreturn_frames",
        "opreturn_criticality",
        "opreturn_negative",
        "opreturn_ignored",
    ] {
        rows(&mut o, k, &d[k], |x| {
            let s = bytes(&x["script_hex"])?;
            let r = decode_frame(&s);
            match k {
                "opreturn_ignored" => require(r?, &Value::Null),
                "opreturn_negative" => want_error(r, &x["expected_refusal"]),
                _ => {
                    let out = r?;
                    if k == "opreturn_frames" {
                        require(json!(s.len()), &x["script_bytes"])?;
                        require(out["action"].clone(), &x["action"])?;
                    }
                    require(out, &x["decoded"])
                }
            }
        })
    }
    let a = &d["cpfp_anchor"];
    check(&mut o, "cpfp_anchor", || {
        for (field, val) in [
            ("truc_version", json!(3)),
            ("p2a_bytes", json!(4)),
            ("p2a_script_pubkey_hex", json!("51024e73")),
            ("p2a_dust_floor_base_units", json!(240)),
            ("nc28_minrelaytxfee_base_units_per_kvb", json!(100000)),
            ("forbidden_bare_op_true_hex", json!("51")),
        ] {
            require(val, &a[field])?
        }
        require(
            parse_name(&bytes(&a["p2a_script_pubkey_hex"])?)?,
            &Value::Null,
        )
    });
    trees::batch_checks(&mut o, &d["merkle_batch_0x02"]);
    rows(
        &mut o,
        "mainnet_archival",
        &d["namecoin_consensus_retargets"]["mainnet_archival"],
        pow::retarget_case,
    );
    o
}
pub fn wire_suite(d: &Value) -> Results {
    let a = &d["artifact_and_log_primitives"];
    let mut o = trees::wire_checks(a);
    rows(&mut o, "loc_type_frames", &a["loc_type_frames"], |x| {
        let f = decode_frame(&bytes(&x["script_pubkey_hex"])?)?;
        require(f["action"].clone(), &x["action"])?;
        require(f["commitment"].clone(), &x["commitment"])?;
        require(
            json!(format!("0x{:02x}", num8(&x["loc_type_byte"])?)),
            &f["loc_type"],
        )?;
        require(
            json!(f["pointer"].as_str().unwrap_or("")),
            &x["locator_hex"],
        )
    });
    check(&mut o, "auxpow_parent_is_auxpow_reject", || {
        let e = pow::verify_envelope(&a["auxpow_parent_is_auxpow_reject"])
            .err()
            .context("recursive parent accepted")?;
        ensure!(
            e.to_string() == "recursive AuxPoW parent",
            "other refusal: {e}"
        );
        Ok(())
    });
    o
}
pub fn merkle_proof(p: &Value, trusted_root: &str, max_steps: usize) -> Result<()> {
    trees::check_merkle(p, trusted_root, max_steps)
}
pub fn smt_proof(p: &Value, trusted_root: &str) -> Result<()> {
    trees::check_smt(p, trusted_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Even an opaque critical action needs a complete direct push: a valid
    // one-byte body decodes, but a truncated or nonminimal body does not.
    #[test]
    fn critical_opaque_outer_frame() {
        let valid = hex::decode("6a05534c4e4b1501ab").unwrap();
        assert_eq!(
            decode_frame(&valid).unwrap()["critical_scope"],
            "forward_only"
        );
        for raw in ["6a05534c4e4b1502ab", "6a05534c4e4b154c01ab"] {
            assert_eq!(
                decode_frame(&hex::decode(raw).unwrap())
                    .unwrap_err()
                    .to_string(),
                FRAME
            );
        }
    }
}
