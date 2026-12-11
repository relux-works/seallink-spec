use crate::primitives::jcs;
use ripemd::Ripemd160;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const BAD: &str = "CHAIN_SCRIPT_UNSUPPORTED";
type R<T> = Result<T, String>;

pub fn valid_key(b: &[u8]) -> bool {
    b.len() == 33 && matches!(b[0], 2 | 3) && k256::PublicKey::from_sec1_bytes(b).is_ok()
}
fn hash160(b: &[u8]) -> Vec<u8> {
    Ripemd160::digest(Sha256::digest(b)).to_vec()
}
fn fields(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)))
}
fn encode_key(v: &Value, seen: &mut HashSet<Vec<u8>>) -> R<Vec<u8>> {
    let s = v.as_str().ok_or(BAD)?;
    if s.len() != 66 || !matches!(&s.as_bytes()[..2], b"02" | b"03") {
        return Err(BAD.into());
    }
    let key = hex::decode(s).map_err(|_| BAD)?;
    if !valid_key(&key) || hex::encode(&key) != s {
        return Err("WIRE_KEY".into());
    }
    if !seen.insert(key[1..].to_vec()) {
        return Err(BAD.into());
    }
    Ok([&[33][..], &key].concat())
}
pub(super) fn delay_bytes(n: u64) -> R<Vec<u8>> {
    if !(1..=65535).contains(&n) {
        return Err(BAD.into());
    }
    if n <= 16 {
        return Ok(vec![0x50 + n as u8]);
    }
    let mut v = (n as u16).to_le_bytes().to_vec();
    if v[1] == 0 {
        v.pop();
    }
    if v.last().unwrap() & 128 != 0 {
        v.push(0);
    }
    v.insert(0, v.len() as u8);
    Ok(v)
}
fn clause(
    v: &Value,
    verify: bool,
    seen: &mut HashSet<Vec<u8>>,
    min: usize,
    max: usize,
) -> R<Vec<u8>> {
    if v.is_string() {
        let mut b = encode_key(v, seen)?;
        b.push(0xac + u8::from(verify));
        return Ok(b);
    }
    let keys = v["pks"].as_array().ok_or(BAD)?;
    let m = v["m"].as_u64().ok_or(BAD)?;
    if !fields(v, &["m", "pks"])
        || !(min..=max).contains(&keys.len())
        || !(1..=keys.len() as u64).contains(&m)
        || !keys.windows(2).all(|p| p[0].as_str() < p[1].as_str())
    {
        return Err(BAD.into());
    }
    let mut b = vec![0x50 + m as u8];
    for pk in keys {
        b.extend(encode_key(pk, seen)?);
    }
    b.extend([0x50 + keys.len() as u8, 0xae + u8::from(verify)]);
    Ok(b)
}
pub fn compile(v: &Value) -> R<(Vec<u8>, Vec<u8>)> {
    let mut seen = HashSet::new();
    let mut ws = Vec::new();
    match v["kind"].as_str() {
        Some("key") if fields(v, &["kind", "pk"]) => {
            let pk = encode_key(&v["pk"], &mut seen)?;
            return Ok(([&[0, 20][..], &hash160(&pk[1..])].concat(), ws));
        }
        Some("multisig") if fields(v, &["kind", "m", "pks"]) => {
            ws = clause(&json!({"m":v["m"],"pks":v["pks"]}), false, &mut seen, 1, 15)?
        }
        Some("branch") => {
            let template = v["template"].as_str().ok_or(BAD)?;
            let keys = &v["keys"];
            if template == "guardian_slot_pending" {
                if !fields(v, &["kind", "template", "keys", "delay_blocks"]) {
                    return Err(BAD.into());
                }
            } else if !fields(v, &["kind", "template", "keys"]) {
                return Err(BAD.into());
            }
            let a = &keys["a"];
            let b = &keys["b"];
            match template {
                "either_of_2" | "both_of_2" | "arbiter_or_both" => {
                    if jcs(a) >= jcs(b) {
                        return Err(BAD.into());
                    }
                    let both = template == "both_of_2";
                    let arb = template == "arbiter_or_both";
                    if !(if arb {
                        fields(keys, &["a", "b", "arbiter"])
                    } else {
                        fields(keys, &["a", "b"])
                    }) {
                        return Err(BAD.into());
                    }
                    if arb || (a.is_string() && b.is_string()) {
                        if arb {
                            ws.push(0x63);
                        }
                        ws.push(if both || arb { 0x52 } else { 0x51 });
                        ws.extend(encode_key(a, &mut seen)?);
                        ws.extend(encode_key(b, &mut seen)?);
                        ws.extend([0x52, 0xae]);
                        if arb {
                            ws.push(0x67);
                            ws.extend(clause(&keys["arbiter"], false, &mut seen, 2, 5)?);
                            ws.push(0x68);
                        }
                    } else if both {
                        ws.extend(clause(a, true, &mut seen, 2, 5)?);
                        ws.extend(clause(b, false, &mut seen, 2, 5)?);
                    } else {
                        if a["m"] == 2 && a["pks"].as_array().is_some_and(|x| x.len() == 2) {
                            return Err(BAD.into());
                        }
                        ws.push(0x63);
                        ws.extend(clause(a, false, &mut seen, 2, 5)?);
                        ws.push(0x67);
                        ws.extend(clause(b, false, &mut seen, 2, 5)?);
                        ws.push(0x68);
                    }
                }
                "single_use_1_of_2" if fields(keys, &["issuer", "grantee"]) => {
                    ws.push(0x63);
                    ws.extend(encode_key(&keys["issuer"], &mut seen)?);
                    ws.extend([0xac, 0x67]);
                    ws.extend(encode_key(&keys["grantee"], &mut seen)?);
                    ws.extend([0xac, 0x68]);
                }
                "guardian_slot_pending"
                    if fields(keys, &["disposer", "challenger", "guardian"]) =>
                {
                    ws.push(0x63);
                    ws.extend(clause(&keys["disposer"], false, &mut seen, 2, 5)?);
                    ws.extend([0x67, 0x63]);
                    ws.extend(clause(&keys["challenger"], false, &mut seen, 2, 5)?);
                    ws.push(0x67);
                    ws.extend(delay_bytes(v["delay_blocks"].as_u64().ok_or(BAD)?)?);
                    ws.extend([0xb2, 0x75]);
                    ws.extend(encode_key(&keys["guardian"], &mut seen)?);
                    ws.extend([0xac, 0x68, 0x68]);
                }
                _ => return Err(BAD.into()),
            }
        }
        _ => return Err(BAD.into()),
    }
    Ok(([&[0, 32][..], &Sha256::digest(&ws)[..]].concat(), ws))
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn op(&mut self, n: u8) -> Option<()> {
        (self.byte()? == n).then_some(())
    }
    fn key(&mut self) -> Option<Value> {
        self.op(33)?;
        let p = self.take(33)?;
        valid_key(p).then(|| json!(hex::encode(p)))
    }
    fn clause(&mut self) -> Option<(Value, bool)> {
        if self.0.first() == Some(&33) {
            let p = self.key()?;
            let op = self.byte()?;
            return matches!(op, 0xac | 0xad).then_some((p, op == 0xad));
        }
        let m = self.byte()?.checked_sub(0x50)?;
        let mut keys = Vec::new();
        while self.0.first() == Some(&33) && keys.len() < 15 {
            keys.push(self.key()?);
        }
        self.op(0x50 + keys.len() as u8)?;
        let op = self.byte()?;
        matches!(op, 0xae | 0xaf).then(|| (json!({"m":m,"pks":keys}), op == 0xaf))
    }
    fn normal(&mut self) -> Option<Value> {
        let (c, v) = self.clause()?;
        (!v).then_some(c)
    }
    fn delay(&mut self) -> Option<u64> {
        let op = self.byte()?;
        match op {
            0x51..=0x60 => Some((op - 0x50) as u64),
            1..=3 => Some(
                self.take(op as usize)?
                    .iter()
                    .enumerate()
                    .map(|(i, b)| (*b as u64) << (i * 8))
                    .sum(),
            ),
            _ => None,
        }
    }
    fn data(&mut self, standard: &mut bool) -> Option<&'a [u8]> {
        let op = self.byte()?;
        let n = match op {
            n @ 0..=75 => usize::from(n),
            76 => usize::from(self.byte()?),
            77 => usize::from(u16::from_le_bytes(self.take(2)?.try_into().ok()?)),
            78 => usize::try_from(u32::from_le_bytes(self.take(4)?.try_into().ok()?)).ok()?,
            _ => return None,
        };
        *standard &= op
            == match n {
                0..=75 => n as u8,
                76..=255 => 76,
                256..=1023 => 77,
                _ => 255,
            };
        self.take(n)
    }
}
/// Parse the observation grammar first. UTF-8, push minimality, cleanup form
/// and supported owner templates are independent authoring constraints.
pub fn name_prefix_raw(b: &[u8]) -> R<Value> {
    fn parse(b: &[u8]) -> Option<Value> {
        let mut r = Reader(b);
        let op = r.byte()?;
        let mut standard = true;
        let mut v = match op {
            0x51 => {
                let h = r.data(&mut standard)?;
                standard &= h.len() == 20;
                json!({"op":"NAME_NEW","hash20":hex::encode(h)})
            }
            0x52 | 0x53 => {
                let name = r.data(&mut standard)?;
                let rand = if op == 0x52 {
                    Some(r.data(&mut standard)?)
                } else {
                    None
                };
                let val = r.data(&mut standard)?;
                let mut v = json!({"name_hex":hex::encode(name),"value_hex":hex::encode(val),"op":if rand.is_some(){"NAME_FIRSTUPDATE"}else{"NAME_UPDATE"}});
                if let Ok(s) = std::str::from_utf8(name) {
                    v["name"] = json!(s);
                }
                if let Ok(s) = std::str::from_utf8(val) {
                    v["value"] = json!(s);
                }
                if let Some(rand) = rand {
                    v["rand"] = json!(hex::encode(rand));
                }
                v
            }
            _ => return None,
        };
        let n =
            r.0.iter()
                .take_while(|x| matches!(x, 0x6d | 0x75 | 0x61))
                .count();
        if n == 0 {
            return None;
        }
        let drops = r.take(n)?;
        v["minimal_pushes"] = json!(standard);
        standard &= drops
            == match op {
                0x51 => &[0x6d][..],
                0x52 => &[0x6d, 0x6d],
                _ => &[0x6d, 0x75],
            };
        v["standard"] = json!(standard && native(r.0));
        v["trailing_script_pubkey"] = json!(hex::encode(r.0));
        Some(v)
    }
    parse(b).ok_or_else(|| BAD.into())
}
pub fn name_prefix(b: &[u8]) -> R<Value> {
    let mut op = name_prefix_raw(b)?;
    if op["standard"] != true {
        return Err(BAD.into());
    }
    if op.get("value_hex").is_some() && (op.get("value").is_none() || op.get("name").is_none()) {
        return Err("NAME_VALUE_INVALID".into());
    }
    for k in ["value_hex", "name_hex", "standard", "minimal_pushes"] {
        op.as_object_mut().unwrap().remove(k);
    }
    Ok(op)
}
fn native(spk: &[u8]) -> bool {
    matches!(spk,[0,20,..] if spk.len()==22) || matches!(spk,[0,32,..] if spk.len()==34)
}
// Parse predicates, compile the recovered policy back to bytes, then match the selected stack.
fn recover(ws: &[u8]) -> Option<Value> {
    let mut r = Reader(ws);
    let v = if ws.first() == Some(&0x63) {
        r.byte()?;
        let a = r.normal()?;
        r.op(0x67)?;
        if r.0.first() == Some(&0x63) {
            r.byte()?;
            let c = r.normal()?;
            r.op(0x67)?;
            let d = r.delay()?;
            r.op(0xb2)?;
            r.op(0x75)?;
            let g = r.normal()?;
            r.op(0x68)?;
            r.op(0x68)?;
            json!({"kind":"branch","template":"guardian_slot_pending","keys":{"disposer":a,"challenger":c,"guardian":g},"delay_blocks":d})
        } else {
            let b = r.normal()?;
            r.op(0x68)?;
            if a.is_string() && b.is_string() {
                json!({"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":a,"grantee":b}})
            } else if a["m"] == 2 && a["pks"].as_array().is_some_and(|x| x.len() == 2) {
                json!({"kind":"branch","template":"arbiter_or_both","keys":{"a":a["pks"][0],"b":a["pks"][1],"arbiter":b}})
            } else {
                json!({"kind":"branch","template":"either_of_2","keys":{"a":a,"b":b}})
            }
        }
    } else {
        let (a, verify) = r.clause()?;
        if verify {
            let b = r.normal()?;
            json!({"kind":"branch","template":"both_of_2","keys":{"a":a,"b":b}})
        } else if a.is_string() {
            if !r.0.is_empty() {
                return None;
            }
            return Some(a);
        } else {
            json!({"kind":"multisig","m":a["m"],"pks":a["pks"]})
        }
    };
    if !r.0.is_empty() || compile(&v).ok()?.1 != ws {
        return None;
    }
    Some(v)
}
fn der(sig: &[u8]) -> bool {
    if !(9..=73).contains(&sig.len())
        || sig.last() != Some(&1)
        || sig[0] != 0x30
        || sig[1] as usize != sig.len() - 3
    {
        return false;
    }
    let mut r = Reader(&sig[2..sig.len() - 1]);
    for _ in 0..2 {
        if r.byte() != Some(2) {
            return false;
        }
        let Some(len) = r.byte() else { return false };
        let Some(v) = r.take(len as usize) else {
            return false;
        };
        if v.is_empty() || v[0] & 0x80 != 0 || v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            return false;
        }
    }
    r.0.is_empty()
}
fn sigs(c: &Value, w: &[Vec<u8>]) -> bool {
    if c.is_string() {
        w.len() == 1 && der(&w[0])
    } else {
        w.len() == c["m"].as_u64().unwrap_or(0) as usize + 1
            && w[0].is_empty()
            && w[1..].iter().all(|s| der(s))
    }
}
/// SegWit v0 evaluates OP_IF as Script CastToBool, including negative zero.
pub fn selector(bytes: &[u8]) -> Option<bool> {
    (bytes.len() <= 520).then(|| {
        bytes
            .iter()
            .enumerate()
            .any(|(i, b)| *b != 0 && !(i + 1 == bytes.len() && *b == 0x80))
    })
}
fn stack(policy: &Value, w: &[Vec<u8>], sequence: Option<u64>) -> bool {
    if policy.is_string() || policy["kind"] == "multisig" {
        return sigs(policy, w);
    }
    let k = &policy["keys"];
    let Some((sel, rest)) = w.split_last() else {
        return false;
    };
    match policy["template"].as_str() {
        Some("single_use_1_of_2") => match selector(sel) {
            Some(true) => sigs(&k["issuer"], rest),
            Some(false) => sigs(&k["grantee"], rest),
            _ => false,
        },
        Some("either_of_2") => match selector(sel) {
            Some(true) => sigs(&k["a"], rest),
            Some(false) => sigs(&k["b"], rest),
            _ => false,
        },
        Some("arbiter_or_both") => match selector(sel) {
            Some(true) => sigs(&json!({"m":2}), rest),
            Some(false) => sigs(&k["arbiter"], rest),
            _ => false,
        },
        Some("both_of_2") => {
            let n = k["b"]["m"].as_u64().unwrap_or_default() as usize + 1;
            w.split_at_checked(n)
                .is_some_and(|(b, a)| sigs(&k["b"], b) && sigs(&k["a"], a))
        }
        Some("guardian_slot_pending") => match selector(sel) {
            Some(true) => sigs(&k["disposer"], rest),
            Some(false) => match rest.split_last() {
                Some((inner, items)) => match selector(inner) {
                    Some(true) => sigs(&k["challenger"], items),
                    Some(false) => {
                        sigs(&k["guardian"], items)
                            && sequence.is_some_and(|s| {
                                s <= u32::MAX as u64
                                    && s & 0x80400000 == 0
                                    && s & 65535
                                        >= policy["delay_blocks"].as_u64().unwrap_or(u64::MAX)
                            })
                    }
                    _ => false,
                },
                None => false,
            },
            _ => false,
        },
        _ => false,
    }
}
pub(super) fn input_ok(chain: &Value, input: &Value) -> bool {
    fn check(chain: &Value, i: &Value) -> Option<bool> {
        if i["script_sig_hex"].as_str() != Some("") {
            return None;
        }
        let prev = super::output(
            &chain["txs"][i["prev_txid"].as_str()?],
            i["prev_vout"].as_u64()?,
        );
        let authoritative = prev.and_then(|p| p["script_pubkey_hex"].as_str());
        let hint = i["prevout_script_pubkey_hex"].as_str();
        if let (Some(a), Some(b)) = (authoritative, hint) {
            if a != b {
                return None;
            }
        }
        let mut spk = hex::decode(authoritative.or(hint)?).ok()?;
        if !native(&spk) {
            spk = hex::decode(name_prefix_raw(&spk).ok()?["trailing_script_pubkey"].as_str()?)
                .ok()?;
        }
        if !native(&spk) {
            return None;
        }
        let w: Vec<Vec<u8>> = i["witness"]
            .as_array()?
            .iter()
            .map(|v| hex::decode(v.as_str()?).ok())
            .collect::<Option<_>>()?;
        let (last, items) = w.split_last()?;
        match spk[1] {
            20 => Some(
                items.len() == 1 && der(&items[0]) && valid_key(last) && hash160(last) == spk[2..],
            ),
            32 => Some(
                !items.is_empty()
                    && Sha256::digest(last)[..] == spk[2..]
                    && stack(&recover(last)?, items, i["sequence"].as_u64()),
            ),
            _ => None,
        }
    }
    check(chain, input) == Some(true)
}
