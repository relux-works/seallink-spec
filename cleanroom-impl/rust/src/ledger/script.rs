use super::*;
use ripemd::Ripemd160;
use std::collections::HashSet;

pub(super) fn native_v0(spk: &[u8]) -> bool {
    matches!(spk, [0, 20, hash @ ..] if hash.len() == 20)
        || matches!(spk, [0, 32, hash @ ..] if hash.len() == 32)
}
pub(super) fn hash160(bytes: &[u8]) -> Vec<u8> {
    Ripemd160::digest(Sha256::digest(bytes)).to_vec()
}
fn take<'a>(s: &mut &'a [u8], n: usize) -> R<&'a [u8]> {
    let (a, b) = s.split_at_checked(n).ok_or(SCRIPT)?;
    *s = b;
    Ok(a)
}
fn push<'a>(s: &mut &'a [u8]) -> R<&'a [u8]> {
    let n = match take(s, 1)?[0] {
        n @ 0..=75 => n as usize,
        76 => {
            let n = take(s, 1)?[0] as usize;
            if n < 76 {
                return Err(SCRIPT);
            }
            n
        }
        77 => {
            let n = u16::from_le_bytes(take(s, 2)?.try_into().unwrap()) as usize;
            if !(256..=1023).contains(&n) {
                return Err(SCRIPT);
            }
            n
        }
        _ => return Err(SCRIPT),
    };
    take(s, n)
}
pub(super) fn strip_name(spk: &[u8]) -> R<(&[u8], Vec<&[u8]>)> {
    let mut s = spk;
    let (argc, cleanup): (usize, &[u8]) = match take(&mut s, 1)?[0] {
        0x51 => (1, &[0x6d]),
        0x52 => (3, &[0x6d, 0x6d]),
        0x53 => (2, &[0x6d, 0x75]),
        _ => return Err(SCRIPT),
    };
    let args: Vec<_> = (0..argc).map(|_| push(&mut s)).collect::<R<_>>()?;
    if (argc == 1 && args[0].len() != 20)
        || take(&mut s, cleanup.len())? != cleanup
        || !native_v0(s)
    {
        return Err(SCRIPT);
    }
    Ok((s, args))
}
pub fn parse_name(spk: &[u8]) -> R<Value> {
    let (tail, args) = strip_name(spk)?;
    let utf = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "NAME_VALUE_INVALID")
    };
    let mut parsed = match args.as_slice() {
        [hash] => json!({"op":"NAME_NEW","hash20":hex(hash)}),
        [name, value] => json!({"op":"NAME_UPDATE","name":utf(name)?,"value":utf(value)?}),
        [name, rand, value] => {
            json!({"op":"NAME_FIRSTUPDATE","name":utf(name)?,"rand":hex(rand),"value":utf(value)?})
        }
        _ => return Err(SCRIPT),
    };
    parsed["trailing_script_pubkey"] = json!(hex(tail));
    Ok(parsed)
}
pub(super) fn script_number(n: u64) -> R<Vec<u8>> {
    if !(1..=65535).contains(&n) {
        return Err(SCRIPT);
    }
    if n <= 16 {
        return Ok(vec![0x50 + n as u8]);
    }
    let mut bytes = vec![n as u8];
    if n >= 256 {
        bytes.push((n >> 8) as u8)
    }
    if bytes.last().unwrap() & 0x80 != 0 {
        bytes.push(0)
    }
    bytes.insert(0, bytes.len() as u8);
    Ok(bytes)
}
struct Compiler {
    used: HashSet<Vec<u8>>,
}
impl Compiler {
    fn key(&mut self, v: &Value) -> R<Vec<u8>> {
        let key = unhex(v.as_str().ok_or(SCRIPT)?).ok_or("WIRE_KEY")?;
        if key.len() != 33
            || !matches!(key[0], 2 | 3)
            || k256::PublicKey::from_sec1_bytes(&key).is_err()
        {
            return Err("WIRE_KEY");
        }
        if !self.used.insert(key[1..].to_vec()) {
            return Err(SCRIPT);
        }
        Ok(key)
    }
    fn multisig(
        &mut self,
        pks: &[Value],
        m: u64,
        min: usize,
        max: usize,
        verify: bool,
    ) -> R<Vec<u8>> {
        let n = pks.len();
        if !(min..=max).contains(&n) || m == 0 || m > n as u64 {
            return Err(SCRIPT);
        }
        let mut script = vec![0x50 + m as u8];
        let mut prev = Vec::new();
        for pk in pks {
            let key = self.key(pk)?;
            if key <= prev {
                return Err(SCRIPT);
            }
            script.push(33);
            script.extend_from_slice(&key);
            prev = key;
        }
        script.extend([0x50 + n as u8, if verify { 0xaf } else { 0xae }]);
        Ok(script)
    }
    fn clause(&mut self, spec: &Value, verify: bool, allow_multi: bool) -> R<Vec<u8>> {
        if spec.is_string() {
            let mut out = vec![33];
            out.extend(self.key(spec)?);
            out.push(if verify { 0xad } else { 0xac });
            return Ok(out);
        }
        if !allow_multi || spec.as_object().is_none_or(|m| m.len() != 2) {
            return Err(SCRIPT);
        }
        self.multisig(
            spec["pks"].as_array().ok_or(SCRIPT)?,
            spec["m"].as_u64().ok_or(SCRIPT)?,
            2,
            5,
            verify,
        )
    }
}
pub fn compile(p: &Value) -> R<(Vec<u8>, Vec<u8>)> {
    let mut c = Compiler {
        used: HashSet::new(),
    };
    let obj = p.as_object().ok_or(SCRIPT)?;
    let script = match p["kind"].as_str() {
        Some("key") if obj.len() == 2 => {
            let mut spk = vec![0, 20];
            spk.extend(hash160(&c.key(&p["pk"])?));
            return Ok((spk, vec![]));
        }
        Some("multisig") if obj.len() == 3 => c.multisig(
            p["pks"].as_array().ok_or(SCRIPT)?,
            p["m"].as_u64().ok_or(SCRIPT)?,
            1,
            15,
            false,
        )?,
        Some("branch") => {
            let k = p["keys"].as_object().ok_or(SCRIPT)?;
            let template = p["template"].as_str().ok_or(SCRIPT)?;
            let mut out = Vec::new();
            if obj.len()
                != if template == "guardian_slot_pending" {
                    4
                } else {
                    3
                }
            {
                return Err(SCRIPT);
            }
            let get = |key: &str| k.get(key).ok_or(SCRIPT);
            match template {
                "either_of_2" | "both_of_2" | "arbiter_or_both" => {
                    if k.len() != if template == "arbiter_or_both" { 3 } else { 2 } {
                        return Err(SCRIPT);
                    }
                    let (a, b) = (get("a")?, get("b")?);
                    // BranchKeySpec contains only ASCII keys, integers, arrays, and objects.
                    if serde_json::to_vec(a).map_err(|_| SCRIPT)?
                        >= serde_json::to_vec(b).map_err(|_| SCRIPT)?
                    {
                        return Err(SCRIPT);
                    }
                    if a.is_string() && b.is_string() {
                        if template == "arbiter_or_both" {
                            out.push(0x63)
                        }
                        out.extend(c.multisig(
                            &[a.clone(), b.clone()],
                            if template == "either_of_2" { 1 } else { 2 },
                            2,
                            2,
                            false,
                        )?);
                        if template == "arbiter_or_both" {
                            out.push(0x67);
                            out.extend(c.clause(get("arbiter")?, false, true)?);
                            out.push(0x68)
                        }
                    } else if template == "either_of_2" {
                        out.push(0x63);
                        out.extend(c.clause(a, false, true)?);
                        out.push(0x67);
                        out.extend(c.clause(b, false, true)?);
                        out.push(0x68)
                    } else if template == "both_of_2" {
                        out.extend(c.clause(a, true, true)?);
                        out.extend(c.clause(b, false, true)?);
                    } else {
                        return Err(SCRIPT);
                    }
                }
                "single_use_1_of_2" if k.len() == 2 => {
                    out.push(0x63);
                    out.extend(c.clause(get("issuer")?, false, false)?);
                    out.push(0x67);
                    out.extend(c.clause(get("grantee")?, false, false)?);
                    out.push(0x68)
                }
                "guardian_slot_pending" if k.len() == 3 => {
                    out.push(0x63);
                    out.extend(c.clause(get("disposer")?, false, true)?);
                    out.extend([0x67, 0x63]);
                    out.extend(c.clause(get("challenger")?, false, true)?);
                    out.push(0x67);
                    out.extend(script_number(p["delay_blocks"].as_u64().ok_or(SCRIPT)?)?);
                    out.extend([0xb2, 0x75]);
                    out.extend(c.clause(get("guardian")?, false, false)?);
                    out.extend([0x68, 0x68]);
                }
                _ => return Err(SCRIPT),
            }
            out
        }
        _ => return Err(SCRIPT),
    };
    let mut spk = vec![0, 32];
    spk.extend(Sha256::digest(&script));
    Ok((spk, script))
}
