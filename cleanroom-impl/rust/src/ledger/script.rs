use super::*;
use std::collections::HashSet;

pub(super) fn csv(delay: u64) -> R<Vec<u8>> {
    match delay {
        1..=16 => Ok(vec![0x50 + delay as u8]),
        17..=65535 => {
            let mut n = (delay as u16).to_le_bytes().to_vec();
            if n[1] == 0 {
                n.pop();
            }
            if n.last().is_some_and(|v| v & 0x80 != 0) {
                n.push(0);
            }
            n.insert(0, n.len() as u8);
            Ok(n)
        }
        _ => Err(SCRIPT),
    }
}

fn point(value: &Value) -> R<Vec<u8>> {
    let pk = bytes(value, "WIRE_KEY")?;
    if pk.len() != 33 || !matches!(pk[0], 2 | 3) || k256::PublicKey::from_sec1_bytes(&pk).is_err() {
        return Err("WIRE_KEY");
    }
    Ok(pk)
}

#[derive(Default)]
struct Builder {
    script: Vec<u8>,
    xs: HashSet<[u8; 32]>,
}

impl Builder {
    fn key(&mut self, value: &Value) -> R<()> {
        let pk = point(value)?;
        if !self.xs.insert(pk[1..].try_into().map_err(|_| SCRIPT)?) {
            return Err(SCRIPT);
        }
        self.script.push(33);
        self.script.extend(pk);
        Ok(())
    }
    fn multi(&mut self, policy: &Value, min: usize, max: usize, verify: bool) -> R<()> {
        let keys = policy["pks"].as_array().ok_or(SCRIPT)?;
        let m = policy["m"].as_u64().ok_or(SCRIPT)?;
        if !(min..=max).contains(&keys.len())
            || !(1..=keys.len() as u64).contains(&m)
            || keys.windows(2).any(|p| p[0].as_str() >= p[1].as_str())
        {
            return Err(SCRIPT);
        }
        self.script.push(0x50 + m as u8);
        for k in keys {
            self.key(k)?;
        }
        self.script
            .extend([0x50 + keys.len() as u8, 0xae + u8::from(verify)]);
        Ok(())
    }
    fn clause(&mut self, k: &Value, verify: bool) -> R<()> {
        if k.is_object() {
            if k.as_object().unwrap().len() != 2 {
                return Err(SCRIPT);
            }
            self.multi(k, 2, 5, verify)
        } else {
            self.key(k)?;
            self.script.push(0xac + u8::from(verify));
            Ok(())
        }
    }
    fn pair(&mut self, keys: &Value, template: &str) -> R<()> {
        let (a, b) = (&keys["a"], &keys["b"]);
        let compact = a.is_string() && b.is_string();
        if a.to_string() >= b.to_string() {
            return Err(SCRIPT);
        }
        if template == "arbiter_or_both" || compact {
            if !compact {
                return Err(SCRIPT);
            }
            if template == "arbiter_or_both" {
                self.script.push(0x63);
            }
            self.script.push(if template == "either_of_2" {
                0x51
            } else {
                0x52
            });
            self.key(a)?;
            self.key(b)?;
            self.script.extend([0x52, 0xae]);
            if template == "arbiter_or_both" {
                self.script.push(0x67);
                self.clause(&keys["arbiter"], false)?;
                self.script.push(0x68);
            }
        } else if template == "both_of_2" {
            self.clause(a, true)?;
            self.clause(b, false)?;
        } else {
            self.script.push(0x63);
            self.clause(a, false)?;
            self.script.push(0x67);
            self.clause(b, false)?;
            self.script.push(0x68);
        }
        Ok(())
    }
}

pub fn compile(p: &Value) -> R<(Vec<u8>, Vec<u8>)> {
    let mut b = Builder::default();
    let fields = p.as_object().ok_or(SCRIPT)?.len();
    match p["kind"].as_str() {
        Some("key") if fields == 2 => {
            let pk = point(&p["pk"])?;
            return Ok(([&[0, 20][..], &hash160(&pk)].concat(), Vec::new()));
        }
        Some("multisig") if fields == 3 => b.multi(p, 1, 15, false)?,
        Some("branch") => {
            let keys = &p["keys"];
            let slots = keys.as_object().ok_or(SCRIPT)?.len();
            match p["template"].as_str().ok_or(SCRIPT)? {
                t @ ("either_of_2" | "both_of_2" | "arbiter_or_both")
                    if fields == 3 && slots == 2 + usize::from(t == "arbiter_or_both") =>
                {
                    b.pair(keys, t)?
                }
                "single_use_1_of_2" if fields == 3 && slots == 2 => {
                    b.script.push(0x63);
                    b.key(&keys["issuer"])?;
                    b.script.extend([0xac, 0x67]);
                    b.key(&keys["grantee"])?;
                    b.script.extend([0xac, 0x68]);
                }
                "guardian_slot_pending" if fields == 4 && slots == 3 => {
                    b.script.push(0x63);
                    b.clause(&keys["disposer"], false)?;
                    b.script.extend([0x67, 0x63]);
                    b.clause(&keys["challenger"], false)?;
                    b.script.push(0x67);
                    b.script
                        .extend(csv(p["delay_blocks"].as_u64().ok_or(SCRIPT)?)?);
                    b.script.extend([0xb2, 0x75]);
                    b.key(&keys["guardian"])?;
                    b.script.extend([0xac, 0x68, 0x68]);
                }
                _ => return Err(SCRIPT),
            }
        }
        _ => return Err(SCRIPT),
    }
    Ok((
        [&[0, 32][..], &Sha256::digest(&b.script)[..]].concat(),
        b.script,
    ))
}

fn push<'a>(input: &mut &'a [u8]) -> R<&'a [u8]> {
    let (&opcode, rest) = input.split_first().ok_or(SCRIPT)?;
    let (len, payload) = match opcode {
        0..=75 => (opcode as usize, rest),
        76 if rest.first().is_some_and(|x| *x >= 76) => (rest[0] as usize, &rest[1..]),
        77 if rest.len() >= 2 => {
            let n = u16::from_le_bytes([rest[0], rest[1]]);
            if !(256..=1023).contains(&n) {
                return Err(SCRIPT);
            }
            (n as usize, &rest[2..])
        }
        _ => return Err(SCRIPT),
    };
    let (arg, tail) = payload.split_at_checked(len).ok_or(SCRIPT)?;
    *input = tail;
    Ok(arg)
}

// Preserve raw name and value bytes when only the spending program is needed.
struct NameScript<'a> {
    op: u8,
    name: &'a [u8],
    value: &'a [u8],
    other: &'a [u8],
    tail: &'a [u8],
}

fn split_name(script: &[u8]) -> R<NameScript<'_>> {
    let (&op, mut rest) = script.split_first().ok_or(SCRIPT)?;
    let mut name = &[][..];
    let mut other = &[][..];
    let mut value = &[][..];
    let cleanup: &[u8] = match op {
        0x51 => {
            other = push(&mut rest)?;
            if other.len() != 20 {
                return Err(SCRIPT);
            }
            &[0x6d]
        }
        0x52 => {
            name = push(&mut rest)?;
            other = push(&mut rest)?;
            value = push(&mut rest)?;
            &[0x6d, 0x6d]
        }
        0x53 => {
            name = push(&mut rest)?;
            value = push(&mut rest)?;
            &[0x6d, 0x75]
        }
        _ => return Err(SCRIPT),
    };
    let tail = rest.strip_prefix(cleanup).ok_or(SCRIPT)?;
    if !is_v0(tail) {
        return Err(SCRIPT);
    }
    Ok(NameScript {
        op,
        name,
        value,
        other,
        tail,
    })
}

pub(super) fn is_v0(s: &[u8]) -> bool {
    matches!(
        (s.len(), s.get(..2)),
        (22, Some([0, 20])) | (34, Some([0, 32]))
    )
}

pub(super) fn program(s: &[u8]) -> R<&[u8]> {
    if is_v0(s) {
        return Ok(s);
    }
    Ok(split_name(s)?.tail)
}

pub fn parse_name(s: &[u8]) -> R<Value> {
    let n = split_name(s)?;
    let mut v = if n.op == 0x51 {
        json!({"op":"NAME_NEW","hash20":hex(n.other)})
    } else {
        let mut v = json!({"op": if n.op==0x52 {"NAME_FIRSTUPDATE"} else {"NAME_UPDATE"},
            "name":std::str::from_utf8(n.name).map_err(|_|SCRIPT)?,
            "value":std::str::from_utf8(n.value).map_err(|_|"NAME_VALUE_INVALID")?});
        if n.op == 0x52 {
            v["rand"] = json!(hex(n.other));
        }
        v
    };
    v["trailing_script_pubkey"] = json!(hex(n.tail));
    Ok(v)
}

pub fn decode_frame(s: &[u8]) -> R<Option<Value>> {
    if s.starts_with(b"\x6a\x05SLSC") {
        return Ok(None);
    }
    if !(9..=83).contains(&s.len())
        || !s.starts_with(b"\x6a\x05SLNK")
        || !(1..=75).contains(&s[7])
        || s[7] as usize != s.len() - 8
    {
        return Err(FRAME);
    }
    let a = s[6];
    let action = format!("0x{a:02x}");
    if (0x15..=0x1f).contains(&a) {
        return Ok(Some(
            json!({"action":action,"critical_scope":"forward_only"}),
        ));
    }
    if !(1..=0x2f).contains(&a) || a == 6 || s[8] != 1 || s.len() < 42 {
        return Err(FRAME);
    }
    let mut obj =
        json!({"action":action,"version":1,"commitment":hex(&s[9..41]),"loc_type":"0x00"});
    match a {
        0x0b if s.len() == 50 && s[49] == 0 => {
            obj["h_c"] = json!(u64::from_le_bytes(s[41..49].try_into().unwrap()));
        }
        0x13 if s.len() == 80 && s[79] == 0 => {
            obj["b2_reg_txid"] = json!(hex(&s[41..73]));
            obj["b2_reg_vout"] = json!(u16::from_le_bytes([s[73], s[74]]));
            obj["delay_blocks"] = json!(u32::from_le_bytes(s[75..79].try_into().unwrap()));
        }
        0x0b | 0x13 => return Err(FRAME),
        _ => {
            let loc = s[41];
            if loc > 5
                || s.len() != if loc == 0 { 42 } else { 74 }
                || loc == 2 && a != 2
                || loc != 0 && matches!(a, 0x0e | 0x10 | 0x11)
            {
                return Err(FRAME);
            }
            obj["loc_type"] = json!(format!("0x{loc:02x}"));
            if loc != 0 {
                obj["pointer"] = json!(hex(&s[42..]));
            }
            if a >= 0x20 {
                obj["advisory"] = json!(true);
            }
        }
    }
    Ok(Some(obj))
}
