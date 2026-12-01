// CompactSize, bounded transaction decoding and BIP-143 serialization.
use super::*;
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use ripemd::{Digest, Ripemd160};

pub(super) struct Input {
    pub(super) prev: [u8; 32],
    pub(super) vout: u32,
    pub(super) script: Vec<u8>,
    seq: u32,
    pub(super) wit: Vec<Vec<u8>>,
}
pub(super) struct Output {
    pub(super) value: u64,
    pub(super) script: Vec<u8>,
}
pub(super) struct Tx {
    pub(super) ver: u32,
    pub(super) vin: Vec<Input>,
    pub(super) vout: Vec<Output>,
    lock: u32,
    pub(super) segwit: bool,
    pub(super) id: [u8; 32],
    pub(super) wid: [u8; 32],
    pub(super) size: usize,
    pub(super) stripped_len: usize,
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(BAD)?;
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn size(&mut self) -> R<usize> {
        let n = match self.take(1)?[0] {
            253 => {
                let n = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
                ensure(n >= 253)?;
                u64::from(n)
            }
            254 => {
                let n = self.u32()?;
                ensure(n > 65535)?;
                u64::from(n)
            }
            255 => {
                let n = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
                ensure(n > u32::MAX.into())?;
                n
            }
            n => u64::from(n),
        };
        // Every item subsequently consumed has at least one serialized byte.
        ensure(n <= self.0.len() as u64)?;
        Ok(n as usize)
    }
    fn blob(&mut self) -> R<Vec<u8>> {
        let n = self.size()?;
        Ok(self.take(n)?.to_vec())
    }
}
fn compact(out: &mut Vec<u8>, n: usize) {
    if n < 253 {
        out.push(n as u8)
    } else if n <= 65535 {
        out.push(253);
        out.extend((n as u16).to_le_bytes())
    } else {
        out.push(254);
        out.extend((n as u32).to_le_bytes())
    }
}
fn blob(out: &mut Vec<u8>, data: &[u8]) {
    compact(out, data.len());
    out.extend(data);
}
fn outpoint(out: &mut Vec<u8>, v: &Input) {
    out.extend(v.prev);
    out.extend(v.vout.to_le_bytes())
}
fn output(out: &mut Vec<u8>, v: &Output) {
    out.extend(v.value.to_le_bytes());
    blob(out, &v.script)
}
impl Tx {
    pub(super) fn from(raw: &[u8]) -> R<Self> {
        let mut c = Cursor(raw);
        let ver = c.u32()?;
        let segwit = c.0.starts_with(&[0, 1]);
        if segwit {
            c.take(2)?;
        }
        let before = c.0;
        let n = c.size()?;
        let mut vin = Vec::new();
        for _ in 0..n {
            vin.push(Input {
                prev: c.take(32)?.try_into().unwrap(),
                vout: c.u32()?,
                script: c.blob()?,
                seq: c.u32()?,
                wit: Vec::new(),
            });
        }
        let n = c.size()?;
        let mut vout = Vec::new();
        for _ in 0..n {
            vout.push(Output {
                value: u64::from_le_bytes(c.take(8)?.try_into().unwrap()),
                script: c.blob()?,
            });
        }
        let mut stripped = ver.to_le_bytes().to_vec();
        stripped.extend(&before[..before.len() - c.0.len()]);
        if segwit {
            for i in &mut vin {
                for _ in 0..c.size()? {
                    i.wit.push(c.blob()?);
                }
            }
            ensure(vin.iter().any(|v| !v.wit.is_empty()))?;
        }
        let lock = c.u32()?;
        stripped.extend(lock.to_le_bytes());
        ensure(c.0.is_empty())?;
        Ok(Self {
            ver,
            vin,
            vout,
            lock,
            segwit,
            id: dhash(&stripped),
            wid: dhash(raw),
            size: raw.len(),
            stripped_len: stripped.len(),
        })
    }
    fn sighash(&self, idx: usize, script: &[u8], value: u64, flag: u8) -> [u8; 32] {
        let base = flag & 31;
        let acp = flag & 128 != 0;
        let mut b = Vec::new();
        for v in &self.vin {
            outpoint(&mut b, v)
        }
        let prev = if acp { [0; 32] } else { dhash(&b) };
        b.clear();
        for v in &self.vin {
            b.extend(v.seq.to_le_bytes())
        }
        let seq = if acp || matches!(base, 2 | 3) {
            [0; 32]
        } else {
            dhash(&b)
        };
        b.clear();
        let outputs = if base == 3 {
            if let Some(v) = self.vout.get(idx) {
                output(&mut b, v);
                dhash(&b)
            } else {
                [0; 32]
            }
        } else if base == 2 {
            [0; 32]
        } else {
            for v in &self.vout {
                output(&mut b, v)
            }
            dhash(&b)
        };
        let v = &self.vin[idx];
        let mut msg = Vec::new();
        msg.extend(self.ver.to_le_bytes());
        msg.extend(prev);
        msg.extend(seq);
        outpoint(&mut msg, v);
        blob(&mut msg, script);
        msg.extend(value.to_le_bytes());
        msg.extend(v.seq.to_le_bytes());
        msg.extend(outputs);
        msg.extend(self.lock.to_le_bytes());
        msg.extend(u32::from(flag).to_le_bytes());
        dhash(&msg)
    }

    pub(super) fn authenticate(
        &self,
        idx: usize,
        out: &Output,
        program: &[u8],
    ) -> R<(Value, bool)> {
        let vin = &self.vin[idx];
        ensure(vin.script.is_empty())?;
        let wit = &vin.wit;
        let (policy, script, sigs, pks) = match program {
            [0, 20, ..] if program.len() == 22 && wit.len() == 2 => {
                let pk = &wit[1];
                ensure(hash160(pk) == program[2..])?;
                (
                    json!({"kind":"key","pk":wire::hex(pk)}),
                    [&[0x76, 0xa9, 20][..], &program[2..], &[0x88, 0xac]].concat(),
                    &wit[..1],
                    vec![pk.as_slice()],
                )
            }
            [0, 32, ..] if program.len() == 34 && wit.len() >= 3 => {
                let ws = wit.last().ok_or(BAD)?;
                ensure(!ws.is_empty() && wire::sha(ws) == program[2..] && wit[0].is_empty())?;
                let m = ws[0].checked_sub(0x50).ok_or(BAD)?;
                let n = ws
                    .get(ws.len().checked_sub(2).ok_or(BAD)?)
                    .ok_or(BAD)?
                    .checked_sub(0x50)
                    .ok_or(BAD)?;
                ensure(
                    m > 0
                        && m <= n
                        && n <= 15
                        && wit.len() == usize::from(m) + 2
                        && ws.len() == usize::from(n) * 34 + 3
                        && ws.last() == Some(&0xae),
                )?;
                let mut pks = Vec::new();
                for pk in ws[1..ws.len() - 2].chunks_exact(34) {
                    ensure(pk[0] == 33)?;
                    pks.push(&pk[1..]);
                }
                let keys = pks.iter().map(|k| wire::hex(k)).collect::<Vec<_>>();
                (
                    json!({"kind":"multisig","m":m,"pks":keys}),
                    ws.clone(),
                    &wit[1..wit.len() - 1],
                    pks,
                )
            }
            _ => return Err(BAD),
        };
        ensure(script_policy(&policy)? == program)?;
        let mut all = true;
        let mut keys = pks.into_iter();
        for raw in sigs {
            let (&flag, der) = raw.split_last().ok_or(BAD)?;
            let sig = Signature::from_der(der).map_err(|_| BAD)?;
            ensure(sig.to_der().as_bytes() == der)?;
            let canonical = sig.normalize_s().unwrap_or(sig);
            let digest = self.sighash(idx, &script, out.value, flag);
            ensure(keys.by_ref().any(|pk| {
                VerifyingKey::from_sec1_bytes(pk)
                    .is_ok_and(|k| k.verify_prehash(&digest, &canonical).is_ok())
            }))?;
            all &= flag == 1;
        }
        Ok((policy, all))
    }
}
pub(super) fn hash160(b: &[u8]) -> [u8; 20] {
    Ripemd160::digest(wire::sha(b)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_binds_transaction_id_and_rejects_surplus_bytes() {
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.push(1);
        raw.extend([0u8; 32]);
        raw.extend(2u32.to_le_bytes());
        raw.extend([0, 0xff, 0xff, 0xff, 0xff, 1]);
        raw.extend(1000u64.to_le_bytes());
        raw.extend([1, 0x51, 0, 0, 0, 0]);
        let id = Tx::from(&raw).unwrap().id;
        raw[47] ^= 1;
        assert_ne!(Tx::from(&raw).unwrap().id, id);
        raw.push(0);
        assert!(Tx::from(&raw).is_err());
    }
}
