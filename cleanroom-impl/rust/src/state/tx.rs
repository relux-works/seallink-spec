use super::{check, dsha, Result, INVALID};
use crate::wire::{hex, sha};
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use ripemd::{Digest, Ripemd160};
use serde_json::{json, Value};

pub(super) fn hash160(data: &[u8]) -> Vec<u8> {
    Ripemd160::digest(sha(data)).to_vec()
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (out, rest) = self.0.split_at_checked(n).ok_or(INVALID)?;
        self.0 = rest;
        Ok(out)
    }
    fn le32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn le64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn count(&mut self) -> Result<usize> {
        let tag = self.take(1)?[0];
        let n = match tag {
            0xfd => {
                let n = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
                check(n >= 253)?;
                u64::from(n)
            }
            0xfe => {
                let n = self.le32()?;
                check(n > 0xffff)?;
                u64::from(n)
            }
            0xff => {
                let n = self.le64()?;
                check(n > 0xffff_ffff)?;
                n
            }
            n => n as u64,
        };
        let n = usize::try_from(n).map_err(|_| INVALID)?;
        check(n <= self.0.len())?;
        Ok(n)
    }
    fn blob(&mut self) -> Result<&'a [u8]> {
        let n = self.count()?;
        self.take(n)
    }
}

fn varint(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=252 => out.push(n as u8),
        253..=65535 => {
            out.push(253);
            out.extend((n as u16).to_le_bytes())
        }
        _ => {
            out.push(254);
            out.extend((n as u32).to_le_bytes())
        }
    }
}

pub(super) struct Input<'a> {
    pub hash: &'a [u8],
    pub index: u32,
    pub script: &'a [u8],
    sequence: u32,
    pub witness: Vec<&'a [u8]>,
}
pub(super) struct Output<'a> {
    pub amount: u64,
    pub script: &'a [u8],
    serialized: &'a [u8],
}
pub(super) struct Tx<'a> {
    pub version: u32,
    pub vin: Vec<Input<'a>>,
    pub vout: Vec<Output<'a>>,
    pub stripped: Vec<u8>,
    pub segwit: bool,
    locktime: u32,
}

impl<'a> Tx<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let mut r = Reader(data);
        let version = r.le32()?;
        let segwit = r.0.starts_with(&[0, 1]);
        if segwit {
            r.take(2)?;
        }
        let after_marker = r.0;
        let inputs = r.count()?;
        check(inputs > 0 && inputs <= r.0.len() / 41)?;
        let mut vin = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            vin.push(Input {
                hash: r.take(32)?,
                index: r.le32()?,
                script: r.blob()?,
                sequence: r.le32()?,
                witness: Vec::new(),
            });
        }
        let outputs = r.count()?;
        check(outputs <= r.0.len() / 9)?;
        let mut vout = Vec::with_capacity(outputs);
        for _ in 0..outputs {
            let start = r.0;
            let amount = r.le64()?;
            let script = r.blob()?;
            vout.push(Output {
                amount,
                script,
                serialized: &start[..start.len() - r.0.len()],
            });
        }
        let mut stripped = version.to_le_bytes().to_vec();
        stripped.extend_from_slice(&after_marker[..after_marker.len() - r.0.len()]);
        if segwit {
            for input in &mut vin {
                for _ in 0..r.count()? {
                    input.witness.push(r.blob()?);
                }
            }
            check(vin.iter().any(|i| !i.witness.is_empty()))?;
        }
        let locktime = r.le32()?;
        check(r.0.is_empty())?;
        stripped.extend(locktime.to_le_bytes());
        Ok(Self {
            version,
            vin,
            vout,
            stripped,
            segwit,
            locktime,
        })
    }

    fn sighash(&self, ix: usize, amount: u64, script: &[u8], flag: u8) -> [u8; 32] {
        let mode = flag & 31;
        let anyone = flag & 128 != 0;
        let mut buf = self.version.to_le_bytes().to_vec();
        let mut prevouts = Vec::new();
        let mut seq = Vec::new();
        for i in &self.vin {
            prevouts.extend(i.hash);
            prevouts.extend(i.index.to_le_bytes());
            seq.extend(i.sequence.to_le_bytes());
        }
        buf.extend(if anyone { [0; 32] } else { dsha(&prevouts) });
        buf.extend(if anyone || mode == 2 || mode == 3 {
            [0; 32]
        } else {
            dsha(&seq)
        });
        let input = &self.vin[ix];
        buf.extend(input.hash);
        buf.extend(input.index.to_le_bytes());
        varint(script.len(), &mut buf);
        buf.extend(script);
        buf.extend(amount.to_le_bytes());
        buf.extend(input.sequence.to_le_bytes());
        buf.extend(match mode {
            2 => [0; 32],
            3 => self.vout.get(ix).map_or([0; 32], |o| dsha(o.serialized)),
            _ => {
                let bytes = self
                    .vout
                    .iter()
                    .flat_map(|o| o.serialized.iter().copied())
                    .collect::<Vec<_>>();
                dsha(&bytes)
            }
        });
        buf.extend(self.locktime.to_le_bytes());
        buf.extend(u32::from(flag).to_le_bytes());
        dsha(&buf)
    }

    /// Extract the spending policy from the chain witness, bind it to the prevout
    /// program, then verify signatures exactly in CHECKMULTISIG key order.
    pub fn verify_spend(&self, ix: usize, prevout: &Output, spk: &[u8]) -> Result<(Value, bool)> {
        let i = self.vin.get(ix).ok_or(INVALID)?;
        check(i.script.is_empty())?;
        let last = *i.witness.last().ok_or(INVALID)?;
        let (policy, keys, stack, script) = match spk {
            [0, 20, pkh @ ..] if pkh.len() == 20 => {
                check(i.witness.len() == 2 && last.len() == 33 && hash160(last) == pkh)?;
                let mut code = vec![0x76, 0xa9, 0x14];
                code.extend(pkh);
                code.extend([0x88, 0xac]);
                (
                    json!({"kind":"key","pk":hex(last)}),
                    vec![last],
                    &i.witness[..1],
                    code,
                )
            }
            [0, 32, wsh @ ..] if wsh.len() == 32 => {
                check(
                    sha(last).as_slice() == wsh
                        && last.len() >= 37
                        && matches!(last[0], 0x51..=0x5f)
                        && last[last.len() - 1] == 0xae,
                )?;
                let m = (last[0] - 0x50) as usize;
                let encoded = &last[1..last.len() - 2];
                check(encoded.len() % 34 == 0)?;
                let n = encoded.len() / 34;
                check(
                    m <= n
                        && n <= 15
                        && last[last.len() - 2] == 0x50 + n as u8
                        && i.witness.len() == m + 2
                        && i.witness[0].is_empty(),
                )?;
                let mut keys = Vec::with_capacity(n);
                for pushed in encoded.chunks_exact(34) {
                    check(pushed[0] == 33 && matches!(pushed[1], 2 | 3))?;
                    keys.push(&pushed[1..]);
                }
                let pks = keys.iter().map(|k| hex(k)).collect::<Vec<_>>();
                (
                    json!({"kind":"multisig","m":m,"pks":pks}),
                    keys,
                    &i.witness[1..=m],
                    last.to_vec(),
                )
            }
            _ => return Err(INVALID),
        };
        let mut keys = keys.into_iter();
        let mut all = true;
        for item in stack {
            let (&flag, der) = item.split_last().ok_or(INVALID)?;
            // BIP-66 strict DER. Historical consensus signatures can be high-S.
            let sig = Signature::from_der(der).map_err(|_| INVALID)?;
            check(sig.to_der().as_bytes() == der)?;
            let sig = sig.normalize_s().unwrap_or(sig);
            let digest = self.sighash(ix, prevout.amount, &script, flag);
            check(keys.any(|pk| {
                VerifyingKey::from_sec1_bytes(pk)
                    .is_ok_and(|k| k.verify_prehash(&digest, &sig).is_ok())
            }))?;
            all &= flag == 1;
        }
        Ok((policy, all))
    }
}
