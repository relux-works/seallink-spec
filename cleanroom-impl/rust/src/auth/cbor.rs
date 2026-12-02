//! Deterministic RFC 8949 items in a WebAuthn ED extension map.
use num_bigint::BigInt;
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Item<'a> {
    Integer(BigInt),
    Float(u64),
    Simple(u8),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Item<'a>>),
    Map(BTreeMap<Item<'a>, Item<'a>>),
    Tags(Vec<u64>, Box<Item<'a>>),
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let bytes = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    fn head(&mut self) -> Option<(u8, u8, u64)> {
        let b = self.take(1)?[0];
        let (major, ai) = (b >> 5, b & 31);
        let (n, floor) = match ai {
            0..=23 => return Some((major, ai, u64::from(ai))),
            24 => (1, 24),
            25 => (2, 256),
            26 => (4, 65536),
            27 => (8, 1 << 32),
            _ => return None,
        };
        let arg = self
            .take(n)?
            .iter()
            .fold(0u64, |v, &b| v << 8 | u64::from(b));
        if major < 7 && arg < floor {
            return None;
        }
        Some((major, ai, arg))
    }

    fn item(&mut self, depth: usize) -> Option<Item<'a>> {
        let mut tags = Vec::new();
        let (major, ai, arg) = loop {
            let h = self.head()?;
            if h.0 != 6 {
                break h;
            }
            tags.push(h.2);
        };
        if matches!(major, 4 | 5) && depth >= 16 {
            return None;
        }
        let mut item = match major {
            0 => Item::Integer(arg.into()),
            1 => Item::Integer(-BigInt::from(arg) - 1u8),
            2 => Item::Bytes(self.take(arg.try_into().ok()?)?),
            3 => Item::Text(std::str::from_utf8(self.take(arg.try_into().ok()?)?).ok()?),
            4 => {
                let mut values = Vec::new();
                for _ in 0..arg {
                    values.push(self.item(depth + 1)?);
                }
                Item::Array(values)
            }
            5 => {
                let mut values = BTreeMap::new();
                let mut previous = None;
                for _ in 0..arg {
                    let start = self.at;
                    let k = self.item(depth + 1)?;
                    let encoded = self.bytes.get(start..self.at)?;
                    if previous.is_some_and(|p| p >= encoded) {
                        return None;
                    }
                    previous = Some(encoded);
                    if values.insert(k, self.item(depth + 1)?).is_some() {
                        return None;
                    }
                }
                Item::Map(values)
            }
            7 if ai < 24 || ai == 24 && arg >= 32 => Item::Simple(arg as u8),
            7 => float(ai, arg)?,
            _ => return None,
        };
        // Tags 2 and 3 have a preferred integer encoding for magnitudes <= u64::MAX.
        // Their byte string magnitude is minimal, big endian and unsigned.
        if tags.iter().any(|&t| t == 2 || t == 3) {
            let sign = tags.pop()?;
            let Item::Bytes(magnitude) = item else {
                return None;
            };
            if !matches!(sign, 2 | 3)
                || magnitude.len() <= 8
                || magnitude[0] == 0
                || tags.iter().any(|t| matches!(t, 2 | 3))
            {
                return None;
            }
            let v = BigInt::from_bytes_be(num_bigint::Sign::Plus, magnitude);
            item = Item::Integer(if sign == 2 { v } else { -v - 1u8 });
        }
        if tags.is_empty() {
            Some(item)
        } else {
            Some(Item::Tags(tags, Box::new(item)))
        }
    }
}

fn half_value(b: u16) -> f64 {
    let sign = if b >> 15 == 0 { 1.0 } else { -1.0 };
    let e = (b >> 10) & 31;
    let f = f64::from(b & 1023);
    sign * match e {
        0 => f * 2f64.powi(-24),
        31 if f == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (1024.0 + f) * 2f64.powi(i32::from(e) - 25),
    }
}
fn fits_half(v: f32) -> bool {
    if !v.is_finite() || v == 0.0 {
        return true;
    }
    let x = v.abs();
    if x < 2f32.powi(-14) {
        return (x * 2f32.powi(24)).fract() == 0.0;
    }
    x <= 65504.0 && v.to_bits() & 0x1fff == 0
}
fn float(ai: u8, raw: u64) -> Option<Item<'static>> {
    let v = match ai {
        25 => {
            let v = half_value(raw as u16);
            if v.is_nan() && raw != 0x7e00 {
                return None;
            }
            v
        }
        26 => {
            let v = f32::from_bits(raw as u32);
            if fits_half(v) {
                return None;
            }
            f64::from(v)
        }
        27 => {
            let v = f64::from_bits(raw);
            if v.is_nan() || f64::from(v as f32) == v {
                return None;
            }
            v
        }
        _ => return None,
    };
    if v.is_finite() && v.fract() == 0.0 {
        if v == 0.0 {
            return Some(Item::Integer(0u8.into()));
        }
        let bits = v.to_bits();
        let shift = ((bits >> 52) & 2047) as i32 - 1023 - 52;
        let mantissa = BigInt::from((bits & ((1u64 << 52) - 1)) | (1u64 << 52));
        let mag = if shift >= 0 {
            mantissa << shift
        } else {
            mantissa >> -shift
        };
        return Some(Item::Integer(if v.is_sign_negative() { -mag } else { mag }));
    }
    Some(Item::Float(v.to_bits()))
}
pub(super) fn extension_map(bytes: &[u8]) -> bool {
    if bytes.first().map(|b| b >> 5) != Some(5) {
        return false;
    }
    let mut r = Reader { bytes, at: 0 };
    r.item(0).is_some() && r.at == bytes.len()
}

#[cfg(test)]
mod tests {
    use super::extension_map;
    #[test]
    fn preferred_bignums() {
        for tag in [0xc2, 0xc3] {
            let mut m = vec![0xa1, 0x00, tag, 0x49, 1];
            m.extend([0; 8]);
            assert!(extension_map(&m));
            m[4] = 0;
            assert!(!extension_map(&m));
            assert!(!extension_map(&[0xa1, 0x00, tag, 0x41, 42]));
        }
    }
    #[test]
    fn map_key_equivalence_is_exact() {
        assert!(!extension_map(&[0xa2, 0x00, 0x01, 0xf9, 0x80, 0x00, 0x02]));
        assert!(!extension_map(&[0xa2, 0x20, 0x01, 0xf9, 0xbc, 0x00, 0x02]));
        assert!(extension_map(&[0xa2, 0x01, 0x00, 0xf5, 0x00]));
    }
}
