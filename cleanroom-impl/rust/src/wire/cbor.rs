// SPEC-01 §4.1. The canonical wire order and semantic uniqueness of map keys
// are separate checks: e.g. 1 and 1.0 have distinct preferred encodings.
use std::collections::BTreeSet;

#[derive(Eq, PartialEq, PartialOrd, Ord)]
struct Key(Vec<u64>, Item);
#[derive(Eq, PartialEq, PartialOrd, Ord)]
enum Item {
    Int(i128),
    Float(u64),
    Bytes(Vec<u8>),
    Text(String),
    Simple(u8),
    Array(Vec<Key>),
    Map(Vec<(Key, Key)>),
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn octet(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }
    fn uint(&mut self, ai: u8) -> Option<u64> {
        let (n, min) = match ai {
            0..=23 => return Some(u64::from(ai)),
            24 => (1, 24),
            25 => (2, 256),
            26 => (4, 65536),
            27 => (8, 1_u64 << 32),
            _ => return None,
        };
        let value = self
            .bytes(n)?
            .iter()
            .fold(0_u64, |acc, b| acc << 8 | u64::from(*b));
        (value >= min).then_some(value)
    }
    fn item(&mut self, depth: usize) -> Option<Key> {
        let mut h = self.octet()?;
        let mut tags = Vec::new();
        while h >> 5 == 6 {
            tags.push(self.uint(h & 31)?);
            h = self.octet()?;
        }
        let ai = h & 31;
        let item = match h >> 5 {
            0 => Item::Int(i128::from(self.uint(ai)?)),
            1 => Item::Int(-1 - i128::from(self.uint(ai)?)),
            2 | 3 => {
                let n = self.uint(ai)?.try_into().ok()?;
                let buf = self.bytes(n)?;
                if h >> 5 == 2 {
                    Item::Bytes(buf.to_vec())
                } else {
                    Item::Text(std::str::from_utf8(buf).ok()?.to_owned())
                }
            }
            4 | 5 => {
                if depth > 16 {
                    return None;
                }
                let n = self.uint(ai)?;
                if n > self.0.len() as u64 {
                    return None;
                }
                if h >> 5 == 4 {
                    let mut arr = Vec::new();
                    for _ in 0..n {
                        arr.push(self.item(depth + 1)?)
                    }
                    Item::Array(arr)
                } else {
                    let mut prev: Option<&[u8]> = None;
                    let mut pairs = Vec::new();
                    for _ in 0..n {
                        let before = self.0;
                        let key = self.item(depth + 1)?;
                        let bytes = &before[..before.len() - self.0.len()];
                        if prev.is_some_and(|p| p >= bytes) {
                            return None;
                        }
                        prev = Some(bytes);
                        pairs.push((key, self.item(depth + 1)?));
                    }
                    // Compound keys compare recursively, also across numeric representations.
                    let unique: BTreeSet<&Key> = pairs.iter().map(|p| &p.0).collect();
                    if unique.len() != pairs.len() {
                        return None;
                    }
                    pairs.sort_by(|a, b| a.0.cmp(&b.0));
                    Item::Map(pairs)
                }
            }
            7 => match ai {
                0..=23 => Item::Simple(ai),
                24 => {
                    let s = self.octet()?;
                    if s < 32 {
                        return None;
                    }
                    Item::Simple(s)
                }
                25 => {
                    let bits = u16::from_be_bytes(self.bytes(2)?.try_into().ok()?);
                    let exp = (bits >> 10) & 31;
                    let frac = bits & 1023;
                    let val = match exp {
                        31 if frac == 0 => f64::INFINITY,
                        31 if bits == 0x7e00 => f64::NAN,
                        31 => return None,
                        0 => f64::from(frac) * 2_f64.powi(-24),
                        _ => f64::from(frac + 1024) * 2_f64.powi(i32::from(exp) - 25),
                    };
                    numeric(if bits & 0x8000 != 0 { -val } else { val })
                }
                26 => {
                    let bits = u32::from_be_bytes(self.bytes(4)?.try_into().ok()?);
                    let f = f32::from_bits(bits);
                    if half_exact(f) {
                        return None;
                    }
                    numeric(f64::from(f))
                }
                27 => {
                    let val = f64::from_be_bytes(self.bytes(8)?.try_into().ok()?);
                    if val.is_nan() || val == (val as f32) as f64 {
                        return None;
                    }
                    numeric(val)
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(Key(tags, item))
    }
}
fn half_exact(f: f32) -> bool {
    if !f.is_finite() || f == 0.0 {
        return true;
    }
    let bits = f.abs().to_bits();
    let exp = ((bits >> 23) & 255) as i32 - 127;
    match exp {
        -14..=15 => bits & 0x1fff == 0,
        -24..=-15 => bits & ((1_u32 << (-exp - 1)) - 1) == 0,
        _ => false,
    }
}
fn numeric(f: f64) -> Item {
    let edge = 18_446_744_073_709_551_616.0;
    if (-edge..edge).contains(&f) && f.fract() == 0.0 {
        Item::Int(f as i128)
    } else {
        Item::Float(f.to_bits())
    }
}
pub(super) fn valid_map(bytes: &[u8]) -> bool {
    if bytes.first().is_none_or(|b| b >> 5 != 5) {
        return false;
    }
    let mut reader = Reader(bytes);
    reader.item(1).is_some() && reader.0.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_depth_and_numeric_equivalence() {
        for (n, valid) in [(15, true), (16, false)] {
            let mut encoded = vec![0xa1, 0x00];
            encoded.extend(std::iter::repeat_n(0x81, n));
            encoded.push(0);
            assert_eq!(valid_map(&encoded), valid);
        }
        assert!(!valid_map(&[0xa2, 1, 0, 0xf9, 0x3c, 0, 0]));
        assert!(valid_map(&[0xa1, 0xf9, 0x3c, 0, 0]));
        assert!(!valid_map(&[0xa1, 0x18, 1, 0]));
        assert!(!valid_map(&[0xa2, 0x60, 1, 0, 1]));
    }
}
