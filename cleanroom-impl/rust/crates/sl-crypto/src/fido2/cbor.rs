//! Bounded-depth RFC 8949 well-formedness check for the authenticatorData extensions map (`ED = 1`).

/// Maximum container nesting depth (the top-level extensions map has depth 1).
// SPEC-GAP SLCRYPTO-G3: SPEC-01 says "bounded-depth" without a number; 16 mirrors SL-WIRE-001.
pub const MAX_CBOR_DEPTH: usize = 16;

/// True iff `data` is exactly one well-formed CBOR data item of major type 5 (map), depth <= 16,
/// with no trailing bytes.
pub fn is_single_wellformed_map(data: &[u8]) -> bool {
    if data.is_empty() || data[0] >> 5 != 5 {
        return false;
    }
    let mut p = Parser { d: data, pos: 0 };
    match p.item(1) {
        Ok(Item::Value) => p.pos == data.len(),
        _ => false,
    }
}

enum Item {
    Value,
    Break,
}

struct Parser<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn byte(&mut self) -> Result<u8, ()> {
        let b = *self.d.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], ()> {
        let rem = (self.d.len() - self.pos) as u64;
        if n > rem {
            return Err(());
        }
        let s = &self.d[self.pos..self.pos + n as usize];
        self.pos += n as usize;
        Ok(s)
    }

    /// Argument for additional info `ai` (< 28), big-endian.
    fn arg(&mut self, ai: u8) -> Result<u64, ()> {
        Ok(match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            _ => return Err(()),
        })
    }

    fn remaining(&self) -> u64 {
        (self.d.len() - self.pos) as u64
    }

    /// Parse one data item (or a break code) at nesting `depth`.
    fn item(&mut self, depth: usize) -> Result<Item, ()> {
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        if (28..=30).contains(&ai) {
            return Err(()); // reserved additional information
        }
        if ai == 31 {
            return match major {
                2 | 3 => {
                    // Indefinite-length string: definite-length chunks of the same major type.
                    loop {
                        let cb = self.byte()?;
                        if cb == 0xff {
                            return Ok(Item::Value);
                        }
                        if cb >> 5 != major || (cb & 0x1f) >= 28 {
                            return Err(());
                        }
                        let n = self.arg(cb & 0x1f)?;
                        let chunk = self.take(n)?;
                        if major == 3 {
                            check_utf8(chunk)?;
                        }
                    }
                }
                4 | 5 => {
                    let d = depth_inc(depth)?;
                    let mut count = 0u64;
                    loop {
                        match self.item(d)? {
                            Item::Break => break,
                            Item::Value => count += 1,
                        }
                    }
                    if major == 5 && !count.is_multiple_of(2) {
                        return Err(()); // break between key and value
                    }
                    Ok(Item::Value)
                }
                7 => Ok(Item::Break),
                _ => Err(()),
            };
        }
        let arg = self.arg(ai)?;
        match major {
            0 | 1 => {}
            2 => {
                self.take(arg)?;
            }
            3 => {
                let s = self.take(arg)?;
                check_utf8(s)?;
            }
            4 | 5 => {
                let d = depth_inc(depth)?;
                let n = if major == 5 { arg.checked_mul(2).ok_or(())? } else { arg };
                if n > self.remaining() {
                    return Err(()); // every item needs >= 1 byte
                }
                for _ in 0..n {
                    if let Item::Break = self.item(d)? {
                        return Err(());
                    }
                }
            }
            6 => {
                let d = depth_inc(depth)?;
                if let Item::Break = self.item(d)? {
                    return Err(());
                }
            }
            7 => {
                if ai == 24 && arg < 32 {
                    return Err(()); // two-byte simple value < 32 is not well-formed
                }
            }
            _ => unreachable!(),
        }
        Ok(Item::Value)
    }
}

/// Enter a container (or tag) located at nesting `depth`; returns its children's depth.
fn depth_inc(depth: usize) -> Result<usize, ()> {
    if depth > MAX_CBOR_DEPTH {
        Err(())
    } else {
        Ok(depth + 1)
    }
}

fn check_utf8(s: &[u8]) -> Result<(), ()> {
    // SPEC-GAP SLCRYPTO-G3: text strings must be valid UTF-8 (RFC 8949 validity, not just well-formedness).
    std::str::from_utf8(s).map(|_| ()).map_err(|_| ())
}
