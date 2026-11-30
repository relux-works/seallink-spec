//! Hex and exact-integer helpers (`SL-WIRE-007` / `SL-WIRE-008`).

/// Lowercase hex encoding.
pub fn to_hex(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

/// Hex decode accepting lower- or upper-case digits; `None` on odd length or non-hex.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    decode(s, true)
}

/// Strict lowercase-only hex decode (the SealLink wire encoding).
pub fn from_hex_lower(s: &str) -> Option<Vec<u8>> {
    decode(s, false)
}

fn decode(s: &str, allow_upper: bool) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' if allow_upper => Some(c - b'A' + 10),
            _ => None,
        }
    };
    b.chunks(2).map(|p| Some((nib(p[0])? << 4) | nib(p[1])?)).collect()
}

/// Decode exactly 32 bytes of strict lowercase hex (`Hex64`).
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let v = from_hex_lower(s)?;
    v.try_into().ok()
}

/// `true` iff `s` is exactly `n` lowercase hex characters.
pub fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Strict `uint64_str` (`SL-WIRE-008`): `^(0|[1-9][0-9]{0,19})$` and `<= 2^64-1`.
pub fn parse_uint64_str(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 20 || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    s.parse::<u64>().ok()
}

/// `true` iff `v <= 2^53 - 1` (`SL-WIRE-007` value bound).
pub fn is_uint53(v: u64) -> bool {
    v <= crate::value::Number::MAX_UINT53
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_ints() {
        assert_eq!(to_hex(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00ABff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(from_hex_lower("00ABff"), None);
        assert_eq!(from_hex("0"), None);
        assert_eq!(parse_uint64_str("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_uint64_str("18446744073709551616"), None);
        assert_eq!(parse_uint64_str("01"), None);
        assert_eq!(parse_uint64_str("0"), Some(0));
        assert_eq!(parse_uint64_str(""), None);
        assert_eq!(parse_uint64_str("1\n"), None);
    }
}
