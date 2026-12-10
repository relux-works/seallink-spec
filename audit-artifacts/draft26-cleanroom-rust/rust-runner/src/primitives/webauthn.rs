use super::*;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::{collections::BTreeSet, fmt};

pub fn valid_rp(name: &str) -> bool {
    if name == "localhost" {
        return true;
    }
    name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn host_port<'a>(authority: &'a str, scheme: &str) -> Option<(&'a str, u16)> {
    let (host, port) = match authority.split_once(':') {
        None => (authority, if scheme == "https" { 443 } else { 80 }),
        Some((host, raw)) => {
            if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (host, raw.parse::<u16>().ok()?)
        }
    };
    valid_rp(host).then_some((host, port))
}

pub(crate) fn native_origin(origin: &str) -> bool {
    ["android:apk-key-hash:", "ios:bundle-id:"]
        .iter()
        .any(|prefix| origin.strip_prefix(prefix).is_some_and(|id| !id.is_empty()))
        && valid_text(origin)
        && !origin.chars().any(|c| c.is_whitespace() || c.is_control())
}
pub(crate) fn native_origins(list: &Value) -> bool {
    list.as_array().is_some_and(|entries| {
        entries
            .iter()
            .all(|entry| entry.as_str().is_some_and(native_origin))
    })
}
fn valid_origin(origin: &str, rp: &str, ctx: &Value) -> bool {
    if ["allowed_fido2_origins", "allowed_origins"]
        .iter()
        .any(|k| !ctx[k].is_null() && !native_origins(&ctx[k]))
    {
        return false;
    }
    if native_origin(origin) {
        return ["allowed_fido2_origins", "allowed_origins"]
            .iter()
            .any(|k| {
                ctx[k]
                    .as_array()
                    .is_some_and(|entries| entries.contains(&json!(origin)))
            });
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if scheme != "https"
        && !(scheme == "http" && rp == "localhost" && ctx["allow_localhost_fido2"] == true)
    {
        return false;
    }
    let Some((host, port)) = host_port(authority, scheme) else {
        return false;
    };
    (host == rp || (rp != "localhost" && host.ends_with(&format!(".{rp}"))))
        && ["expected_origin_hosts", "expected_hosts"].iter().all(|k| {
            ctx[k].is_null()
                || ctx[k].as_array().is_some_and(|list| {
                    list.iter().filter_map(Value::as_str).any(|entry| {
                        let authority = match entry.split_once("://") {
                            Some((entry_scheme, a)) if entry_scheme == scheme => a,
                            Some(_) => return false,
                            None if scheme == "https" => entry,
                            None => return false,
                        };
                        host_port(authority, scheme) == Some((host, port))
                    })
                })
        })
}

// serde_json's ordinary map model discards duplicate names. Retain strict I-JSON semantics
// during deserialization, before a caller can observe a normalized clientDataJSON.
struct Strict(Value);
fn valid_text(s: &str) -> bool {
    s.chars().all(|c| {
        let u = c as u32;
        !(0x80..=0x9f).contains(&u) && !(0xfdd0..=0xfdef).contains(&u) && u & 0xffff < 0xfffe
    })
}
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "I-JSON")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                if !valid_text(v) {
                    return Err(E::custom("noncharacter"));
                }
                Ok(Strict(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                if v.unsigned_abs() > 9007199254740991 {
                    return Err(E::custom("integer range"));
                }
                Ok(Strict(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                if v > 9007199254740991 {
                    return Err(E::custom("integer range"));
                }
                Ok(Strict(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                if !v.is_finite() || v.fract() == 0.0 && v.abs() > 9007199254740991.0 {
                    return Err(E::custom("number range"));
                }
                Ok(Strict(json!(v)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut a = vec![];
                while let Some(Strict(v)) = seq.next_element()? {
                    a.push(v)
                }
                Ok(Strict(a.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut o = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if !valid_text(&k) || o.contains_key(&k) {
                        return Err(de::Error::custom("invalid or duplicate key"));
                    }
                    o.insert(k, map.next_value::<Strict>()?.0);
                }
                Ok(Strict(o.into()))
            }
        }
        d.deserialize_any(Reader)
    }
}
fn within_depth(v: &Value, d: u8) -> bool {
    match v {
        Value::Object(o) => d < 16 && o.values().all(|v| within_depth(v, d + 1)),
        Value::Array(a) => d < 16 && a.iter().all(|v| within_depth(v, d + 1)),
        _ => true,
    }
}

// Bound the complete tag/container nesting before allowing a generic CBOR decoder
// to allocate. The canonical roundtrip below checks shortest numbers and lengths.
fn take<'a>(src: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = src.split_at_checked(n)?;
    *src = tail;
    Some(head)
}
fn cbor_header(src: &mut &[u8]) -> Option<(u8, u8, u64)> {
    let initial = take(src, 1)?[0];
    let major = initial >> 5;
    let info = initial & 31;
    let arg = match info {
        0..=23 => info as u64,
        24 => take(src, 1)?[0] as u64,
        25 => u16::from_be_bytes(take(src, 2)?.try_into().ok()?) as u64,
        26 => u32::from_be_bytes(take(src, 4)?.try_into().ok()?) as u64,
        27 => u64::from_be_bytes(take(src, 8)?.try_into().ok()?),
        _ => return None,
    };
    if major < 7
        && (info == 24 && arg < 24
            || info == 25 && arg <= 255
            || info == 26 && arg <= 65535
            || info == 27 && arg <= u32::MAX as u64)
    {
        return None;
    }
    Some((major, info, arg))
}
// Canonical spelling gives equal floats equal bytes except signed zero. Integral
// floats and bignums additionally share the same mathematical key namespace.
fn numeric_map_key(mut key: &[u8]) -> Option<num_bigint::BigInt> {
    use num_bigint::{BigInt, Sign};
    let original = key;
    let (major, info, arg) = cbor_header(&mut key)?;
    match major {
        0 => Some(BigInt::from(arg)),
        1 => Some(-BigInt::from(arg) - 1),
        6 if matches!(arg, 2 | 3) => {
            let (_, _, len) = cbor_header(&mut key)?;
            let magnitude =
                BigInt::from_bytes_be(Sign::Plus, take(&mut key, len.try_into().ok()?)?);
            Some(if arg == 2 { magnitude } else { -magnitude - 1 })
        }
        7 if (25..=27).contains(&info) => {
            let ciborium::Value::Float(f) = ciborium::from_reader(original).ok()? else {
                return None;
            };
            if !f.is_finite() || f.fract() != 0.0 {
                return None;
            }
            if f == 0.0 {
                return Some(BigInt::from(0));
            }
            let bits = f.to_bits();
            let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023 - 52;
            let mantissa = BigInt::from((1u64 << 52) | (bits & ((1u64 << 52) - 1)));
            let magnitude = if exponent >= 0 {
                mantissa << exponent
            } else {
                mantissa >> -exponent
            };
            Some(if f.is_sign_negative() {
                -magnitude
            } else {
                magnitude
            })
        }
        _ => None,
    }
}

fn cbor_item(src: &mut &[u8], depth: usize) -> Option<()> {
    let start = *src;
    let (major, info, arg) = cbor_header(src)?;
    if (4..=6).contains(&major) && depth >= 16 {
        return None;
    }
    match major {
        0 | 1 => {}
        2 | 3 => {
            let bytes = take(src, usize::try_from(arg).ok()?)?;
            if major == 3 {
                std::str::from_utf8(bytes).ok()?;
            }
        }
        4 => {
            for _ in 0..arg {
                cbor_item(src, depth + 1)?
            }
        }
        5 => {
            let mut previous: Option<&[u8]> = None;
            let mut numbers = BTreeSet::new();
            for _ in 0..arg {
                let key_start = *src;
                cbor_item(src, depth + 1)?;
                let key = &key_start[..key_start.len() - src.len()];
                if previous.is_some_and(|p| p >= key) {
                    return None;
                }
                previous = Some(key);
                if let Some(n) = numeric_map_key(key) {
                    if !numbers.insert(n) {
                        return None;
                    }
                }
                cbor_item(src, depth + 1)?;
            }
        }
        6 if matches!(arg, 2 | 3) => {
            // RFC 8949 preferred bignum encoding has no leading zero and cannot
            // represent an argument that fits in major type 0 or 1.
            let (major, _, len) = cbor_header(src)?;
            if major != 2 || len <= 8 || take(src, usize::try_from(len).ok()?)?.first() == Some(&0)
            {
                return None;
            }
        }
        6 => cbor_item(src, depth + 1)?,
        7 if (25..=27).contains(&info) => {
            let original = &start[..start.len() - src.len()];
            let v: ciborium::Value = ciborium::from_reader(original).ok()?;
            let mut enc = vec![];
            ciborium::into_writer(&v, &mut enc).ok()?;
            if original != enc
                || matches!(v, ciborium::Value::Float(f) if f.is_nan())
                    && original != [0xf9, 0x7e, 0]
            {
                return None;
            }
        }
        7 if info < 24 || (info == 24 && arg >= 32) => {}
        _ => return None,
    }
    Some(())
}
// After JSON parsing, a nonzero decimal that underflows is indistinguishable
// from a literal zero. Inspect the original number tokens outside strings.
fn unsafe_number(token: &str) -> bool {
    let absolute = token.trim_start_matches('-');
    let (coefficient, exponent) = absolute.split_once(['e', 'E']).unwrap_or((absolute, "0"));
    let exponent: i64 = exponent.parse().unwrap_or_else(|_| {
        if exponent.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }
    });
    let (integer, fraction) = coefficient.split_once('.').unwrap_or((coefficient, ""));
    let digits = [integer, fraction].concat();
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return false;
    }
    if token.parse::<f64>() == Ok(0.0) {
        return true;
    }
    const MAX: &str = "9007199254740991";
    let integral_digits =
        (significant.len() as i64 - fraction.len() as i64).saturating_add(exponent);
    match integral_digits.cmp(&(MAX.len() as i64)) {
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => {
            let mut padded = significant
                .bytes()
                .chain(std::iter::repeat(b'0'))
                .take(MAX.len());
            let order = padded.by_ref().cmp(MAX.bytes());
            order.is_gt()
                || order.is_eq()
                    && significant
                        .bytes()
                        .skip(MAX.len())
                        .any(|digit| digit != b'0')
        }
    }
}
fn invalid_numbers(raw: &[u8]) -> bool {
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'"' => {
                i += 1;
                while i < raw.len() && raw[i] != b'"' {
                    if raw[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < raw.len()
                    && matches!(raw[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    i += 1;
                }
                let token = std::str::from_utf8(&raw[start..i]).expect("ASCII number");
                if unsafe_number(token) {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}
pub fn signed_message(
    policy: &Value,
    entry: &Value,
    digest: &[u8],
    ctx: &Value,
) -> Option<Vec<u8>> {
    let rp = policy["rp_id"].as_str()?;
    if !valid_rp(rp) || ctx["expected_rp_id"].as_str() != Some(rp) {
        return None;
    }
    let data = bytes(&entry["authenticator_data_hex"])?;
    if !(37..=1024).contains(&data.len()) || data[..32] != sha(rp.as_bytes()) {
        return None;
    }
    let flags = data[32];
    if flags & 1 == 0 || flags & 0x40 != 0 || ctx["presence"] == "uv" && flags & 4 == 0 {
        return None;
    }
    if flags & 0x80 == 0 {
        if data.len() != 37 {
            return None;
        }
    } else {
        let mut tail = &data[37..];
        if tail.first()? >> 5 != 5 {
            return None;
        }
        cbor_item(&mut tail, 0)?;
        if !tail.is_empty() {
            return None;
        }
    }
    let client = bytes(&entry["client_data_hex"])?;
    if !(2..=2048).contains(&client.len()) {
        return None;
    }
    let Strict(c) = serde_json::from_slice(&client).ok()?;
    if invalid_numbers(&client)
        || !within_depth(&c, 0)
        || c["type"] != "webauthn.get"
        || c["challenge"] != base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
        || c.get("crossOrigin").is_some_and(|v| v != false)
        || c.get("topOrigin").is_some()
        || !valid_origin(c["origin"].as_str()?, rp, ctx)
    {
        return None;
    }
    Some([data, sha(&client).to_vec()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parses(bytes: &[u8]) -> bool {
        let mut input = bytes;
        cbor_item(&mut input, 0).is_some() && input.is_empty()
    }

    #[test]
    fn combined_tag_and_container_depth() {
        fn nested(tags: usize) -> Vec<u8> {
            let mut bytes = vec![0xa1, 0x00];
            bytes.extend(std::iter::repeat_n(0xc0, tags));
            bytes.extend([0x81, 0x01]);
            bytes
        }
        assert!(parses(&nested(14)));
        assert!(!parses(&nested(15)));
    }

    #[test]
    fn origin_pins_compare_scheme_host_and_effective_port() {
        let accepts = |origin: &str, entry: &str| {
            valid_origin(origin, "example.org", &json!({"expected_hosts": [entry]}))
        };
        for pin in ["example.org", "example.org:443", "https://example.org"] {
            assert!(accepts("https://example.org:443", pin));
            assert!(!accepts("https://example.org:8443", pin));
        }
        assert!(accepts(
            "https://example.org:8443",
            "https://example.org:8443"
        ));
        for pin in [
            "http://example.org:8443",
            "example.org:08443",
            "example.org:8443/",
        ] {
            assert!(!accepts("https://example.org:8443", pin));
        }
        assert!(valid_origin(
            "http://localhost:80",
            "localhost",
            &json!({"allow_localhost_fido2":true, "expected_hosts":["http://localhost"]})
        ));
    }

    #[test]
    fn deterministic_bignums_use_the_shortest_representation() {
        assert!(!parses(&[0xa1, 0, 0xc2, 0x41, 1]));
        for tag in [0xc2, 0xc3] {
            let mut encoded = vec![0xa1, 0, tag, 0x49, 1];
            encoded.extend([0; 8]);
            assert!(parses(&encoded));
            encoded[4] = 0;
            assert!(!parses(&encoded));
        }
    }

    #[test]
    fn native_origin_configuration_and_lexical_float_underflow() {
        assert!(native_origins(&json!([
            "ios:bundle-id:org.example.app",
            "android:apk-key-hash:Aa-0"
        ])));
        for origin in [
            "ios:bundle-id:",
            "custom:origin",
            "ios:bundle-id:x\u{0085}",
            "https://example.org",
        ] {
            assert!(!native_origins(&json!([origin])));
        }
        assert!(invalid_numbers(br#"{"array":[-12.0e-9999]}"#));
        assert!(!invalid_numbers(
            br#"{"k":"1e-9999","zero":-0e99,"small":1e-300}"#
        ));
        assert!(!valid_text("x\u{009f}"));
    }

    #[test]
    fn native_origin_configuration_does_not_whitelist_web_hosts() {
        let context = json!({"allowed_origins":["ios:bundle-id:example"],"expected_hosts":["auth.seallink.example"]});
        assert!(!valid_origin(
            "https://other.example",
            "seallink.example",
            &context
        ));
        assert!(valid_origin(
            "ios:bundle-id:example",
            "seallink.example",
            &context
        ));
        assert!(valid_origin(
            "https://auth.seallink.example",
            "seallink.example",
            &context
        ));
        assert!(!valid_origin(
            "https://sub.seallink.example",
            "seallink.example",
            &context
        ));
        assert!(!valid_rp("127.0.0.1"));
    }
}

#[cfg(test)]
mod draft26_boundaries {
    use super::*;

    #[test]
    fn exact_decimal_before_binary_rounding() {
        for valid in ["9007199254740991", "90071992547409910e-1", "-0e-999999999"] {
            assert!(!unsafe_number(valid), "{valid}");
        }
        for invalid in [
            "9007199254740991.0000000000000001",
            "-90071992547409911e-1",
            "1e-99999",
        ] {
            assert!(unsafe_number(invalid), "{invalid}");
        }
    }

    #[test]
    fn duplicate_negative_bignum_and_exact_integer_float() {
        // -2^65 can be represented by tag 3 or binary32. As a map key the
        // mathematical integer is identical, despite its distinct encoding.
        let mut key_pair = vec![0xa2, 0xc3, 0x49, 0x01];
        key_pair.extend([0xff; 8]);
        key_pair.push(0);
        key_pair.push(0xfa);
        key_pair.extend((-(2.0_f32.powi(65))).to_be_bytes());
        key_pair.push(0);
        assert!(cbor_item(&mut key_pair.as_slice(), 0).is_none());
    }
}
