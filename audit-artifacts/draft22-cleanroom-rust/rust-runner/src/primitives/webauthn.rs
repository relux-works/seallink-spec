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
fn valid_origin(origin: &str, rp: &str, ctx: &Value) -> bool {
    let lower = origin.to_ascii_lowercase();
    if !lower.starts_with("http:") && !lower.starts_with("https:") {
        let scheme = lower.split_once(':').map(|x| x.0).unwrap_or("");
        return !scheme.is_empty()
            && ![
                "ws",
                "wss",
                "file",
                "javascript",
                "data",
                "blob",
                "about",
                "vbscript",
                "ftp",
            ]
            .contains(&scheme)
            && !origin.chars().any(|c| c.is_whitespace() || c.is_control())
            && ["allowed_fido2_origins", "allowed_origins"]
                .iter()
                .any(|k| {
                    ctx[k]
                        .as_array()
                        .is_some_and(|v| v.contains(&json!(origin)))
                });
    }
    let authority = if let Some(a) = origin.strip_prefix("https://") {
        a
    } else if rp == "localhost" && ctx["allow_localhost_http"] == true {
        if let Some(a) = origin.strip_prefix("http://") {
            a
        } else {
            return false;
        }
    } else {
        return false;
    };
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    valid_rp(host)
        && (host == rp || (rp != "localhost" && host.ends_with(&format!(".{rp}"))))
        && ["expected_origin_hosts", "expected_hosts"].iter().all(|k| {
            ctx[k].is_null()
                || ctx[k]
                    .as_array()
                    .is_some_and(|list| list.contains(&json!(host)))
        })
}

// serde_json's ordinary map model discards duplicate names. Retain strict I-JSON semantics
// during deserialization, before a caller can observe a normalized clientDataJSON.
struct Strict(Value);
fn valid_text(s: &str) -> bool {
    s.chars().all(|c| {
        let u = c as u32;
        !(0xfdd0..=0xfdef).contains(&u) && u & 0xffff < 0xfffe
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
fn cbor_item(src: &mut &[u8], depth: usize) -> Option<()> {
    let start = *src;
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
                let decoded: ciborium::Value = ciborium::from_reader(key).ok()?;
                let numeric = match decoded {
                    ciborium::Value::Integer(i) => Some(i128::from(i)),
                    ciborium::Value::Float(f)
                        if f.is_finite()
                            && f.fract() == 0.0
                            && f >= -(u64::MAX as f64) - 1.0
                            && f <= u64::MAX as f64 =>
                    {
                        Some(f as i128)
                    }
                    _ => None,
                };
                if numeric.is_some_and(|n| !numbers.insert(n)) {
                    return None;
                }
                cbor_item(src, depth + 1)?;
            }
        }
        6 => cbor_item(src, depth + 1)?,
        7 if (25..=27).contains(&info) => {
            let original = &start[..start.len() - src.len()];
            let v: ciborium::Value = ciborium::from_reader(original).ok()?;
            let mut enc = vec![];
            ciborium::into_writer(&v, &mut enc).ok()?;
            if original != enc {
                return None;
            }
        }
        7 if info < 24 || (info == 24 && arg >= 32) => {}
        _ => return None,
    }
    Some(())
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
    if data.len() < 37 || data[..32] != sha(rp.as_bytes()) {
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
    let Strict(c) = serde_json::from_slice(&client).ok()?;
    if !within_depth(&c, 0)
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
    fn native_origin_configuration_does_not_whitelist_web_hosts() {
        let context = json!({"allowed_origins":["https://other.example","ios:bundle-id:example"],"expected_hosts":["auth.seallink.example"]});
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
