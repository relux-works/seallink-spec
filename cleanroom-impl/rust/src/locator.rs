//! Wire-only locator validation. No DNS lookup or network fetch occurs here.
use num_bigint::BigUint;
use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use url::{Host, Url};

static REGISTRY: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../registry/locator-schemes.json")).unwrap()
});
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(a, 0 | 10 | 127 | 224..=255)
        || a == 100 && (64..128).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..32).contains(&b)
        || a == 192 && (b == 168 || b == 0 && matches!(c, 0 | 2) || b == 88 && c == 99)
        || a == 198 && (matches!(b, 18 | 19) || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113)
}
fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, _, _, _, _, _, _] = ip.segments();
    (0x2000..0x4000).contains(&a)
        && a != 0x2002
        && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
        && !(a == 0x3fff && b < 0x1000)
}
fn safe_host(uri: &str, scheme: &str) -> bool {
    let Some(rest) = uri.strip_prefix(&format!("{scheme}://")) else {
        return false;
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.is_empty() || auth.contains(['@', '%']) {
        return false;
    }
    let port = if auth.starts_with('[') {
        let Some((_, tail)) = auth.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            None
        } else {
            match tail.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            }
        }
    } else {
        auth.split_once(':').map(|(_, p)| p)
    };
    if port.is_some_and(|s| {
        s.starts_with('0') || s.parse::<u16>().is_err() || !s.bytes().all(|b| b.is_ascii_digit())
    }) {
        return false;
    }
    let Ok(url) = Url::parse(&format!("https://{rest}")) else {
        return false;
    };
    match url.host() {
        Some(Host::Ipv4(ip)) => public_v4(ip),
        Some(Host::Ipv6(ip)) => public_v6(ip),
        Some(Host::Domain(host)) => {
            let host = host.trim_end_matches('.');
            host.contains('.')
                && !host.ends_with(".localhost")
                && host.len() <= 253
                && host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        None => false,
    }
}
fn unbase32(s: &str, alphabet: &[u8]) -> Option<Vec<u8>> {
    let mut acc = 0u16;
    let mut bits = 0;
    let mut out = Vec::new();
    for b in s.bytes() {
        acc = (acc << 5) | alphabet.iter().position(|x| *x == b)? as u16;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8)
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}
fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = buf.split_first()?;
        *buf = rest;
        if shift == 63 && b > 1 {
            return None;
        }
        n |= u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            return (shift == 0 || b > 0).then_some(n);
        }
    }
    None
}
fn cid(s: &str) -> bool {
    let bytes = if let Some(s) = s.strip_prefix('b') {
        unbase32(s, b"abcdefghijklmnopqrstuvwxyz234567")
    } else if let Some(s) = s.strip_prefix('z') {
        let mut n = BigUint::from(0u8);
        let alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        if s.starts_with('1') {
            return false;
        }
        for b in s.bytes() {
            let Some(d) = alphabet.iter().position(|x| *x == b) else {
                return false;
            };
            n = n * 58u8 + d
        }
        Some(n.to_bytes_be())
    } else {
        None
    };
    let Some(b) = bytes else { return false };
    let mut view = &b[..];
    varint(&mut view) == Some(1)
        && varint(&mut view).is_some_and(|c| c != 0)
        && varint(&mut view).is_some()
        && varint(&mut view) == Some(view.len() as u64)
        && !view.is_empty()
}
fn nostr(s: &str) -> bool {
    let Some((hrp, body)) = s.rsplit_once('1') else {
        return false;
    };
    if !matches!(hrp, "note" | "npub" | "nevent" | "naddr" | "nprofile") || body.len() < 7 {
        return false;
    }
    const CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut polymod = 1u32;
    let mut add = |v: u8| {
        let hi = polymod >> 25;
        polymod = (polymod & 0x1ffffff) << 5 ^ u32::from(v);
        for (i, g) in [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            .iter()
            .enumerate()
        {
            if hi & (1 << i) != 0 {
                polymod ^= g
            }
        }
    };
    for b in hrp.bytes() {
        add(b >> 5)
    }
    add(0);
    for b in hrp.bytes() {
        add(b & 31)
    }
    for b in body.bytes() {
        let Some(v) = CHARS.iter().position(|c| *c == b) else {
            return false;
        };
        add(v as u8)
    }
    if polymod != 1 {
        return false;
    }
    let Some(bytes) = unbase32(&body[..body.len() - 6], CHARS) else {
        return false;
    };
    if matches!(hrp, "note" | "npub") {
        return bytes.len() == 32;
    }
    let mut data = &bytes[..];
    let mut primary = false;
    let mut author = false;
    let mut kind = false;
    while data.len() >= 2 {
        let tag = data[0];
        let size = data[1] as usize;
        let Some(val) = data.get(2..2 + size) else {
            return false;
        };
        match tag {
            0 => {
                if primary
                    || hrp != "naddr" && size != 32
                    || hrp == "naddr" && std::str::from_utf8(val).is_err()
                {
                    return false;
                }
                primary = true
            }
            1 => {
                if !std::str::from_utf8(val).is_ok_and(|x| safe_host(x, "wss")) {
                    return false;
                }
            }
            2 => {
                if author || size != 32 {
                    return false;
                }
                author = true
            }
            3 => {
                if kind || size != 4 {
                    return false;
                }
                kind = true
            }
            _ => (),
        }
        data = &data[2 + size..]
    }
    data.is_empty() && primary && (hrp != "naddr" || author && kind)
}
fn valid_path(s: &str) -> bool {
    s.split('/').all(|part| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    })
}
fn magnet(s: &str) -> bool {
    let Some(query) = s.strip_prefix('?') else {
        return false;
    };
    let mut xt = false;
    for pair in query.split('&') {
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            || val.contains(';')
        {
            return false;
        }
        let key = key.to_ascii_lowercase();
        let base = key
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .trim_end_matches('.');
        if matches!(base, "tr" | "ws" | "xs" | "as" | "x.pe") {
            return false;
        }
        if key == "xt" {
            let ok = if let Some(h) = val.strip_prefix("urn:btmh:1220") {
                h.len() == 64 && crate::wire::unhex(h).is_some()
            } else if let Some(h) = val.strip_prefix("urn:btih:") {
                h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())
                    || h.len() == 32
                        && h.bytes()
                            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
            } else {
                false
            };
            if !ok {
                return false;
            }
            xt = true
        }
    }
    xt
}
pub fn valid(s: &str) -> bool {
    let Some((scheme, body)) = s.split_once(':') else {
        return false;
    };
    if s.len() > 512 || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) || s.contains('\\') {
        return false;
    }
    if REGISTRY["forbidden_schemes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == scheme)
    {
        return false;
    }
    match scheme {
        "https" => safe_host(s, scheme),
        "sftp" => safe_host(s, scheme) && body.strip_prefix("//").is_some_and(|a| a.contains('/')),
        "blossom" => {
            safe_host(s, scheme)
                && body
                    .strip_prefix("//")
                    .and_then(|a| a.split_once('/'))
                    .is_some_and(|(_, path)| path.len() == 64 && crate::wire::unhex(path).is_some())
        }
        "ipfs" => body.strip_prefix("//").is_some_and(|a| {
            let (c, path) = a.split_once('/').unwrap_or((a, ""));
            cid(c) && (path.is_empty() || valid_path(path))
        }),
        "seallink" => body.strip_prefix("//").is_some_and(|p| {
            p.contains('/') && valid_path(p) && p.bytes().all(|c| !c.is_ascii_uppercase())
        }),
        "magnet" => magnet(body),
        "nostr" => nostr(body),
        _ => true,
    }
}
