use num_bigint::BigUint;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../registry/locator-schemes.json")).unwrap()
});
static BLOCKED: LazyLock<Vec<(IpAddr, u8)>> = LazyLock::new(|| {
    let entries = RULES["ssrf_protection_rules"].as_object().unwrap();
    entries
        .iter()
        .filter(|(k, _)| k.starts_with("block_"))
        .flat_map(|(_, v)| v.as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .chain([
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "192.88.99.0/24",
            "2001:db8::/32",
            "2001:10::/28",
            "2001:20::/28",
            "3fff::/20",
            "5f00::/16",
        ])
        .map(|s| {
            let (addr, len) = s.split_once('/').unwrap();
            (addr.parse().unwrap(), len.parse().unwrap())
        })
        .collect()
});

fn public_ip(ip: IpAddr) -> bool {
    !BLOCKED.iter().any(|&(network, len)| match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(len)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(len)
        }
        _ => false,
    })
}

fn valid_host(authority: &str) -> bool {
    let (host, port) = if let Some(tail) = authority.strip_prefix('[') {
        let Some((literal, after)) = tail.split_once(']') else {
            return false;
        };
        if !literal
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| public_ip(ip.into()))
        {
            return false;
        }
        (
            None,
            if after.is_empty() {
                None
            } else if let Some(p) = after.strip_prefix(':') {
                Some(p)
            } else {
                return false;
            },
        )
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        (Some(host), port)
    };
    if port.is_some_and(|p| {
        p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err()
    }) {
        return false;
    }
    let Some(h) = host else {
        return true;
    };
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        return public_ip(ip.into());
    }
    let h = h.to_ascii_lowercase();
    h.len() <= 253
        && h.contains('.')
        && !h.ends_with(".localhost")
        && !h
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with("0x"))
        && h.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for i in 0..10 {
        let (&b, rest) = bytes.split_first()?;
        *bytes = rest;
        if i == 9 && b > 1 {
            return None;
        }
        n |= u64::from(b & 127) << (i * 7);
        if b < 128 {
            return (i == 0 || b != 0).then_some(n);
        }
    }
    None
}
fn cid(s: &str) -> bool {
    let decoded = if let Some(s) = s.strip_prefix('b') {
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return false;
        }
        data_encoding::BASE32_NOPAD
            .decode(s.to_ascii_uppercase().as_bytes())
            .ok()
    } else if let Some(s) = s.strip_prefix('z') {
        let mut n = BigUint::from(0u8);
        for c in s.bytes() {
            let Some(pos) = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
                .iter()
                .position(|&b| b == c)
            else {
                return false;
            };
            n = n * 58u8 + pos;
        }
        let mut bytes = vec![0; s.bytes().take_while(|b| *b == b'1').count()];
        bytes.extend(n.to_bytes_be());
        Some(bytes)
    } else {
        None
    };
    let Some(bytes) = decoded else {
        return false;
    };
    let mut tail = bytes.as_slice();
    varint(&mut tail) == Some(1)
        && varint(&mut tail).is_some()
        && varint(&mut tail).is_some()
        && varint(&mut tail).is_some_and(|n| n == tail.len() as u64)
}

fn magnet(rest: &str) -> bool {
    let Some(query) = rest.strip_prefix('?') else {
        return false;
    };
    if query.contains([';', '#']) {
        return false;
    }
    let mut xt = false;
    for pair in query.split('&') {
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        if key.is_empty() || key.contains('%') {
            return false;
        }
        let base = key.split('.').next().unwrap_or("");
        if matches!(base, "tr" | "ws" | "xs" | "as" | "mt")
            || key == "x.pe"
            || key.starts_with("x.pe.")
        {
            return false;
        }
        if base == "xt" {
            if !(val
                .strip_prefix("urn:btmh:1220")
                .is_some_and(|s| lower_hex(s, 64))
                || val.strip_prefix("urn:btih:").is_some_and(|s| {
                    (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        || (s.len() == 32
                            && s.bytes()
                                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)))
                }))
            {
                return false;
            }
            xt |= key == "xt";
        }
    }
    xt
}

fn nostr(s: &str) -> bool {
    if s != s.to_ascii_lowercase() {
        return false;
    }
    let Some((hrp, encoded)) = s.rsplit_once('1') else {
        return false;
    };
    if !matches!(hrp, "note" | "npub" | "nevent" | "nprofile" | "naddr") || encoded.len() < 6 {
        return false;
    }
    let mut values = Vec::new();
    for ch in encoded.bytes() {
        let Some(i) = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
            .iter()
            .position(|b| *b == ch)
        else {
            return false;
        };
        values.push(i as u8);
    }
    let mut check = 1u32;
    for b in hrp
        .bytes()
        .map(|b| b >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|b| b & 31))
        .chain(values.iter().copied())
    {
        let top = check >> 25;
        check = ((check & 0x1ffffff) << 5) ^ u32::from(b);
        for (i, g) in [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            .iter()
            .enumerate()
        {
            if top & (1 << i) != 0 {
                check ^= g;
            }
        }
    }
    if check != 1 {
        return false;
    }
    let (mut bits, mut acc) = (0u8, 0u32);
    let mut buf = Vec::new();
    for &d in &values[..values.len() - 6] {
        acc = ((acc & 0xff) << 5) | u32::from(d);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            buf.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
        return false;
    }
    if matches!(hrp, "note" | "npub") {
        return buf.len() == 32;
    }
    let mut tail = buf.as_slice();
    let (mut special, mut author, mut kind) = (false, false, false);
    while !tail.is_empty() {
        if tail.len() < 2 || tail.len() - 2 < usize::from(tail[1]) {
            return false;
        }
        let (t, n) = (tail[0], usize::from(tail[1]));
        let bytes = &tail[2..2 + n];
        tail = &tail[2 + n..];
        match t {
            0 => {
                if special
                    || (hrp != "naddr" && n != 32)
                    || (hrp == "naddr" && std::str::from_utf8(bytes).is_err())
                {
                    return false;
                }
                special = true;
            }
            1 => {
                if !std::str::from_utf8(bytes)
                    .is_ok_and(|s| s.starts_with("wss://") && valid("RelayUri", s))
                {
                    return false;
                }
            }
            2 => {
                if n != 32 || author {
                    return false;
                }
                author = true;
            }
            3 => {
                if n != 4 || kind {
                    return false;
                }
                kind = true;
            }
            _ => {}
        }
    }
    special && (hrp != "naddr" || (author && kind))
}

pub(super) fn valid(ty: &str, uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    if uri.len() > 512
        || !uri
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
    {
        return false;
    }
    if (ty == "HttpsUri" && scheme != "https") || (ty == "RelayUri" && scheme != "wss") {
        return false;
    }
    if RULES["forbidden_schemes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == scheme)
    {
        return false;
    }
    match scheme {
        "nostr" => nostr(rest),
        "magnet" => magnet(rest),
        "https" | "wss" | "blossom" | "sftp" | "ipfs" | "seallink" => {
            let Some(body) = rest.strip_prefix("//") else {
                return false;
            };
            let (authority, path) = body
                .split_once('/')
                .map_or((body, None), |(a, p)| (a, Some(p)));
            match scheme {
                "ipfs" => {
                    cid(authority)
                        && path.is_none_or(|p| {
                            p.split('/').all(|s| {
                                !s.is_empty()
                                    && s != "."
                                    && s != ".."
                                    && s.bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                            })
                        })
                }
                "seallink" => {
                    authority
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                        && body.len() <= 255
                        && path.is_some()
                        && body.split('/').all(|s| {
                            !s.is_empty()
                                && s != "."
                                && s != ".."
                                && s.bytes().all(|b| {
                                    b.is_ascii_lowercase()
                                        || b.is_ascii_digit()
                                        || b"-._".contains(&b)
                                })
                        })
                }
                _ => {
                    valid_host(authority)
                        && match scheme {
                            "blossom" => path.is_some_and(|p| lower_hex(p, 64)),
                            "sftp" => {
                                path.is_some_and(|p| !p.is_empty() && !p.contains(['?', '#']))
                            }
                            _ => true,
                        }
                }
            }
        }
        _ => true,
    }
}
