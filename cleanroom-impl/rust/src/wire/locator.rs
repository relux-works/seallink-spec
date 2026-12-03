use super::list;
use ipnet::IpNet;
use serde_json::Value;
use std::{net::IpAddr, sync::LazyLock};

static REG: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../registry/locator-schemes.json")).unwrap()
});
static NON_GLOBAL: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    let mut nets: Vec<IpNet> = REG["ssrf_protection_rules"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|v| v.as_array())
        .flatten()
        .filter_map(|v| v.as_str()?.parse().ok())
        .collect();
    nets.extend(
        [
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
            "2001:2::/48",
            "2001:10::/28",
            "3fff::/20",
            "2001:30::/28",
            "2001::/23",
        ]
        .iter()
        .map(|s| s.parse::<IpNet>().unwrap()),
    );
    nets
});
fn public(ip: IpAddr) -> bool {
    !NON_GLOBAL.iter().any(|n| n.contains(&ip))
        && match ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v) => v.octets()[0] & 0xe0 == 0x20,
        }
}
fn hostname(h: &str) -> bool {
    let h = h.to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return public(ip);
    }
    let labels: Vec<_> = h.split('.').collect();
    !h.is_empty()&&h.len()<=253&& labels.len()>1&&
 !["localhost","internal","local","home.arpa","corp","lan"].iter().any(|suffix|h==*suffix||h.ends_with(&format!(".{suffix}"))) &&
 labels.last().unwrap().bytes().any(|c|c.is_ascii_alphabetic()) &&
 labels.iter().all(|x| !x.is_empty() && x.len()<=63 && !x.starts_with('-')&&!x.ends_with('-')&&x.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')) &&
 // Reject URL-standard alternative IP spellings, including hex and integer forms.
 matches!(url::Host::parse(&h),Ok(url::Host::Domain(_)))
}
fn host_port(a: &str) -> bool {
    let (valid, port) = if let Some(t) = a.strip_prefix('[') {
        let Some((h, tail)) = t.split_once(']') else {
            return false;
        };
        (
            h.parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| public(ip.into())),
            tail,
        )
    } else {
        let n = a.find(':').unwrap_or(a.len());
        (hostname(&a[..n]), &a[n..])
    };
    valid
        && (port.is_empty()
            || port.strip_prefix(':').is_some_and(|p| {
                !p.starts_with('0')
                    && p.bytes().all(|c| c.is_ascii_digit())
                    && p.parse::<u16>().is_ok_and(|n| n > 0)
            }))
}
fn hexn(x: &str, n: usize) -> bool {
    x.len() == n
        && x.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn nostr(v: &str) -> bool {
    use bech32::{primitives::decode::CheckedHrpstring, Bech32};
    let Ok(decoded) = CheckedHrpstring::new::<Bech32>(v) else {
        return false;
    };
    let prefix = decoded.hrp().to_string();
    let bytes: Vec<_> = decoded.byte_iter().collect();
    match &*prefix {
        "npub" | "note" => return bytes.len() == 32,
        "naddr" | "nprofile" | "nevent" => {}
        _ => return false,
    }
    let mut p = 0;
    let mut seen = [false; 4];
    while p < bytes.len() {
        let Some(header) = bytes.get(p..p + 2) else {
            return false;
        };
        let t = header[0] as usize;
        let len = header[1] as usize;
        p += 2;
        let Some(data) = bytes.get(p..p + len) else {
            return false;
        };
        p += len;
        match t {
            0 => {
                if seen[t]
                    || if prefix == "naddr" {
                        std::str::from_utf8(data).is_err()
                    } else {
                        len != 32
                    }
                {
                    return false;
                }
            }
            1 => {
                if !std::str::from_utf8(data).is_ok_and(|s| locator(s, Some("wss"))) {
                    return false;
                }
            }
            2 if prefix == "naddr" || prefix == "nevent" => {
                if seen[t] || len != 32 {
                    return false;
                }
            }
            3 if prefix == "naddr" || prefix == "nevent" => {
                if seen[t] || len != 4 {
                    return false;
                }
            }
            _ => {}
        }
        if t < 4 {
            seen[t] = true;
        }
    }
    seen[0] && (prefix != "naddr" || (seen[2] && seen[3]))
}
fn magnet(v: &str) -> bool {
    let Some(v) = v.strip_prefix('?') else {
        return false;
    };
    if v.contains([';', '#']) {
        return false;
    }
    let mut exact = false;
    for pair in v.split('&') {
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        let base = key.split('.').next().unwrap_or("");
        if key.is_empty()
            || key.contains('%')
            || matches!(base, "tr" | "ws" | "xs" | "as" | "mt")
            || key == "x.pe"
            || key.starts_with("x.pe.")
        {
            return false;
        }
        if base == "xt" {
            exact = true;
            let valid = val
                .strip_prefix("urn:btmh:1220")
                .is_some_and(|h| hexn(h, 64))
                || val.strip_prefix("urn:btih:").is_some_and(|d| {
                    (d.len() == 40 && d.bytes().all(|c| c.is_ascii_hexdigit()))
                        || (d.len() == 32
                            && d.bytes()
                                .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)))
                });
            if !valid {
                return false;
            }
        }
    }
    exact
}
pub(crate) fn locator(uri: &str, required: Option<&str>) -> bool {
    if uri.len() > 512 || uri.contains('\\') || !uri.bytes().all(|c| (33..=126).contains(&c)) {
        return false;
    }
    let Some((scheme, r)) = uri.split_once(':') else {
        return false;
    };
    if required.is_some_and(|req| req != scheme)
        || list(&REG["forbidden_schemes"]).iter().any(|v| v == scheme)
    {
        return false;
    }
    match scheme {
        "nostr" => nostr(r),
        "magnet" => magnet(r),
        "seallink" | "ipfs" => {
            let Some(t) = r.strip_prefix("//") else {
                return false;
            };
            let mut seg = t.split('/');
            let Some(first) = seg.next() else {
                return false;
            };
            let simple = |s: &str| {
                !s.is_empty()
                    && !matches!(s, "." | "..")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            };
            if scheme == "seallink" {
                return t.len() <= 255
                    && t.contains('/')
                    && first
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    && std::iter::once(first).chain(seg).all(|s| {
                        simple(s)
                            && s.bytes().all(|b| {
                                b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)
                            })
                    });
            }
            (first.starts_with('b') || first.starts_with('z'))
                && first
                    .parse::<cid::Cid>()
                    .is_ok_and(|c| c.version() == cid::Version::V1)
                && seg.all(simple)
        }
        "https" | "wss" | "blossom" | "sftp" => {
            let Some(t) = r.strip_prefix("//") else {
                return false;
            };
            let n = t.find(['/', '?', '#']).unwrap_or(t.len());
            let path = &t[n..];
            if !host_port(&t[..n]) {
                return false;
            }
            match scheme {
                "blossom" => path.strip_prefix('/').is_some_and(|p| hexn(p, 64)),
                "sftp" => path.starts_with('/') && path.len() > 1 && !path.contains(['?', '#']),
                _ => required.is_none() || !path.contains('#'),
            }
        }
        _ => {
            (2..=16).contains(&scheme.len())
                && scheme.as_bytes()[0].is_ascii_lowercase()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        }
    }
}
