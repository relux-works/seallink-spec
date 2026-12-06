use super::list;
use ipnet::IpNet;
use serde_json::Value;
use std::{net::IpAddr, sync::LazyLock};

static REG: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../contract/registry/locator-schemes.json")).unwrap()
});
static NON_GLOBAL: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    REG["ssrf_protection_rules"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with("block_") && !k.starts_with("block_nonpublic_dns"))
        .flat_map(|(_, v)| v.as_array().expect("CIDR registry array"))
        .map(|v| {
            v.as_str()
                .unwrap()
                .parse::<IpNet>()
                .expect("CIDR registry entry")
        })
        .collect()
});
fn public(ip: IpAddr) -> bool {
    !NON_GLOBAL
        .iter()
        .any(|net| net.contains(&ip) || net.contains(&ip.to_canonical()))
}
fn hostname(h: &str) -> bool {
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        return public(ip.into());
    }
    crate::primitives::valid_rp(h)
        && !list(&REG["ssrf_protection_rules"]["block_nonpublic_dns_names"])
            .iter()
            .any(|v| v == h)
        && !list(&REG["ssrf_protection_rules"]["block_nonpublic_dns_suffixes"])
            .iter()
            .filter_map(Value::as_str)
            .any(|suffix| h.ends_with(suffix))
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
                _ => !path.contains('#'),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_host_uses_the_literal_wire_spelling() {
        for host in [
            "Example.org",
            "example.1a",
            "example.org.",
            "meta.internal.",
            "0177.0.0.1",
            "127.1",
            "0x7f.0.0.1",
            "2130706433",
            "id_under.example",
        ] {
            assert!(!host_port(host), "{host}");
        }
        for host in ["123.example", "example.a1", "8.8.4.4", "[4000::1]"] {
            assert!(host_port(host), "{host}");
        }
    }

    // Use the registry boundaries rather than a runtime global-unicast classification.
    #[test]
    fn registry_only_and_no_fragments() {
        for u in [
            "https://[5f00::1]/",
            "https://[::ffff:8.8.8.8]/",
            "https://192.0.2.1/",
            "https://my.corp/",
            "https://example.org/a#fragment",
        ] {
            assert!(!locator(u, None), "{u}");
        }
        assert!(locator("https://8.8.8.8/path?q=a&b", None));
        assert!(locator("https://[4000::1]/", None));
        assert!(!locator("wss://example.org/#", Some("wss")));
    }
}
