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
    static GLOBAL_V6: LazyLock<IpNet> = LazyLock::new(|| {
        REG["ssrf_protection_rules"]["require_ipv6_global_unicast_cidr"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    });
    if ip.is_ipv6() && !GLOBAL_V6.contains(&ip) {
        return false;
    }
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
        let key = key.to_ascii_lowercase();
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
fn scheme_valid(scheme: &str) -> bool {
    (2..=16).contains(&scheme.len())
        && scheme.as_bytes()[0].is_ascii_lowercase()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
}

fn uri_chars(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._~:/?[]@!$&'()*+,;=%-".contains(&b))
}

fn uvarint(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..63).step_by(7) {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return (shift == 0 || byte != 0).then_some(value);
        }
    }
    None
}

fn cidv1(value: &str) -> bool {
    if !value.starts_with(['b', 'z', 'f']) {
        return false;
    }
    let Ok((base, bytes)) = cid::multibase::decode(value) else {
        return false;
    };
    if cid::multibase::encode(base, &bytes) != value {
        return false;
    }
    let mut data = bytes.as_slice();
    uvarint(&mut data) == Some(1)
        && uvarint(&mut data).is_some()
        && uvarint(&mut data).is_some()
        && uvarint(&mut data).is_some_and(|n| n > 0 && n == data.len() as u64)
}

fn safe_path_part(part: &str) -> bool {
    if part.is_empty() || !uri_chars(part) || part.contains(['?', '[', ']']) {
        return false;
    }
    let decoded = part
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/");
    decoded
        .split('/')
        .all(|segment| !matches!(segment, "" | "." | ".."))
}

fn percent_escapes(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    })
}
fn safe_tail(tail: &str) -> bool {
    let path = tail.split('?').next().unwrap_or("");
    percent_escapes(tail)
        && uri_chars(tail)
        && !path.contains("//")
        && path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .all(safe_path_part)
}
fn authority_tail(text: &str) -> (&str, &str) {
    text.split_at(text.find(['/', '?']).unwrap_or(text.len()))
}
fn opaque_endpoint(text: &str, scheme: &str, rest: &str) -> bool {
    let (authority, path) = authority_tail(text);
    if authority.contains('%')
        || (!authority.starts_with('[')
            && (authority.contains("::") || authority.parse::<std::net::Ipv6Addr>().is_ok()))
    {
        return false;
    }
    if authority.starts_with('[')
        || authority
            .split_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return host_port(authority) && !path.starts_with('?') && safe_tail(path);
    }
    scheme_valid(scheme)
        && !rest.is_empty()
        && !rest.contains('@')
        && uri_chars(rest)
        && percent_escapes(rest)
}
fn unknown_locator(scheme: &str, rest: &str) -> bool {
    if !scheme_valid(scheme) || rest.contains(['#', '@']) || !percent_escapes(rest) {
        return false;
    }
    if let Some(t) = rest.strip_prefix("//") {
        let (authority, tail) = authority_tail(t);
        let opaque_id = !authority.is_empty()
            && authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_~".contains(&b))
            && !numeric_host(authority)
            && !blocked_name(authority)
            && !matches!(authority, "metadata" | "metadata-service");
        (opaque_id || host_port(authority)) && safe_tail(tail)
    } else {
        opaque_endpoint(&format!("{scheme}:{rest}"), scheme, rest)
    }
}
pub(crate) fn locator(uri: &str, required: Option<&str>) -> bool {
    if uri.len() > 512
        || uri.contains(['#', '\\'])
        || !percent_escapes(uri)
        || !uri.bytes().all(|c| (33..=126).contains(&c))
    {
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
            cidv1(first) && seg.all(|p| !p.contains('@') && safe_path_part(p))
        }
        "https" | "wss" | "blossom" | "sftp" => {
            let Some(t) = r.strip_prefix("//") else {
                return false;
            };
            let n = t.find(['/', '?', '#']).unwrap_or(t.len());
            let path = &t[n..];
            if !host_port(&t[..n]) || !uri_chars(path) {
                return false;
            }
            match scheme {
                "blossom" => path.strip_prefix('/').is_some_and(|p| hexn(p, 64)),
                "sftp" => {
                    !path.contains(['?', '#', '%'])
                        && path.strip_prefix('/').is_some_and(|p| {
                            p.split('/').all(|part| !matches!(part, "" | "." | ".."))
                        })
                }
                _ => (path.is_empty() || path.starts_with('/')) && safe_tail(path),
            }
        }
        _ => unknown_locator(scheme, r),
    }
}

fn blocked_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let rules = &REG["ssrf_protection_rules"];
    list(&rules["block_nonpublic_dns_names"])
        .iter()
        .any(|v| v == &host)
        || list(&rules["block_nonpublic_dns_suffixes"])
            .iter()
            .filter_map(Value::as_str)
            .any(|s| host.ends_with(s))
}

fn numeric_host(host: &str) -> bool {
    host.trim_end_matches('.').split('.').all(|part| {
        let s = part.to_ascii_lowercase();
        !s.is_empty()
            && (s.bytes().all(|b| b.is_ascii_digit())
                || s.strip_prefix("0x")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

fn transport_endpoint_inner(transport: &str, address: &str) -> bool {
    let colon = address.split_once(':');
    let scheme = colon
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    let normalized = || format!("{}:{}", scheme, colon.unwrap().1);
    match transport {
        "age" => {
            return address.strip_prefix("age1").is_some_and(|body| {
                (1..=256).contains(&body.len())
                    && body
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
        }
        "https" | "https-tls-spki" => {
            return scheme == "https" && locator(&normalized(), Some("https"))
        }
        "nostr" => {
            return matches!(&*scheme, "wss" | "nostr") && locator(&normalized(), Some(&scheme))
        }
        _ => {}
    }
    if let Some((_, tail)) = colon {
        let forbidden = list(&REG["forbidden_schemes"]).iter().any(|v| v == &scheme);
        let locator_scheme = matches!(
            scheme.as_str(),
            "https" | "wss" | "blossom" | "sftp" | "ipfs" | "seallink" | "nostr" | "magnet"
        );
        if let Some(authority_path) = tail.strip_prefix("//") {
            if !scheme_valid(&scheme) {
                return false;
            }
            if scheme == "ssh" {
                if transport != "ssh" || address.contains('?') {
                    return false;
                }
            } else if forbidden || locator_scheme {
                return locator(&normalized(), None);
            }
            let (authority, tail) = authority_tail(authority_path);
            return host_port(authority) && !authority_path.contains('@') && safe_tail(tail);
        }
        if forbidden || locator_scheme {
            return matches!(scheme.as_str(), "nostr" | "magnet") && locator(&normalized(), None);
        }
        return opaque_endpoint(address, &scheme, tail);
    }
    if let Some((local, host)) = address.split_once('@') {
        return matches!(transport, "email" | "openpgp" | "xmpp")
            && (1..=64).contains(&local.len())
            && hostname(host)
            && local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            });
    }
    let (host, tail) = authority_tail(address);
    crate::primitives::valid_rp(host) && hostname(host) && !tail.starts_with('?') && safe_tail(tail)
}

pub(super) fn transport_endpoint(transport: &str, address: &str) -> bool {
    !address.is_empty()
        && address.len() <= 512
        && address.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && !address.contains(['\\', '#'])
        && transport_endpoint_inner(&transport.to_ascii_lowercase(), address)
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
        for host in ["123.example", "example.a1", "8.8.4.4", "[2606:4700::1111]"] {
            assert!(host_port(host), "{host}");
        }
    }

    #[test]
    fn transport_binding_checks_schemes_and_host_grammar() {
        assert!(transport_endpoint("ssh", "ssh://host.example:22"));
        assert!(!transport_endpoint("ssh", "ssh://8.8.8.8@host.example"));
        assert!(!transport_endpoint("ssh", "ssh://[4000::1]"));
        assert!(!transport_endpoint("future", "ssh://host.example"));
        assert!(!transport_endpoint("future", "javascript:foo"));
        assert!(!locator("sftp://host.example/a/%2E/b", None));
        assert!(locator("sftp://host.example/a/b", None));
    }

    #[test]
    fn cid_binary_framing_and_multibase_canonicality() {
        use cid::multibase::{encode, Base};
        // Unknown multicodec and multihash codes remain portable uvarints.
        let bytes = [1, 0xc3, 0x01, 0x90, 0x03, 0x01, 0xaa];
        for encoding in [Base::Base32Lower, Base::Base16Lower, Base::Base58Btc] {
            assert!(cidv1(&encode(encoding, bytes)));
        }
        for value in [
            "f8100551201aa",
            "f0155920001aa",
            "f0155128100aa",
            "f01551200",
            "f01551201aabb",
            "f01551202aa",
            "f00551201aa",
            "f01551201AA",
        ] {
            assert!(!cidv1(value), "{value}");
        }
        for path in ["%2e%2E", "%2f..", "a[0]", "..", "", "a@b"] {
            assert!(
                !locator(&format!("ipfs://f01551201aa/{path}"), None),
                "{path}"
            );
        }
    }

    #[test]
    fn transport_addresses_preserve_scheme_host_and_port_boundaries() {
        for (transport, address, expected) in [
            ("ssh", "SSH://git.example.org/repo", true),
            ("ssh", "SSH://git.example.org/a/../b", false),
            ("custom", "HTTPS://127.0.0.1/x", false),
            ("custom", "ftp://files.example.org/x", false),
            ("email", "a..b@example.org", false),
            ("email", "a.b@example.org", true),
            ("matrix", "a@example.org", false),
            ("custom", "2130706433", false),
            ("custom", "0x7f000001", false),
            ("signal", "signal:alice.42", true),
            ("custom", "hello~", false),
        ] {
            assert_eq!(
                transport_endpoint(transport, address),
                expected,
                "{address}"
            );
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
        assert!(!locator("https://[4000::1]/", None));
        assert!(!locator("wss://example.org/#", Some("wss")));
    }
}
