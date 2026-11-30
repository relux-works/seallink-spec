//! Step 9b.2 `LocatorUri` policy against `registry/locator-schemes.json` (`WIRE_STRING`).
//!
//! The Step 8 `LocatorUri` pattern already enforces printable-ASCII RFC 3986 shape without
//! userinfo (`WIRE_MEMBER`). This pass adds the registry policy (SPEC-01 §7 9b.2, SPEC-03 §4):
//! forbidden schemes refuse; every allowed scheme must satisfy its strict per-scheme syntax;
//! unrecognized non-forbidden schemes pass (never auto-fetched).

use sl_core::{codes, WireError};

fn err(uri: &str, why: &str) -> WireError {
    WireError::new(codes::WIRE_STRING, format!("LocatorUri {uri:?}: {why}"))
}

/// Split `scheme:rest`.
fn split_scheme(uri: &str) -> Option<(&str, &str)> {
    let i = uri.find(':')?;
    Some((&uri[..i], &uri[i + 1..]))
}

/// `[userinfo@]host[:port]` authority → `(host, port)`; refuses userinfo.
fn parse_authority(auth: &str) -> Result<(&str, Option<&str>), &'static str> {
    if auth.contains('@') {
        return Err("userinfo in authority");
    }
    if auth.is_empty() {
        return Err("empty authority");
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest.find(']').ok_or("unterminated IPv6 literal")?;
        let host = &auth[..end + 2];
        let after = &rest[end + 1..];
        return match after {
            "" => Ok((host, None)),
            p if p.starts_with(':') => Ok((host, Some(&p[1..]))),
            _ => Err("garbage after IPv6 literal"),
        };
    }
    if auth.contains('[') || auth.contains(']') {
        return Err("bracket outside IPv6 literal");
    }
    match auth.rfind(':') {
        Some(i) => {
            if auth[..i].contains(':') {
                return Err("multiple ':' in authority");
            }
            Ok((&auth[..i], Some(&auth[i + 1..])))
        }
        None => Ok((auth, None)),
    }
}

/// Port syntax `1..=65535` (decimal, no leading zeros).
fn port_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && !p.starts_with('0') && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
}

/// DNS-ish registered name: labels `[A-Za-z0-9-]`, 1..63 chars, no leading/trailing `-`.
fn reg_name_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') && !l.starts_with('-') && !l.ends_with('-'))
}

fn ipv4(h: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut o = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        o[i] = p.parse::<u16>().ok().filter(|n| *n <= 255)? as u8;
    }
    Some(o)
}

/// Loopback / link-local / unspecified literal (SPEC-01 §7 9b.2: "no userinfo/loopback/link-local literal").
// SPEC-GAP WIRE-G7: which host literals count as "loopback/link-local".
fn forbidden_host_literal(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Some(o) = ipv4(&h) {
        return o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254);
    }
    if let Some(inner) = h.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let inner = inner.split('%').next().unwrap_or("");
        return inner == "::1" || inner == "::" || inner.starts_with("fe8") || inner.starts_with("fe9") || inner.starts_with("fea") || inner.starts_with("feb") || inner.starts_with("::ffff:127.");
    }
    false
}

/// Host must be a registered name or an IP literal that is not loopback / link-local.
fn host_ok(host: &str) -> bool {
    if forbidden_host_literal(host) {
        return false;
    }
    if host.starts_with('[') {
        let inner = &host[1..host.len() - 1];
        return !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.');
    }
    reg_name_ok(host)
}

/// `//authority[/path...]` → `(authority, path_and_rest)`.
fn hier(rest: &str) -> Option<(&str, &str)> {
    let r = rest.strip_prefix("//")?;
    let end = r.find(['/', '?', '#']).unwrap_or(r.len());
    Some((&r[..end], &r[end..]))
}

fn check_authority_host(uri: &str, rest: &str) -> Result<(), WireError> {
    let (auth, _) = hier(rest).ok_or_else(|| err(uri, "missing '//' authority"))?;
    let (host, port) = parse_authority(auth).map_err(|w| err(uri, w))?;
    if !host_ok(host) {
        return Err(err(uri, "host is not a public host name or literal"));
    }
    if let Some(p) = port {
        if !port_ok(p) {
            return Err(err(uri, "port outside 1..65535"));
        }
    }
    Ok(())
}

const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Validate one `LocatorUri` value against `registry/locator-schemes.json`.
pub fn check_locator(uri: &str) -> Result<(), WireError> {
    let reg = sl_core::registry().locator_schemes();
    let (scheme, rest) = split_scheme(uri).ok_or_else(|| err(uri, "no scheme"))?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if reg.arr_of("forbidden_schemes").iter().any(|s| s.as_str() == Some(scheme_lc.as_str())) {
        return Err(err(uri, "forbidden scheme"));
    }
    let allowed = reg.arr_of("allowed_schemes").iter().any(|s| s.str_of("scheme") == Some(scheme_lc.as_str()));
    if !allowed {
        // Unrecognized non-forbidden future scheme: wire-valid, never auto-fetched.
        return Ok(());
    }
    if uri.bytes().any(|c| c == b'\\' || c <= b' ' || c >= 0x7f) {
        return Err(err(uri, "non-printable / backslash"));
    }
    match scheme_lc.as_str() {
        "https" | "sftp" => {
            check_authority_host(uri, rest)?;
        }
        "seallink" => {
            let (auth, _) = hier(rest).ok_or_else(|| err(uri, "seallink:// requires an authority"))?;
            if auth.is_empty() || auth.contains('@') || auth.contains(':') {
                return Err(err(uri, "seallink://<name> authority"));
            }
        }
        "blossom" => {
            let (auth, path) = hier(rest).ok_or_else(|| err(uri, "missing '//' authority"))?;
            let (host, port) = parse_authority(auth).map_err(|w| err(uri, w))?;
            if !host_ok(host) {
                return Err(err(uri, "host is not a public host name or literal"));
            }
            if let Some(p) = port {
                if !port_ok(p) {
                    return Err(err(uri, "port outside 1..65535"));
                }
            }
            let h = path.strip_prefix('/').ok_or_else(|| err(uri, "blossom://<host>/<64hex> path"))?;
            if !sl_core::is_lower_hex(h, 64) {
                return Err(err(uri, "blossom path must be exactly 64 lowercase hex"));
            }
        }
        "ipfs" => {
            let (cid, _) = hier(rest).ok_or_else(|| err(uri, "ipfs://<cidv1>"))?;
            // CIDv1 multibase: base32 lower ('b') or base36 ('k').
            let ok = match cid.as_bytes().first() {
                Some(b'b') => cid.len() > 8 && cid[1..].bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c)),
                Some(b'k') => cid.len() > 8 && cid[1..].bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                _ => false,
            };
            if !ok {
                return Err(err(uri, "not a CIDv1"));
            }
        }
        "nostr" => {
            let hrp_ok = ["nevent1", "naddr1", "note1", "npub1", "nprofile1"].iter().any(|h| rest.starts_with(h));
            let sep = rest.rfind('1');
            let ok = hrp_ok && sep.is_some_and(|i| rest.len() - i > 6 && rest[i + 1..].bytes().all(|c| BECH32.contains(&c)));
            if !ok {
                return Err(err(uri, "not a NIP-19 bech32 entity"));
            }
        }
        "magnet" => {
            let q = rest.strip_prefix('?').ok_or_else(|| err(uri, "magnet:?xt=..."))?;
            let mut xt = false;
            for kv in q.split('&') {
                let (k, v) = kv.split_once('=').ok_or_else(|| err(uri, "magnet parameter without '='"))?;
                let base = k.split('.').next().unwrap_or(k);
                if matches!(k, "tr" | "ws" | "xs" | "as" | "x.pe") || matches!(base, "tr" | "ws" | "xs" | "as") {
                    return Err(err(uri, "forbidden magnet SSRF parameter"));
                }
                if base == "xt" {
                    let ok = if let Some(h) = v.strip_prefix("urn:btmh:") {
                        h.len() == 68 && h.starts_with("1220") && sl_core::is_lower_hex(&h[4..], 64)
                    } else if let Some(h) = v.strip_prefix("urn:btih:") {
                        (h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit())) || (h.len() == 32 && h.bytes().all(|c| c.is_ascii_alphabetic() || (b'2'..=b'7').contains(&c)))
                    } else {
                        false
                    };
                    if !ok {
                        return Err(err(uri, "magnet xt must be urn:btmh:1220<64hex> or urn:btih:<hash>"));
                    }
                    xt = true;
                }
            }
            if !xt {
                return Err(err(uri, "magnet without xt"));
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_locator;

    #[test]
    fn schemes() {
        for ok in [
            "https://cdn.example.org/a.webp",
            "blossom://example.org:65535/d079f080155a4b6ee3f8a64075f8263b709ed08363b49b0ce28aca6c1976cbdd",
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            "nostr:npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4k",
            "ar://txid-example-future-scheme",
            "seallink://id/alice",
        ] {
            assert!(check_locator(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://insecure.example.org/a.webp",
            "javascript:alert(1)",
            "blossom://example.org:65536/1121027dd41ae5fd2a2bfab4b41d9920bfa956e3cbca6678bce0ce7e1f7af4b2",
            "magnet:?xt=urn:btmh:12205845647c90ccd3f3a99308ecefe35da1e7db9fe1d2ae24ceb40dbe6695a8f671&tr=http://tracker.example/announce",
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://169.254.1.1/x",
        ] {
            assert_eq!(check_locator(bad).unwrap_err().code, "WIRE_STRING", "{bad}");
        }
    }
}
