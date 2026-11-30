//! `RpIdStr` syntax and strict `clientData.origin` -> `rp_id` binding (SPEC-01 §4.1 FIDO2 rules 1 and 3).

/// `RpIdStr` (`schemas/common.schema.json`): `"localhost"` or a lowercase LDH DNS name with >= 2 labels,
/// each label 1..63 chars `[a-z0-9-]` not starting/ending with `-`, total length 3..253.
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    if rp_id.len() < 3 || rp_id.len() > 253 {
        return false;
    }
    if rp_id == "localhost" {
        return true;
    }
    let labels: Vec<&str> = rp_id.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|l| is_ldh_label(l))
}

/// One RFC 1035 lowercase LDH label as in the `RpIdStr` pattern.
fn is_ldh_label(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter().all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// Strict `clientData.origin` check: exact member of `allowed_origins` (native clients), or
/// `https://<host>[:<port>]` with `host == rp_id` or `host` ending in `"." + rp_id`; for
/// `rp_id == "localhost"`, exactly `http(s)://localhost[:<port>]`.
pub fn origin_matches(origin: &str, rp_id: &str, allowed_origins: &[String]) -> bool {
    if origin.is_empty() {
        return false;
    }
    if allowed_origins.iter().any(|a| a == origin) {
        return true;
    }
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if let Some(r) = origin.strip_prefix("http://") {
        if rp_id != "localhost" {
            return false;
        }
        r
    } else {
        return false;
    };
    // No path, query, fragment, backslash, userinfo (and no percent-escapes or other bytes in a host).
    if rest.bytes().any(|c| matches!(c, b'/' | b'?' | b'#' | b'\\' | b'@')) {
        return false;
    }
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        if !valid_port(p) {
            return false;
        }
    }
    if rp_id == "localhost" {
        // SPEC-GAP SLCRYPTO-G2: localhost rp_id admits only the exact host "localhost".
        return host == "localhost";
    }
    // SPEC-GAP SLCRYPTO-G2: the host must itself be a lowercase LDH DNS name (no empty labels).
    let host_ok = host.split('.').all(is_ldh_label);
    if !host_ok {
        return false;
    }
    host == rp_id || (host.len() > rp_id.len() + 1 && host.ends_with(rp_id) && host.as_bytes()[host.len() - rp_id.len() - 1] == b'.')
}

/// Port `1..=65535`, ASCII decimal digits without leading zeros.
fn valid_port(p: &str) -> bool {
    // SPEC-GAP SLCRYPTO-G2: leading-zero ports (e.g. ":0443") are refused as non-canonical.
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) || p.starts_with('0') {
        return false;
    }
    matches!(p.parse::<u32>(), Ok(n) if (1..=65535).contains(&n))
}
