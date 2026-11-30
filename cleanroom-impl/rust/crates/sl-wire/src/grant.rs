//! Grant-level helpers that sit directly on top of the wire pipeline.

use sl_core::{codes, payload_of, Value, WireError};

/// `true` iff `action` is registered in `registry/actions.json` as a mechanical effect.
pub fn is_mechanical(action: &str) -> bool {
    sl_core::registry().action(action).and_then(|a| a.bool_of("mechanical")).unwrap_or(false)
}

/// Mechanical effect text ban (`SL-ARCH-004`, SPEC-06 §1 / §4 step 11c): a grant carrying
/// `terms_text` is refused (`GRANT_TEXT_FORBIDDEN`) by a mechanical effect executor.
///
/// `executed_action` is the action being executed (an invocation's `action`); with `None`
/// the grant's own capabilities decide (any mechanical capability action refuses).
// SPEC-GAP WIRE-G12
pub fn check_text_ban(grant: &Value, executed_action: Option<&str>) -> Result<(), WireError> {
    let p = payload_of(grant);
    if p.get("terms_text").is_none() {
        return Ok(());
    }
    let mechanical = match executed_action {
        Some(a) => is_mechanical(a),
        None => p.arr_of("capabilities").iter().filter_map(|c| c.str_of("action")).any(is_mechanical),
    };
    if mechanical {
        return Err(WireError::new(codes::GRANT_TEXT_FORBIDDEN, "terms_text on a grant executed by a mechanical effect executor"));
    }
    Ok(())
}
