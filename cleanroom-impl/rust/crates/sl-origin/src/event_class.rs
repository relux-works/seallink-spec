//! Verifier-derived `GuardianEventClass` (SPEC-04 §3.1 item 2, `SL-ORIG-004`) and the
//! revision-denominated threshold `required(E)` (item 3, `SL-ORIG-005`).

use sl_core::Value;
use std::fmt;

/// The closed, linearly ordered `GuardianEventClass`
/// (`routine_read < effect_grant < contract_assent < custody_change`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventClass {
    RoutineRead,
    EffectGrant,
    ContractAssent,
    CustodyChange,
}

impl EventClass {
    /// All classes in order.
    pub const ALL: [EventClass; 4] = [EventClass::RoutineRead, EventClass::EffectGrant, EventClass::ContractAssent, EventClass::CustodyChange];

    /// Wire spelling (`QuorumMap` key, `guardian_context.event_class`).
    pub fn as_str(self) -> &'static str {
        match self {
            EventClass::RoutineRead => "routine_read",
            EventClass::EffectGrant => "effect_grant",
            EventClass::ContractAssent => "contract_assent",
            EventClass::CustodyChange => "custody_change",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<EventClass> {
        EventClass::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

impl fmt::Display for EventClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Registered class of one capability action (`registry/actions.json` `guardian_event_class`),
/// `None` for an unrecognized / custom action.
pub fn action_class(action: &str) -> Option<EventClass> {
    sl_core::registry().action(action).and_then(|a| a.str_of("guardian_event_class")).and_then(EventClass::parse)
}

/// Derive the required class of a `guardian_context` carrier from the object type, structural
/// flags (`delegate`, `contract_id`, `single_use`, `quotas`) and every capability's `action`
/// (maximum across capabilities). Unknown / custom actions fail closed to `contract_assent`
/// (`custody_change` when `delegate` is present); never downgraded to `routine_read`.
///
/// Accepts an envelope (`{payload, ...}`) or a bare payload.
pub fn derive_event_class(doc: &Value) -> EventClass {
    let p = sl_core::payload_of(doc);
    match p.str_of("type").unwrap_or("") {
        "seallink-grant/1" => {
            let delegate = p.has("delegate");
            let mut class = EventClass::RoutineRead;
            if delegate {
                class = class.max(EventClass::CustodyChange);
            }
            if p.has("contract_id") {
                class = class.max(EventClass::ContractAssent);
            }
            let single_use = p.get("revocation").and_then(|r| r.str_of("kind")) == Some("single_use");
            if single_use {
                class = class.max(EventClass::EffectGrant);
            }
            for cap in p.arr_of("capabilities") {
                if cap.has("quotas") {
                    class = class.max(EventClass::EffectGrant);
                }
                let c = match cap.str_of("action").and_then(action_class) {
                    Some(c) => c,
                    None if delegate => EventClass::CustodyChange,
                    None => EventClass::ContractAssent,
                };
                class = class.max(c);
            }
            class
        }
        "seallink-assent/1" => match p.str_of("target_type") {
            Some("seallink-migration/1") => EventClass::CustodyChange,
            _ => EventClass::ContractAssent,
        },
        "seallink-termination/1" | "seallink-statement/1" => EventClass::ContractAssent,
        _ => EventClass::ContractAssent,
    }
}

/// `required(E) = max(min, ceil(num * revision_size / den))` from a `QuorumMap` (`None` if the
/// class entry is missing or malformed).
pub fn required_slots(quorums: &Value, class: EventClass, revision_size: u64) -> Option<u64> {
    sl_wire::required_slots(quorums.get(class.as_str())?, revision_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(extra: Value) -> Value {
        let mut p = sl_core::parse_json(br#"{"type":"seallink-grant/1","capabilities":[{"action":"mail/read"}]}"#).unwrap();
        if let (Some(m), Some(e)) = (p.as_object_mut(), extra.as_object()) {
            for (k, v) in e.iter() {
                m.insert(k.clone(), v.clone());
            }
        }
        sl_core::obj! { "payload" => p }
    }

    #[test]
    fn derived_classes() {
        let j = |s: &str| sl_core::parse_json(s.as_bytes()).unwrap();
        assert_eq!(derive_event_class(&grant(j("{}"))), EventClass::RoutineRead);
        assert_eq!(derive_event_class(&grant(j(r#"{"revocation":{"kind":"single_use"}}"#))), EventClass::EffectGrant);
        assert_eq!(derive_event_class(&grant(j(r#"{"capabilities":[{"action":"mail/read","quotas":[]}]}"#))), EventClass::EffectGrant);
        assert_eq!(derive_event_class(&grant(j(r#"{"capabilities":[{"action":"mail/send"}]}"#))), EventClass::EffectGrant);
        assert_eq!(derive_event_class(&grant(j(r#"{"contract_id":"00"}"#))), EventClass::ContractAssent);
        assert_eq!(derive_event_class(&grant(j(r#"{"capabilities":[{"action":"x/custom"}]}"#))), EventClass::ContractAssent);
        assert_eq!(derive_event_class(&grant(j(r#"{"delegate":{},"capabilities":[{"action":"x/custom"}]}"#))), EventClass::CustodyChange);
        assert_eq!(derive_event_class(&grant(j(r#"{"delegate":{}}"#))), EventClass::CustodyChange);
        let assent = |t: &str| sl_core::obj! { "payload" => sl_core::obj! { "type" => "seallink-assent/1", "target_type" => t } };
        assert_eq!(derive_event_class(&assent("seallink-contract/1")), EventClass::ContractAssent);
        assert_eq!(derive_event_class(&assent("seallink-migration/1")), EventClass::CustodyChange);
        assert_eq!(derive_event_class(&sl_core::obj! { "payload" => sl_core::obj! { "type" => "seallink-termination/1" } }), EventClass::ContractAssent);
    }

    #[test]
    fn required_threshold() {
        let q = sl_core::parse_json(br#"{"routine_read":{"num":1,"den":2,"min":1},"contract_assent":{"num":1,"den":1,"min":2}}"#).unwrap();
        assert_eq!(required_slots(&q, EventClass::RoutineRead, 3), Some(2));
        assert_eq!(required_slots(&q, EventClass::RoutineRead, 1), Some(1));
        assert_eq!(required_slots(&q, EventClass::ContractAssent, 2), Some(2));
        assert_eq!(required_slots(&q, EventClass::EffectGrant, 2), None);
        assert!(EventClass::RoutineRead < EventClass::CustodyChange);
    }
}
