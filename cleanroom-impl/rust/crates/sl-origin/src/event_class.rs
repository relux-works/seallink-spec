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
