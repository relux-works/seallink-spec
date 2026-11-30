//! # sl-wire — SealLink v1.0.0-draft.16 wire pipeline (SPEC-01 §7 Steps 6–9b) and Constraint Algebra
//!
//! Builds on `sl-core` (Steps 1–5, registry, schemas), `sl-crypto` (keys, signatures) and
//! `sl-ledger` (`ScriptPolicy` semantics).
//!
//! * [`verify_wire_bytes`] / [`verify_wire_value`] / [`verify_parsed`]: the full pipeline with
//!   exact refusal codes and precedence ([`pipeline`] has the step table); [`WireOptions`]
//!   carries enabled modules, expected type, size overrides and FIDO2 origins.
//! * [`algebra`]: the 7-predicate Constraint Algebra (match, conservative narrowing,
//!   capability attenuation `SL-WIRE-017`).
//! * [`locator`]: `LocatorUri` policy (`registry/locator-schemes.json`).
//! * [`guardian`]: SPEC-04 `SL-ORIG-016` guardianship consistency invariants.
//! * [`grant`]: mechanical-effect text ban (`GRANT_TEXT_FORBIDDEN`).
//! * [`passes`]: the individual Step 7b / 8 / 9a / 9b passes (reusable by domain verifiers).
//!
//! Errors are [`sl_core::WireError`] (`code` = registered refusal code).

pub mod algebra;
pub mod grant;
pub mod guardian;
pub mod index;
pub mod locator;
pub mod options;
pub mod passes;
pub mod pipeline;

pub use algebra::{capabilities_narrow, capability_narrows, predicate_matches, predicate_narrows, where_first_failure, where_matches, Predicate, PredicateError, Scalar};
pub use guardian::{check_guardian_consistency, check_origin_structure, required_slots};
pub use index::RefIndex;
pub use locator::check_locator;
pub use options::{WireOptions, FIDO2_MODULE, OPTIONAL_MODULES};
pub use pipeline::{locate_type, verify_object, verify_parsed, verify_wire_bytes, verify_wire_value, WireObject};
pub use sl_core::WireError;
