//! Hash helpers used by the signature schemes, re-exported from `sl-core` (SPEC-01 §3 / §4.2 rule 5):
//! `sha256`, `sha512`, BIP-340 `tagged_hash`, and the slot-bound `guardian_approval_digest`
//! `H_tag("seallink-guardian-approval/1", signing_digest || uint32_be(slot) || UTF8(guardian_name))`.

pub use sl_core::{guardian_approval_digest, sha256, sha512, tagged_hash};
