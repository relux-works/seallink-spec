//! # sl-tier2 — PROFILE-artifact-v1 §3 Tier-2 SPV name-history verification
//!
//! Clean-room implementation of the `seallink-tier2-name-history/1` verifier
//! (`SL-ARTF-001`, `SL-ARTF-005`, `SL-ARTF-006`) for lightweight `artifact-notarization`
//! Gatekeepers:
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`wire`] | SPEC-01 §7 pipeline for the page object (sizes, type, module gate, closed schema, Step 9b policy passes). |
//! | [`checkpoint`] | `TrustedHeaderCheckpoint` parse / emit / comparison. |
//! | [`headers`] | Page header chain: checkpoint / genesis anchoring, PoW + `CAuxPow`, contiguity, linkage, MTP(11), `+2h`, retarget. |
//! | [`updates`] | `SegWitNameUpdateProof` checks 1–7, name-UTXO chain, cursor continuity, cold rotation, `owner_authored`, `SLNK` parity. |
//! | [`namevalue`] | 520-byte Restricted JCS, closed `name-value.schema.json`, `SL-IDEN-003` disjointness. |
//! | [`page`] | [`verify_tier2_name_history_page`]: one page, refusal order, liveness, `next_cursor` / `final_owner_policy` / `next_header_checkpoint`, minimum chain work. |
//! | [`history`] | [`verify_tier2_name_history`]: chain pages (cursor, checkpoint and owner policy carried across pages). |
//!
//! Consensus primitives (headers, AuxPoW, transactions, BIP-143, ECDSA, name scripts, `SLNK`
//! frames, `ScriptPolicy`) come from `sl-ledger`; JCS, schemas and the registry from `sl-core`.
//!
//! Refusal codes: `ACTION_UNSUPPORTED` (module disabled), `WIRE_*` / `CHAIN_SCRIPT_UNSUPPORTED`
//! (wire pipeline and policy scope), `CHAIN_MISMATCH` (network binding),
//! `ORIGIN_STATUS_INCOMPLETE` (critical forward-only or unresolved `0x13` frames), and
//! `TICKET_PROOF_INVALID` for every other violation.
//!
//! Trust boundary (PROFILE-artifact §3.1): a verified page proves prefix authenticity up to
//! [`Tier2PageResult::verified_tip_height`]; tail completeness needs `k >= 2` providers or a
//! Tier-1 node.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checkpoint;
pub mod config;
pub mod error;
pub mod headers;
pub mod history;
pub mod namevalue;
pub mod page;
pub mod updates;
pub mod wire;

pub use checkpoint::TrustedHeaderCheckpoint;
pub use config::{Tier2Config, MAINNET_GENESIS, MODULE_ARTIFACT_NOTARIZATION, PAGE_TYPE};
pub use error::{Tier2Error, Tier2Result};
pub use history::{verify_tier2_name_history, Tier2HistoryResult};
pub use namevalue::{check_role_owner_disjointness, parse_name_value};
pub use page::{parse_expected_owner_policy, verify_tier2_name_history_page, Tier2Cursor, Tier2PageResult};
pub use updates::VerifiedUpdate;
pub use wire::check_page_wire;
