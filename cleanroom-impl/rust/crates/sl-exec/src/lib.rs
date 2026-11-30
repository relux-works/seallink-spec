//! # sl-exec — SealLink v1.0.0-draft.16 SPEC-06 executor
//!
//! Invocation admission, bounded depth-2 delegation, two-phase execution with late receipt
//! settlement, and optional bearer sessions.
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`config`] | [`ExecutorConfig`] (`executor_cfg`) and [`ExecOptions`] (verifier defaults, modules). |
//! | [`action`] | [`ActionProfile`]: `registry/actions.json` or local extension profiles. |
//! | [`grant`], [`bundle`], [`chain`] | grant view, presentation bundle, `proof_path` location and Step 3a wire checks. |
//! | [`closures`] | Step 6 durable closure check. |
//! | [`issuer`] | Step 7a root issuer identity and `link.grant` binding. |
//! | [`delegation`] | Step 9: R8.5, R8.6, rows, stop coins, child narrowing. |
//! | [`revocation`] | Step 10a–10c: windows, `window_only`, issuance anchors, seals. |
//! | [`binding`] | Step 10d executor binding and Step 11d target authority. |
//! | [`backing`] | **reusable backing-grant chain verification** (Steps 6–11, Step 12 calendar recheck). |
//! | [`quota`] | quota plans, buckets, balances. |
//! | [`invoke`] | the 12-step pipeline and Phase-1 `admit_and_reserve`. |
//! | [`commit`] | Phase-2 `commit_result`: receipt verification, 1-to-1 reconciliation, settlement. |
//! | [`session`] | §5 bearer sessions: open / extend / close and per-use verification. |
//! | [`deps`] | integration points with `sl-origin`, `sl-contracts`, `sl-logs`, `sl-identity`. |
//!
//! Every refusal is an [`sl_journal::Refusal`] carrying the exact registry code.

pub mod action;
pub mod backing;
pub mod binding;
pub mod bundle;
pub mod chain;
pub mod closures;
pub mod commit;
pub mod config;
pub mod delegation;
pub mod deps;
pub mod grant;
pub mod invoke;
pub mod issuer;
pub mod quota;
pub mod revocation;
pub mod session;

pub use action::ActionProfile;
pub use backing::{verify_backing_chain, verify_grant_chain, BackingOutcome, BackingRequest, GrantChainRequest, VerifiedGrantChain};
pub use bundle::Bundle;
pub use chain::{GrantChain, PathEntry};
pub use commit::{commit_result, CommitOptions, CommitOutcome};
pub use config::{ExecOptions, ExecutorConfig};
pub use deps::IssuerStatus;
pub use grant::Grant;
pub use invoke::{admit_and_reserve, Admission, InvocationRequest, Reservation, WriteFault};
pub use revocation::SingleUseCtx;
pub use session::{verify_bearer_session, verify_session_open, BearerRequest, BearerUse, SessionOpenRequest, SessionOutcome};
pub use quota::QuotaLine;
pub use sl_journal::{FencedJournal, RResult, Refusal};
