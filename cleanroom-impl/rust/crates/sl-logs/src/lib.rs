//! # sl-logs — SealLink v1.0.0-draft.16 SPEC-05 §4–§7 and PROFILE-artifact-v1 §2
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`mod@env`] | [`LogsConfig`], cumulative `0x14` walk [`Budget`], chain helpers. |
//! | [`checkpoint`] | `seallink-log-checkpoint/1` parsing, `0x14` anchors and layout, roots, `log_seal` walk, head freshness. |
//! | [`head`] | Persisted `log-head` entries: equivocation, honest RBF / reorg, persistence, log closures. |
//! | [`lineage`] | Authenticated handover (`predecessor_chain`, persisted terminal heads). |
//! | [`logcp`] | [`verify_log_checkpoint`]. |
//! | [`records`] | Log scope membership, batch inclusion, state records and `StateRecordInclusion`. |
//! | [`item`] | `log_tracked` items: inclusion at `h_cp`, head, heartbeat, `expected_log_id`, SMT denials. |
//! | [`signer`] | `link.<role>` signer binding with `0x0b` cutoffs. |
//! | [`record`] | Signed-form anchors, persisted closures, revocable seals, subjects, windows. |
//! | [`credential`] / [`notary`] / [`release`] | [`verify_credential`], [`verify_notary_act`], [`verify_release`]. |
//! | [`fraud`] | [`verify_log_fraud`]: `revocation_omission`, `illegal_reversion`, `invalid_checkpoint_chain`, durable `LOG_COMPROMISED`. |
//! | [`ticket`] | [`verify_artifact_ticket`]: PROFILE-artifact-v1 Gatekeeper (`seallink-ticket/1` x `GatekeeperPolicy`). |
//!
//! Every refusal is an [`sl_chain::Refusal`] carrying the exact registry code. Functions that
//! may write durable state take `Option<&mut FencedJournal>`: `log-head` entries for verified
//! heads, `LOG_COMPROMISED` log closures (equivocation, proven fraud), `CRED_REVOKED_FOR_CAUSE` /
//! `SEAL_SPENT` closures for withdrawn records, and `0x0b` role closures
//! ([`LogsConfig::write_issuer_closures`]). One [`Budget`] bounds every `0x14` walk of a call.
//!
//! ```ignore
//! let cfg = LogsConfig { chain: chain_cfg, required_depth, ..Default::default() };
//! let mut budget = Budget::new(cfg.max_total_0x14_steps);
//! let cred = verify_credential(&view, &cfg, &CredentialRequest { credential: Some(env), anchor_txid, ..Default::default() }, journal.as_mut(), &mut budget)?;
//! let head = verify_log_checkpoint(&view, &cfg, &CheckpointRequest::head(cp, txid), journal.as_mut(), &mut budget)?;
//! let fraud = verify_log_fraud(&view, &cfg, fraud_proof, journal.as_mut(), &mut budget)?;   // closes the log
//! let ok = verify_artifact_ticket(&view, &cfg, policy, ticket, &gossip, journal.as_mut(), &mut budget)?;
//! ```

pub mod checkpoint;
pub mod credential;
pub mod env;
pub mod fraud;
pub mod head;
pub mod item;
pub mod lineage;
pub mod logcp;
pub mod notary;
pub mod record;
pub mod records;
pub mod release;
pub mod signer;
pub mod ticket;

pub use checkpoint::{anchor_checkpoint, check_head_fresh, check_layout, walk_seal_chain, Anchored, Checkpoint, WalkEnd, ACTION_LOG_CHECKPOINT, CHECKPOINT_TYPE};
pub use credential::{credential_denial_key, verify_credential, verify_tracked, CredentialRequest, TrackedOptions, VerifiedCredential, CREDENTIAL_TYPE};
pub use env::{Budget, LogsConfig};
pub use fraud::{verify_log_fraud, FraudMode, ProvenFraud, FRAUD_TYPE};
pub use head::{apply_head, close_log, log_closed, HeadEffect, LogHead};
pub use item::{check_denial, check_item_denials, verify_log_item, DenialCheck, DenialState, LogCtx, LogItem, LogItemOptions, VerifiedItem};
pub use lineage::{authenticate_lineage, authenticate_lineage_with, Lineage, PredLink};
pub use logcp::{verify_log_checkpoint, CheckpointRequest, VerifiedCheckpoint};
pub use notary::{act_denial_key, check_artifact_target, target_denial_key, verify_notary_act, NotaryRequest, VerifiedNotaryAct, NOTARY_TYPE};
pub use records::{LogScope, RecordKind, StateRecord, VerifiedRecord};
pub use release::{release_denial_key, verify_release, ReleaseRequest, VerifiedRelease, RELEASE_TYPE};
pub use signer::{verify_signer, SignerCheck};
pub use ticket::{map_gatekeeper, verify_artifact_ticket, AdmittedTicket, ARTIFACT_MODULE, TICKET_TYPE};
