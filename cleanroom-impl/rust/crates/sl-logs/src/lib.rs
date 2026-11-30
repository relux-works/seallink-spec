//! # sl-logs — SealLink v1.0.0-draft.16 SPEC-05 §4–§7 and PROFILE-artifact-v1 §2
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`env`] | [`LogsConfig`], cumulative `0x14` walk [`Budget`], chain helpers. |
//! | [`checkpoint`] | `seallink-log-checkpoint/1` parsing, `0x14` anchors and layout, roots, `log_seal` walk, head freshness. |
//! | [`head`] | Persisted `log-head` entries: equivocation, honest RBF / reorg, persistence, log closures. |
//! | [`lineage`] | Authenticated handover (`predecessor_chain`, persisted terminal heads). |
//! | [`logcp`] | [`verify_log_checkpoint`]. |
//! | [`records`] | Log scope membership, batch inclusion, state records and `StateRecordInclusion`. |
//! | [`item`] | `log_tracked` items: inclusion at `h_cp`, head, heartbeat, `expected_log_id`, SMT denials. |
//! | [`signer`] | `link.<role>` signer binding with `0x0b` cutoffs. |
//! | [`record`] | Signed-form anchors, persisted closures, revocable seals, subjects, windows. |
//! | [`credential`] / [`notary`] / [`release`] | [`verify_credential`], [`verify_notary_act`], [`verify_release`]. |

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
