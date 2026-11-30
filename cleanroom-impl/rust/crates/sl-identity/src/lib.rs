//! # sl-identity — SealLink v1.0.0-draft.16 SPEC-03 identity and custody
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`config`] | [`IdentityConfig`]: chain pins, risk class, modules, FIDO2 origins, foreign-verifier flag, origin pins, seal depth. |
//! | [`sets`] | Salted sparse sets (`auth`, `devices`, `certs`, `members`): proof structure, owner / manifest anchoring, [`verify_set_entry`], [`verify_cert_entry_proof`], [`verify_member_entry_proof`]. |
//! | [`statement`] | [`verify_statement`]: signer classes (`link.grant`, device, `service.receipt_key`, guardian quorum), time window, private `profile-section` bodies, optional seals. |
//! | [`device`] | [`verify_device_signer`]: `sets.devices` device authorization (ceiling, presence, seal, signature binding). |
//! | [`auth`] | [`verify_auth_challenge`], [`verify_auth_upgrade`]: foreign-service authentication, FIDO2 `rp_id` / `service_id` binding, TTL, durable nonces. |
//! | [`owner`] | [`verify_owner_command`]: owner control plane (`target_executor`, levels, nonce journal). |
//! | [`origin`] | Origin gate glue (`forbid_ward`, ward guardian approvals). |
//! | [`util`] | Shared checks (wire, observation, chain pins, key-spec policies, `service_id` hosts). |
//!
//! Every refusal is an [`sl_chain::Refusal`] carrying the exact registry code; functions that
//! write durable state (seal closures, `0x0b` closures, manifest heads, nonces) take the
//! caller's [`sl_chain::FencedJournal`].
//!
//! ```ignore
//! let cfg = IdentityConfig { chain: ChainConfig { operator_min_depth: 1, ..Default::default() }, ..Default::default() };
//! // A named recipient's sets.auth key (SPEC-06 §1.2):
//! let owner = OwnerOptions { owner_manifest: Some(&recipient_manifest), ..Default::default() };
//! let e = verify_set_entry(&view, &cfg, &recipient_auth_proof, SetKind::Auth, "id/bob", Some(&mut journal),
//!                          &SetEntryOptions { owner, ..Default::default() })?;
//! let key = util::key_spec_policy(&e.entry);          // expected invocation signing policy
//! let presence = util::key_spec_presence(&e.entry);   // enrolled presence (FIDO2 UP/UV)
//! // A migration-fence statement signed by the source service.receipt_key (SPEC-07 §2):
//! let vs = verify_statement(&view, &cfg, &fence, Some(&mut journal), &StatementOptions::default())?;
//! // approve-pii-disclosure owner command inside a parent flow (no nonce write):
//! let oc = verify_owner_command(&view, &cfg, &cmd, Some(&device_proof), &mut journal,
//!                               &OwnerCommandOptions { read_only: true, ..Default::default() })?;
//! ```

pub mod auth;
pub mod config;
pub mod device;
pub mod origin;
pub mod owner;
pub mod sets;
pub mod statement;
pub mod util;

pub use auth::{verify_auth_challenge, verify_auth_upgrade, AuthChallengeOptions, AuthUpgradeOptions, VerifiedAuth, AUTH_CHALLENGE_TYPE, AUTH_UPGRADE_TYPE, MAX_AUTH_TTL_SECS};
pub use config::IdentityConfig;
pub use device::{verify_device_signer, verify_device_signer_resolved, DeviceOptions, VerifiedDevice};
pub use origin::{origin_gate, Capacity, OriginGate, OriginInputs};
pub use owner::{verify_owner_command, OwnerCommandOptions, VerifiedOwnerCommand, OWNER_COMMAND_TYPE};
pub use sets::{
    cert_entry_matches, check_seal, member_entry_matches, mismatch_code, parse_entry_proof, parse_set_kind, resolve_owner, resolve_owner_manifest, unpinned_code, verify_cert_entry_proof, verify_member_entry_proof, verify_set_entry,
    verify_set_entry_anchored, CertEntryOptions, EntryProof, OwnerOptions, SetEntryOptions, SetKind, VerifiedCertEntry, VerifiedSetEntry, SET_HEAD_TYPE,
};
pub use util::{key_spec_policy, key_spec_presence, verify_entry_signer};
pub use statement::{device_requirements, is_privileged_kind, verify_statement, PrivateBody, SignerClass, StatementOptions, VerifiedStatement, STATEMENT_KINDS, STATEMENT_TYPE};
