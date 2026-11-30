//! # sl-services — SealLink v1.0.0-draft.16 SPEC-07 services and portability
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`migration`] | `SL-SERV-002` / `SL-SERV-003`: [`verify_migration`] — `stage` vs `activate`, local executor pin first, closed `MigrationExportBundle`, source `service.receipt_key` signature, the four activation proofs (fence + predecessor seal spends, holder assent + origin binding, holder manifest provider pin, destination `migration-accept` + `migration_id` uniqueness) and the `migration-applied` journal entry. |
//! | [`inventory`] | §2.1 portable state separation: forbidden credential media types, reserved secret prefixes and key-file extensions; inventory / bundle / manifest binding and `inventory_sha256`. |
//! | [`statement`] | Provider statements: `migration-fence` (via `sl_identity::verify_statement`) and receipt-key signed `migration-accept`. |
//! | [`federation`] | `SL-SERV-004`: [`verify_federation_disclosure`] — Phase 1 screening and Phase 2 Contour A PII disclosure over the SPEC-06 backing-grant checks of `sl-exec`, contract / framework verification via `sl-contracts`, and the read-only `approve-pii-disclosure` owner command of `sl-identity` with a durable `nonce`. |
//! | [`anchor`] | The mandatory live issuance anchor of a federation grant (SPEC-06 §4 Step 10c with the SERV-G10 / SERV-G11 readings). |
//! | [`util`] | `NamePin` equality, receipt-key signature binding. |
//!
//! Every refusal is an [`sl_journal::Refusal`] carrying the exact registry code. Both entry
//! points refuse `ACTION_UNSUPPORTED` with zero journal writes when their optional module is not
//! enabled in [`sl_exec::ExecOptions::enabled_modules`] ([`migration_gate`] /
//! [`federation_gate`]).
//!
//! ```ignore
//! let opts: sl_exec::ExecOptions = /* RUNNERS.md §2 defaults + modules */;
//! let m = verify_migration(Some(&view), &opts, Some(&mut journal), &MigrationRequest {
//!     migration: &migration, export_bundle: &bundle, mode: "activate",
//!     local_executor_pin: Some(&my_pin), holder_assent: Some(&assent), dest_accept_stmt: Some(&accept),
//!     manifests: Some(&manifests), origin_bundle: None, origin_bundles_by_oid: None,
//! })?;
//! let f = verify_federation_disclosure(Some(&view), &opts, Some(&mut journal),
//!     &FederationRequest { grant: &grant, peer_ctx: &peer_ctx, policy: &policy })?;
//! ```

pub mod anchor;
pub mod federation;
pub mod inventory;
pub mod migration;
pub mod statement;
pub mod util;

pub use anchor::verify_federation_anchor;
pub use federation::{check_screening_policy, federation_bundle, federation_gate, verify_federation_contract, verify_federation_disclosure, FederationPhase, FederationRequest, VerifiedFederation, FEDERATION_MODULE};
pub use inventory::{check_export_bundle_schema, check_inventory, forbidden_item_reason, EXPORT_BUNDLE_SCHEMA};
pub use migration::{migration_gate, verify_migration, MigrationMode, MigrationRequest, VerifiedMigration, MIGRATION_MODULE, MIGRATION_TYPE};
pub use statement::{verify_fence_statement, verify_receipt_key_statement, VerifiedProviderStatement};
