//! # sl-contracts — SealLink v1.0.0-draft.16 SPEC-05 §1–§3 contracts
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`contract`] | `seallink-contract/1` model: pins, parties (autonomous / ward), window, seal, script-derived termination type, moderation, distinct party identities. |
//! | [`clauses`] | Salted clause disclosure, `ClauseObject` / `MachineClauseTerms`, machine-clause completeness and narrowing. |
//! | [`anchor`] | `0x07` contract anchors, assent freshness at conclusion, on-chain ward assent binding. |
//! | [`assent`] | [`verify_assent`]: symmetric assent for autonomous and ward parties. |
//! | [`coverage`] | [`verify_contract_assents`]: 1-to-1 coverage of every `party_id`. |
//! | [`termination`] | [`verify_termination`]: `seallink-termination/1` signer separation and `0x08` evidence. |
//! | [`verdict`] | [`verify_verdict`]: moderator `seallink-verdict/1` chains and `0x03` evidence. |
//! | [`binding`] | [`check_contract_binding`]: the SPEC-06 §4 Step 8 contract/framework check for `sl-exec`. |
//! | [`ward`] | Origin / guardianship integration through `sl-origin`. |
//!
//! Every refusal is an [`sl_journal::Refusal`] carrying the exact registry code.
//!
//! ```ignore
//! let ocfg = OriginConfig::new(chain_cfg, trusted_pins);
//! let ctx = Ctx::new(&view, &ocfg, &wire_opts);
//! let bundles = OriginBundles::from_inputs(origin_bundle, origin_bundles_by_oid, None);
//! verify_assent(&ctx, contract, assent, &bundles, &AssentOptions::default(), journal)?;
//! // SPEC-06 §4 Step 8 (sl-exec):
//! let input = ContractBindingInput { grants: &[root, leaf], requires_contract: None,
//!     presentation: ContractPresentation { contract, framework_contract, assents, disclosed_clauses,
//!         contract_anchor_txid, assent_anchors: None },
//!     now, runtime_config: None, write_closures: true };
//! let bound = check_contract_binding(&ctx, &bundles, &input, Some(&mut journal))?;
//! ```

pub mod anchor;
pub mod assent;
pub mod binding;
pub mod clauses;
pub mod contract;
pub mod coverage;
pub mod ctx;
pub mod termination;
pub mod util;
pub mod verdict;
pub mod ward;

pub use anchor::{check_freshness, check_ward_assent_binding, contract_anchor, AssentBinding, AssentClock, MAX_ASSENT_SECS};
pub use assent::{verify_assent, verify_assent_for, verify_named_party, AssentOptions, VerifiedAssent, ASSENT_TYPE};
pub use binding::{action_requires_contract, check_contract_binding, check_contract_seal, check_participants, check_runtime_config, contract_seal_presence, contract_seal_spend, issuer_party, recipient_party, ContractBinding, ContractBindingInput, ContractPresentation, RuntimeConfigCheck};
pub use clauses::{check_machine_terms, clause_matches, verify_machine_clauses, MachineClause};
pub use contract::{check_chain_pin, Contract, NamePin, Party, PartyKind, TerminationType, Window, CONTRACT_TYPE};
pub use coverage::{verify_contract_assents, verify_contract_assents_for, AssentAnchors, CoverageOptions};
pub use ctx::{Ctx, OriginBundles};
pub use termination::{verify_termination, TerminationSigner, VerifiedTermination, TERMINATION_TYPE};
pub use verdict::{verify_verdict, VerifiedVerdict, VERDICT_TYPE};
pub use ward::{check_autonomous_origin, check_ward_binding, verify_ward_approvals, verify_ward_origin, WardEval};
