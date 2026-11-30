//! # sl-chain — SealLink v1.0.0-draft.16 chain and name layer (SPEC-02, SPEC-03 §1/§3, SPEC-05 §4.1)
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`anchor`] | `SLNK` anchor transactions (`confirmed_anchor`, `slnk_frame`), confirmation depth (`CHAIN_DEPTH_INSUFFICIENT`) and `recent_block` recency (`CHAIN_RECENCY_INVALID`). |
//! | [`view`] | Typed fail-closed [`ChainView`] over the runner `chain` object (`ChainViewSnapshot`): txs, outputs, spends, blocks, `block_times`, name lineages, `registered_bindings`, cached manifests. |
//! | [`config`] | [`ChainConfig`] (pinned network / genesis, `LAG`, `S`, `operator_min_depth`, `max_history_steps`), risk-class cutoffs. |
//! | [`observe`] | `check_chain_observation` / `check_rebracket` (SPEC-06 §4 Step 4a–4f) and each step separately. |
//! | [`seal`] | `evaluate_seal` (§6.1 three-valued state, journaled `SEAL_SPENT` closure) and `evaluate_single_use_seal` (§6.2 branch attribution). |
//! | [`value`] | 520-byte name value grammar, `link.<role>` pins, SL-IDEN-003 disjointness. |
//! | [`names`] | `resolve_name`: lineage selection, history walk, writer verification, `SLNK` criticality, origin detection, liveness. |
//! | [`role`] | `resolve_role_policy`: role continuity since `recent_block`, mempool acceleration, journaled `NAME_ROLE_CHANGED`. |
//! | [`manifest`] | `resolve_manifest`: `m` pin, channels, wire/schema, SL-IDEN-008 monotonic heads (`MANIFEST_ROLLBACK`). |
//! | [`breaks`] | `0x0b` `seallink-credential-break/1` reconstruction, `min(h_c)`, `CRED_ISSUER_CLOSED`. |
//! | [`issuer`] | `verify_issuer_role_at_height`. |
//!
//! Every refusal is an [`sl_journal::Refusal`] (re-exported as [`Refusal`]) carrying the exact
//! registry code. Functions that must write durable closures take `Option<&mut FencedJournal>`
//! (or a `_journaled` variant) and write *before* refusing.
//!
//! ```ignore
//! let view = ChainView::from_value(case.require("chain")?);
//! let cfg = ChainConfig { operator_min_depth: 1, ..Default::default() };
//! check_chain_observation(&view, &cfg, 1)?;                       // Step 4a-4f
//! let r = resolve_name(&view, &cfg, "id/alice", &ResolveOptions::default())?;
//! let role = resolve_role_policy(&view, &r, "grant", &RoleOptions { recent_block_height: Some(749000), ..Default::default() }, None, false)?;
//! let m = resolve_manifest(&view, &r, Some(manifests), Some(&mut journal), true)?;
//! evaluate_seal(&view, &cfg, &grant_seal, min_depth)?.into_result()?;
//! ```

pub mod anchor;
pub mod breaks;
pub mod config;
pub mod issuer;
pub mod manifest;
pub mod names;
pub mod observe;
pub mod role;
pub mod seal;
pub mod value;
pub mod view;

pub use anchor::{check_depth, check_recency, confirmed_anchor, slnk_frame, Anchor};
pub use breaks::{break_frames, check_compromise, compromise_cutoff, credential_break, credential_break_digest, BreakFrame, CREDENTIAL_BREAK_TYPE};
pub use config::{max_tip_age_secs, validate_name_pin, validate_verifier_config, ChainConfig, MAINNET_GENESIS};
pub use issuer::{verify_issuer_role_at_height, IssuerPin, IssuerRole, IssuerRoleOptions};
pub use manifest::{check_manifest_head, lookup_manifest, record_manifest_head, resolve_manifest, ResolvedManifest, MANIFEST_TYPE};
pub use names::{authored_by_previous, raw_history, resolve_name, select_lineage, HistoryStep, RawStep, ResolveOptions, ResolvedName, ACTION_RECOVERY_CANCEL, ACTION_VOLUNTARY_REBIND};
pub use observe::{check_binding, check_bracket, check_chain_observation, check_clock, check_freshness, check_node_health, check_node_readable, check_peers, check_rebracket, Observation};
pub use role::{mempool_value, resolve_role_policy, role_continuity, ResolvedRole, RoleChange, RoleOptions};
pub use seal::{evaluate_parsed_seal, evaluate_seal, evaluate_seal_journaled, evaluate_single_use_seal, Seal, SealSpend, SealState, SingleUseState};
pub use sl_journal::{refuse, FencedJournal, RResult, Refusal};
pub use value::{check_disjointness, is_reserved_alias, policy_sha256, single_key_policy, DisclosedKeys, ManifestPin, NameValue, RolePin, MAX_NAME_VALUE_BYTES, ROLES};
pub use view::{opreturn_refs, opreturns_well_formed, ChainView, HexField, Lineage, MempoolUpdate, NameUpdate, OpReturnOut, Outpoint, OwnerPolicyField, PrevInput, Spend, TipRef, Tx, TxInput, TxOutput};
