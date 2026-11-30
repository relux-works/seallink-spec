//! `verify_release` (SPEC-05 §7, `SL-CONT-013`; RUNNERS.md §4.5 `release`).

use crate::credential::{verify_tracked, TrackedOptions};
use crate::env::{check_object_chain, hex32_of, Budget, LogsConfig};
use crate::item::VerifiedItem;
use crate::notary::check_artifact_target;
use crate::record::{anchor_record, check_record_closure, ACTION_ANCHOR};
use crate::signer::{verify_signer, SignerCheck};
use sl_chain::{ChainView, FencedJournal};
use sl_core::{codes, Hash32, Value};
use sl_journal::{RResult, Refusal};
use sl_merkle::smt::{denial_key, DenialKind};

/// Object type.
pub const RELEASE_TYPE: &str = "seallink-release/1";

/// Inputs of [`verify_release`].
#[derive(Clone, Debug, Default)]
pub struct ReleaseRequest<'a> {
    pub release: Option<&'a Value>,
    /// `eternal` `0x09` anchor.
    pub anchor_txid: Option<&'a str>,
    /// `log_tracked` placement.
    pub log_ctx: Option<&'a Value>,
    pub expected_log_id: Option<Hash32>,
    pub heartbeat_max_blocks: Option<u64>,
    /// Override of `allow_reinstatement`.
    pub allow_reinstatement: Option<bool>,
}

/// A verified release record.
#[derive(Clone, Debug)]
pub struct VerifiedRelease {
    /// `release_id = object_id(release.payload)`.
    pub release_id: Hash32,
    pub target_id: Hash32,
    pub product_id: String,
    pub release_seq: u64,
    pub lifecycle: String,
    pub h_anchor: u64,
    pub log: Option<VerifiedItem>,
}

/// `rel:<release_id>|*`.
pub fn release_denial_key(release_id: &Hash32) -> String {
    denial_key(DenialKind::Rel, release_id)
}

/// `verify_release(...)`:
///
/// 1. wire pipeline (`WIRE_*`), `(network, genesis)` (`CHAIN_MISMATCH`), canonical
///    `target_sha256 == artifact_target_id(artifact_identity)` (`WIRE_MEMBER`);
/// 2. `eternal`: confirmed `0x09` anchor (`CRED_ANCHOR_MISSING`, `CHAIN_DEPTH_INSUFFICIENT`);
///    `log_tracked`: log closure (`LOG_COMPROMISED`), `log_ctx`, `0x14` inclusion, head,
///    heartbeat (`CRED_WINDOW_CLOSED`), `expected_log_id`, `rel:<release_id>|*`
///    (`LOG_ENTRY_REVOKED`);
/// 3. `link.release` at `h_anchor` with writer-verified `owner_policy` and `0x0b`
///    (`CRED_ISSUER_CLOSED`);
/// 4. persisted `credential` closure of the release id.
pub fn verify_release(view: &ChainView, cfg: &LogsConfig, req: &ReleaseRequest<'_>, mut journal: Option<&mut FencedJournal>, budget: &mut Budget) -> RResult<VerifiedRelease> {
    let env = req.release.ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "release missing"))?;
    sl_wire::verify_wire_value(env, &cfg.wire_options().expect_type(RELEASE_TYPE)).map_err(Refusal::from)?;
    let p = env.get("payload").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "release without payload"))?;
    check_object_chain(view, cfg, env)?;
    let target_id = check_artifact_target(p.get("artifact_identity"), p.str_of("target_sha256"))?;
    let release_id = sl_core::object_id(env);
    let ca = sl_core::content_addr(env);
    let lifecycle = p.str_of("lifecycle").unwrap_or_default().to_string();
    let issuer = p.get("issuer").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "release.issuer missing"))?;
    let (h_anchor, log) = match lifecycle.as_str() {
        "log_tracked" => {
            let log_id = hex32_of(p, "log_id").ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "log_id missing"))?;
            let topts = TrackedOptions { expected_log_id: req.expected_log_id, heartbeat_max_blocks: req.heartbeat_max_blocks, allow_reinstatement: req.allow_reinstatement, ..Default::default() };
            let v = verify_tracked(view, cfg, "release", issuer, &ca, &log_id, release_denial_key(&release_id), req.log_ctx, &topts, journal.as_deref_mut(), budget)?;
            (v.h_cp, Some(v))
        }
        _ => (anchor_record(view, cfg, req.anchor_txid, ACTION_ANCHOR, &ca)?.height, None),
    };
    let check = SignerCheck { pin: issuer, env, role: "release", at: Some(h_anchor), compromise_height: h_anchor };
    verify_signer(view, cfg, &check, journal.as_deref_mut())?;
    check_record_closure(journal.as_deref(), &release_id)?;
    Ok(VerifiedRelease {
        release_id,
        target_id,
        product_id: p.str_of("product_id").unwrap_or_default().to_string(),
        release_seq: p.u64_of("release_seq").unwrap_or(0),
        lifecycle,
        h_anchor,
        log,
    })
}
