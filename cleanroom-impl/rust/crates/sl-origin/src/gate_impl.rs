//! Implementation of [`crate::origin_gate`].

use crate::gate::{detect_origin_id, gate_origin_options, GateOptions, GateOutcome};
use crate::types::OriginConfig;
use sl_chain::{refuse, ChainView, FencedJournal, RResult, ResolvedName};
use sl_core::{codes, Value};

pub(crate) fn gate(view: &ChainView, cfg: &OriginConfig, subject: Option<&ResolvedName>, bundle: Option<&Value>, opts: &GateOptions, journal: Option<&mut FencedJournal>) -> RResult<GateOutcome> {
    let bundle = bundle.filter(|b| !b.is_null());
    let detected = subject.and_then(detect_origin_id);
    let deferred_rebind = subject.is_some_and(|s| !s.rebind_frames.is_empty());
    let Some(bundle) = bundle else {
        if detected.is_some() || deferred_rebind || opts.require_origin {
            return refuse(codes::ORIGIN_UNVERIFIED, "origin-bound subject without a verified origin_bundle");
        }
        return Ok(GateOutcome::NotOriginBound);
    };
    let status = crate::verify_origin_and_status(view, cfg, bundle, &gate_origin_options(opts), journal)?;
    if let Some(d) = detected {
        if d != status.origin_id {
            return refuse(codes::ORIGIN_UNVERIFIED, "subject link.origin != id(origin_bundle.origin)");
        }
    }
    if let Some(e) = &opts.expected_origin_id {
        if e != &status.origin_id {
            return refuse(codes::ORIGIN_UNVERIFIED, "expected origin_id != id(origin_bundle.origin)");
        }
    }
    if let (Some(s), Some(b)) = (subject, status.binding.as_ref()) {
        if s.name != b.name || s.registration != b.registration {
            return refuse(codes::ORIGIN_BINDING_INVALID, format!("subject {} is not the effective binding {} of origin {}", s.name, b.name, status.origin_id));
        }
    }
    if opts.forbid_ward && status.is_ward() {
        return refuse(codes::WARD_AUTONOMOUS_FORBIDDEN, format!("ward {} cannot act autonomously at this entry point", status.active_name()));
    }
    Ok(GateOutcome::Origin(Box::new(status)))
}
