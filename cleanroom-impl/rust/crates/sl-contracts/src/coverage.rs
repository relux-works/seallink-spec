//! Full multi-party assent coverage (SPEC-05 §2.2 item 1): a contract is concluded when every
//! distinct `party_id` is covered 1-to-1 by a valid `seallink-assent/1`.

use crate::anchor::AssentBinding;
use crate::assent::{verify_assent_for, AssentOptions, VerifiedAssent};
use crate::contract::Contract;
use crate::ctx::{Ctx, OriginBundles};
use sl_chain::FencedJournal;
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult};
use std::collections::BTreeMap;

/// Per-assent on-chain binding inputs (`assent_anchors`), keyed by `party_id`.
#[derive(Clone, Debug, Default)]
pub struct AssentAnchors<'a> {
    pub by_party: BTreeMap<String, AssentBinding<'a>>,
}

impl<'a> AssentAnchors<'a> {
    /// Parse the runner `assent_anchors` input: an object keyed by `party_id` (or by an
    /// assent's `content_addr` hex) whose values are a txid string or an object
    /// `{assent_anchor_txid | txid, assent_batch_proof?}`.
    pub fn from_value(v: Option<&'a Value>, assents: &[Value]) -> AssentAnchors<'a> {
        let mut out = AssentAnchors::default();
        let Some(m) = v.and_then(Value::as_object) else { return out };
        for (k, e) in m.iter() {
            let b = match e {
                Value::String(s) => AssentBinding { assent_anchor_txid: Some(s.as_str()), ..Default::default() },
                Value::Object(_) => AssentBinding {
                    assent_anchor_txid: e.str_of("assent_anchor_txid").or_else(|| e.str_of("txid")),
                    assent_batch_proof: e.get("assent_batch_proof"),
                    contract_anchor_txid: None,
                },
                _ => continue,
            };
            let party = assents
                .iter()
                .find(|a| sl_core::to_hex(&sl_core::content_addr(a)) == *k)
                .and_then(|a| sl_core::payload_of(a).str_of("party_id"))
                .map(String::from)
                .unwrap_or_else(|| k.clone());
            out.by_party.insert(party, b);
        }
        out
    }
}

/// Options of [`verify_contract_assents`] (RUNNERS.md §4.4 `contract_assents` optional inputs).
#[derive(Clone, Debug, Default)]
pub struct CoverageOptions<'a> {
    pub anchor_height: Option<u64>,
    pub anchor_time: Option<u64>,
    /// Confirmed `0x07` anchor (route (a) of the ward assent binding).
    pub contract_anchor_txid: Option<&'a str>,
    pub assent_anchors: AssentAnchors<'a>,
}

/// `verify_contract_assents(...)`: verify full multi-party coverage.
///
/// Order: contract wire (`WIRE_*`); structural coverage — every assent names a listed
/// `party_id`, no `party_id` is covered twice, every party is covered
/// (`CONTRACT_ASSENT_INVALID`); then every assent in `parties[]` order via [`verify_assent_for`]
/// (ward parties resolved against their own bundle keyed by `ward_origin_id`).
pub fn verify_contract_assents(ctx: &Ctx<'_>, contract: &Value, assents: &[Value], bundles: &OriginBundles<'_>, opts: &CoverageOptions<'_>, journal: Option<&mut FencedJournal>) -> RResult<Vec<VerifiedAssent>> {
    let c = Contract::verify(contract, ctx.wire)?;
    verify_contract_assents_for(ctx, &c, assents, bundles, opts, journal)
}

/// [`verify_contract_assents`] against an already wire-verified [`Contract`].
pub fn verify_contract_assents_for(ctx: &Ctx<'_>, c: &Contract, assents: &[Value], bundles: &OriginBundles<'_>, opts: &CoverageOptions<'_>, journal: Option<&mut FencedJournal>) -> RResult<Vec<VerifiedAssent>> {
    let mut by_party: BTreeMap<&str, &Value> = BTreeMap::new();
    for (i, a) in assents.iter().enumerate() {
        let pid = sl_core::payload_of(a).str_of("party_id").unwrap_or_default();
        if c.party(pid).is_none() {
            return refuse(codes::CONTRACT_ASSENT_INVALID, format!("assents[{i}] party_id {pid:?} is not a contract party"));
        }
        if by_party.insert(pid, a).is_some() {
            return refuse(codes::CONTRACT_ASSENT_INVALID, format!("party_id {pid:?} covered by more than one assent"));
        }
    }
    if let Some(p) = c.parties.iter().find(|p| !by_party.contains_key(p.party_id.as_str())) {
        return refuse(codes::CONTRACT_ASSENT_INVALID, format!("party_id {:?} has no assent", p.party_id));
    }
    let mut journal = journal;
    let mut out = Vec::with_capacity(c.parties.len());
    for p in &c.parties {
        let a = by_party[p.party_id.as_str()];
        let mut binding = opts.assent_anchors.by_party.get(&p.party_id).copied().unwrap_or_default();
        binding.contract_anchor_txid = opts.contract_anchor_txid;
        let ao = AssentOptions { anchor_height: opts.anchor_height, anchor_time: opts.anchor_time, binding };
        out.push(verify_assent_for(ctx, c, a, bundles, &ao, journal.as_deref_mut())?);
    }
    Ok(out)
}
