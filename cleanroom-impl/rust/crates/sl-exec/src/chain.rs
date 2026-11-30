//! Authority path (`proof_path`) location, presentation wire checks and the structural shape of
//! a depth-<=2 grant chain (SPEC-06 §3, §4 Step 3a).

use crate::bundle::Bundle;
use crate::config::ExecOptions;
use crate::grant::Grant;
use sl_core::{codes, Value};
use sl_journal::{refuse, RResult, Refusal};

/// The grant object type.
pub const GRANT_TYPE: &str = "seallink-grant/1";
/// The contract object type.
pub const CONTRACT_TYPE: &str = "seallink-contract/1";
/// The manifest object type.
pub const MANIFEST_TYPE: &str = "seallink-manifest/1";

/// One `ProofPathEntry` `{grant_id, issuance_txid?, batch_proof?}`.
#[derive(Clone, Debug, PartialEq)]
pub struct PathEntry {
    pub grant_id: String,
    pub issuance_txid: Option<String>,
    pub batch_proof: Option<Value>,
}

impl PathEntry {
    /// Parse a (schema-validated) `ProofPathEntry`.
    pub fn from_value(v: &Value) -> PathEntry {
        PathEntry {
            grant_id: v.str_of("grant_id").unwrap_or_default().to_string(),
            issuance_txid: v.str_of("issuance_txid").map(String::from),
            batch_proof: v.get("batch_proof").cloned(),
        }
    }
    /// JSON form.
    pub fn to_value(&self) -> Value {
        let mut m = sl_core::Map::new();
        m.insert("grant_id", Value::from(self.grant_id.as_str()));
        if let Some(t) = &self.issuance_txid {
            m.insert("issuance_txid", Value::from(t.as_str()));
        }
        if let Some(b) = &self.batch_proof {
            m.insert("batch_proof", b.clone());
        }
        Value::Object(m)
    }
}

/// A located authority path: `grants[0]` is the root, `grants[1]` (if any) the depth-2 child.
#[derive(Clone, Debug, PartialEq)]
pub struct GrantChain {
    pub entries: Vec<PathEntry>,
    pub grants: Vec<Grant>,
}

impl GrantChain {
    /// The root grant (`proof_path[0]`).
    pub fn root(&self) -> &Grant {
        &self.grants[0]
    }
    /// The leaf (final) grant whose recipient signs the request.
    pub fn leaf(&self) -> &Grant {
        self.grants.last().expect("non-empty chain")
    }
    /// The depth-2 child, if any.
    pub fn child(&self) -> Option<&Grant> {
        self.grants.get(1)
    }
    /// `true` for a delegated (depth-2) chain.
    pub fn is_delegated(&self) -> bool {
        self.grants.len() == 2
    }
    /// The proof-path JSON array.
    pub fn proof_path_value(&self) -> Value {
        Value::Array(self.entries.iter().map(PathEntry::to_value).collect())
    }
}

/// `true` iff a presented object's `(network, genesis)` equal the pinned chain.
pub fn chain_pinned(doc: &Value, opts: &ExecOptions) -> bool {
    let p = sl_core::payload_of(doc);
    p.str_of("network") == Some(opts.chain.pinned_network.as_str()) && p.str_of("genesis") == Some(opts.chain.pinned_genesis.as_str())
}

fn pin_check(doc: &Value, opts: &ExecOptions, what: &str) -> RResult<()> {
    if !chain_pinned(doc, opts) {
        let p = sl_core::payload_of(doc);
        return refuse(codes::CHAIN_MISMATCH, format!("{what} bound to ({:?}, {:?}) != pinned chain", p.str_of("network"), p.str_of("genesis")));
    }
    Ok(())
}

/// Step 3a over the presented bundle: the full SPEC-01 §7 wire pipeline plus the
/// `(network, genesis)` pin on every presented grant (in bundle order), contract and
/// framework contract (`WIRE_*` / `ACTION_UNSUPPORTED` / `CHAIN_MISMATCH`), and the wire
/// pipeline on every presented manifest.
// SPEC-GAP EXEC-G18
pub fn wire_check_presented(bundle: &Bundle, opts: &ExecOptions) -> RResult<()> {
    let gopts = opts.wire_typed(GRANT_TYPE);
    for (i, g) in bundle.grants().into_iter().enumerate() {
        sl_wire::verify_wire_value(g, &gopts).map_err(|e| Refusal::from(e).context(format!("bundle.grants[{i}]")))?;
        pin_check(g, opts, &format!("bundle.grants[{i}]"))?;
    }
    let copts = opts.wire_typed(CONTRACT_TYPE);
    for (k, c) in [("contract", bundle.contract()), ("framework_contract", bundle.framework_contract())] {
        if let Some(c) = c {
            sl_wire::verify_wire_value(c, &copts).map_err(|e| Refusal::from(e).context(format!("bundle.{k}")))?;
            pin_check(c, opts, &format!("bundle.{k}"))?;
        }
    }
    let mopts = opts.wire_typed(MANIFEST_TYPE);
    if let Some(m) = bundle.manifests().and_then(Value::as_object) {
        for (k, mf) in m.iter() {
            sl_wire::verify_wire_value(mf, &mopts).map_err(|e| Refusal::from(e).context(format!("bundle.manifests[{k}]")))?;
        }
    }
    if let Some(mf) = bundle.get("recipient_manifest") {
        sl_wire::verify_wire_value(mf, &mopts).map_err(|e| Refusal::from(e).context("bundle.recipient_manifest"))?;
    }
    Ok(())
}

/// Locate every `proof_path` grant in the (already wire-checked) presentation bundle by
/// `id(seallink-grant/1)`: a grant absent from the bundle refuses `WIRE_MEMBER`.
pub fn locate_chain(bundle: &Bundle, proof_path: &[Value], opts: &ExecOptions) -> RResult<GrantChain> {
    if proof_path.is_empty() || proof_path.len() > 2 {
        return refuse(codes::WIRE_MEMBER, "proof_path must carry 1 or 2 entries");
    }
    let entries: Vec<PathEntry> = proof_path.iter().map(PathEntry::from_value).collect();
    let mut grants = Vec::new();
    let wopts = opts.wire_typed(GRANT_TYPE);
    for (i, e) in entries.iter().enumerate() {
        let g = bundle
            .grant_by_id(&e.grant_id)
            .ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, format!("proof_path[{i}].grant_id {} not presented in bundle.grants", e.grant_id)))?;
        sl_wire::verify_wire_value(&g.env, &wopts).map_err(|e| Refusal::from(e).context(format!("proof_path[{i}] grant")))?;
        grants.push(g);
    }
    Ok(GrantChain { entries, grants })
}

/// Structural shape of the authority path: `proof_path[0]` must be a root grant (carry
/// `issuer`), else the presented chain exceeds depth 2 / lacks delegation rights
/// (`GRANT_NOT_DELEGABLE`).
// SPEC-GAP EXEC-G2
pub fn check_root_shape(chain: &GrantChain) -> RResult<()> {
    if !chain.root().is_root() {
        return refuse(codes::GRANT_NOT_DELEGABLE, "proof_path[0] is not a root grant (no issuer)");
    }
    Ok(())
}

/// Step 9 first check: parent delegation rights and depth `<= 2`: the child names
/// `parent.grant_id == id(root)` and the root carries `delegate` (`GRANT_NOT_DELEGABLE`).
pub fn check_delegation_rights(chain: &GrantChain) -> RResult<()> {
    let Some(child) = chain.child() else { return Ok(()) };
    let root = chain.root();
    match child.parent() {
        Some((pid, _)) if pid == root.id => {}
        Some(_) => return refuse(codes::GRANT_NOT_DELEGABLE, "child parent.grant_id != id(proof_path[0])"),
        None => return refuse(codes::GRANT_NOT_DELEGABLE, "proof_path[1] is not a child grant"),
    }
    if root.delegate().is_none() {
        return refuse(codes::GRANT_NOT_DELEGABLE, "root grant carries no delegate");
    }
    if child.delegate().is_some() {
        return refuse(codes::GRANT_NOT_DELEGABLE, "child grant carries delegate (depth > 2)");
    }
    Ok(())
}
