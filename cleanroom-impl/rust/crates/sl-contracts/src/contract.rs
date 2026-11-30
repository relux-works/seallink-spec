//! The `seallink-contract/1` model (SPEC-05 §2.1, §2.3, §3): header pins, parties, window,
//! seal, script-derived termination type, moderation, and distinct party identities.

use crate::util::{jcs_eq, policy_jcs};
use sl_chain::{ChainConfig, Outpoint};
use sl_core::{codes, Hash32, Value};
use sl_journal::{refuse, RResult, Refusal};
use sl_ledger::ScriptPolicy;
use sl_wire::WireOptions;
use std::collections::BTreeSet;

/// `seallink-contract/1`.
pub const CONTRACT_TYPE: &str = "seallink-contract/1";

/// A `NamePin` `{name, registration, owner_policy}`.
#[derive(Clone, Debug, PartialEq)]
pub struct NamePin {
    pub name: String,
    pub registration: Outpoint,
    /// Raw `OwnerScriptPolicy` JSON.
    pub owner_policy: Value,
}

impl NamePin {
    /// Parse a `NamePin` object (`None` on a missing / mistyped member).
    pub fn from_value(v: &Value) -> Option<NamePin> {
        Some(NamePin {
            name: v.str_of("name")?.to_string(),
            registration: Outpoint::from_value(v.get("registration")?)?,
            owner_policy: v.get("owner_policy")?.clone(),
        })
    }

    /// Canonical encoding of `owner_policy` (the `ScriptPolicy` canonical JCS when it parses,
    /// else the raw JCS).
    pub fn canonical_owner_policy(&self) -> Vec<u8> {
        policy_jcs(&self.owner_policy)
    }

    /// Exact `(name, registration, canonical owner_policy)` equality.
    pub fn same_as(&self, other: &NamePin) -> bool {
        self.name == other.name && self.registration == other.registration && self.canonical_owner_policy() == other.canonical_owner_policy()
    }

    /// Exact equality with `(name, registration, owner_policy)` given as raw JSON members.
    pub fn matches(&self, name: &str, registration: &Value, owner_policy: &Value) -> bool {
        self.name == name && Outpoint::from_value(registration).as_ref() == Some(&self.registration) && self.canonical_owner_policy() == policy_jcs(owner_policy)
    }

    /// Exact equality with a parsed `ScriptPolicy`.
    pub fn matches_policy(&self, name: &str, registration: &Outpoint, owner_policy: &ScriptPolicy) -> bool {
        self.name == name && &self.registration == registration && self.canonical_owner_policy() == owner_policy.canonical_jcs()
    }

    /// Identity key `name:<name>:<txid>:<vout>:<canonical owner_policy>`.
    fn identity(&self) -> String {
        format!("name:{}:{}:{}", self.name, self.registration.key(), String::from_utf8_lossy(&self.canonical_owner_policy()))
    }
}

/// How a party signs (SPEC-05 §2.1 item 1).
#[derive(Clone, Debug, PartialEq)]
pub enum PartyKind {
    /// `{party_id, role, name_pin?, signing_policy}` (strictly BIP-340 `ThresholdPolicy`).
    Autonomous { signing_policy: Value },
    /// `{party_id, role, ward_origin_id, name_pin}`: signs through its guardian quorum.
    Ward { ward_origin_id: String },
}

/// One `contract.parties[i]`.
#[derive(Clone, Debug, PartialEq)]
pub struct Party {
    /// Position in `parties[]`.
    pub index: usize,
    pub party_id: String,
    pub role: String,
    pub name_pin: Option<NamePin>,
    pub kind: PartyKind,
}

impl Party {
    fn parse(index: usize, v: &Value) -> RResult<Party> {
        let bad = |d: &str| Refusal::new(codes::WIRE_MEMBER, format!("contract parties[{index}]: {d}"));
        let party_id = v.str_of("party_id").ok_or_else(|| bad("party_id"))?.to_string();
        let role = v.str_of("role").ok_or_else(|| bad("role"))?.to_string();
        let name_pin = match v.get("name_pin") {
            None => None,
            Some(p) => Some(NamePin::from_value(p).ok_or_else(|| bad("name_pin"))?),
        };
        let kind = match (v.get("signing_policy"), v.str_of("ward_origin_id")) {
            (Some(sp), None) => PartyKind::Autonomous { signing_policy: sp.clone() },
            (None, Some(w)) if name_pin.is_some() => PartyKind::Ward { ward_origin_id: w.to_string() },
            _ => return Err(bad("exactly one of signing_policy / (ward_origin_id + name_pin)")),
        };
        Ok(Party { index, party_id, role, name_pin, kind })
    }

    /// The static BIP-340 signing policy of an autonomous party.
    pub fn signing_policy(&self) -> Option<&Value> {
        match &self.kind {
            PartyKind::Autonomous { signing_policy } => Some(signing_policy),
            PartyKind::Ward { .. } => None,
        }
    }

    /// `ward_origin_id` of a ward party.
    pub fn ward_origin_id(&self) -> Option<&str> {
        match &self.kind {
            PartyKind::Ward { ward_origin_id } => Some(ward_origin_id),
            PartyKind::Autonomous { .. } => None,
        }
    }

    /// `true` for a ward party.
    pub fn is_ward(&self) -> bool {
        matches!(self.kind, PartyKind::Ward { .. })
    }

    /// Identity keys for the distinct-party rule: the `NamePin` when present, the
    /// `ward_origin_id` for wards, the canonical `signing_policy` for key-only parties.
    fn identities(&self) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(p) = &self.name_pin {
            v.push(p.identity());
        }
        match &self.kind {
            PartyKind::Ward { ward_origin_id } => v.push(format!("ward:{ward_origin_id}")),
            PartyKind::Autonomous { signing_policy } if self.name_pin.is_none() => v.push(format!("key:{}", signing_policy.to_jcs_string())),
            PartyKind::Autonomous { .. } => {}
        }
        v
    }
}

/// Script-derived termination type (SPEC-05 §2.3 item 2, `SL-LDGR-004`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminationType {
    /// `key` / `multisig`.
    IssuerOnly,
    /// `branch` / `either_of_2`.
    EitherParty,
    /// `branch` / `both_of_2`.
    BothTogether,
    /// `branch` / `arbiter_or_both`.
    Arbiter,
}

impl TerminationType {
    /// Wire spelling (`termination_branch` enum).
    pub fn as_str(self) -> &'static str {
        match self {
            TerminationType::IssuerOnly => "issuer_only",
            TerminationType::EitherParty => "either_party",
            TerminationType::BothTogether => "both_together",
            TerminationType::Arbiter => "arbiter",
        }
    }

    /// Derive from a `ScriptPolicy` (`None` for templates outside `ContractSealScriptPolicy`).
    pub fn of_policy(p: &ScriptPolicy) -> Option<TerminationType> {
        Some(match p {
            ScriptPolicy::Key { .. } | ScriptPolicy::Multisig { .. } => TerminationType::IssuerOnly,
            ScriptPolicy::EitherOf2 { .. } => TerminationType::EitherParty,
            ScriptPolicy::BothOf2 { .. } => TerminationType::BothTogether,
            ScriptPolicy::ArbiterOrBoth { .. } => TerminationType::Arbiter,
            _ => return None,
        })
    }
}

/// `contract.window` (`[not_before_height, not_after_height)`, optional calendar cutoff).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub not_before_height: u64,
    pub not_after_height: Option<u64>,
    pub not_after_unix: Option<u64>,
}

impl Window {
    /// Parse a window-shaped object (`not_before_height` defaults to 0 when absent, as for
    /// `MachineClauseTerms` bounds).
    pub fn from_value(v: &Value) -> Window {
        Window { not_before_height: v.u64_of("not_before_height").unwrap_or(0), not_after_height: v.u64_of("not_after_height"), not_after_unix: v.u64_of("not_after_unix") }
    }

    /// `self` nests inside `outer`: `outer.nb <= self.nb` and, when `outer` is bounded,
    /// `self` is bounded with `self.na <= outer.na`.
    pub fn nests_in(&self, outer: &Window) -> bool {
        if self.not_before_height < outer.not_before_height {
            return false;
        }
        match (self.not_after_height, outer.not_after_height) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) => a <= b,
        }
    }
}

/// A wire-verified `seallink-contract/1`.
#[derive(Clone, Debug)]
pub struct Contract {
    /// The contract object.
    pub value: Value,
    /// `contract_id = SHA256(JCS(contract))`.
    pub id: Hash32,
    pub parties: Vec<Party>,
    pub window: Window,
}

impl Contract {
    /// SPEC-01 §7 wire pipeline (`expected_type = seallink-contract/1`) + model parse.
    pub fn verify(v: &Value, wire: &WireOptions) -> RResult<Contract> {
        let mut o = wire.clone();
        o.expected_type = Some(CONTRACT_TYPE.to_string());
        sl_wire::verify_wire_value(v, &o).map_err(|e| Refusal::from(e).context("contract"))?;
        Contract::from_verified(v)
    }

    /// Model of an already wire-verified contract.
    pub fn from_verified(v: &Value) -> RResult<Contract> {
        let parties = v.arr_of("parties").iter().enumerate().map(|(i, p)| Party::parse(i, p)).collect::<RResult<Vec<_>>>()?;
        let window = v.get("window").map(Window::from_value).ok_or_else(|| Refusal::new(codes::WIRE_MEMBER, "contract window missing"))?;
        Ok(Contract { id: sl_core::sha256(&v.to_jcs()), value: v.clone(), parties, window })
    }

    /// Lowercase hex `contract_id`.
    pub fn id_hex(&self) -> String {
        sl_core::to_hex(&self.id)
    }

    /// Party by `party_id`.
    pub fn party(&self, party_id: &str) -> Option<&Party> {
        self.parties.iter().find(|p| p.party_id == party_id)
    }

    /// Ward party by `ward_origin_id`.
    pub fn ward_party(&self, origin_id: &str) -> Option<&Party> {
        self.parties.iter().find(|p| p.ward_origin_id() == Some(origin_id))
    }

    pub fn network(&self) -> Option<&str> {
        self.value.str_of("network")
    }
    pub fn genesis(&self) -> Option<&str> {
        self.value.str_of("genesis")
    }
    pub fn profile(&self) -> Option<&str> {
        self.value.str_of("profile")
    }
    pub fn framework_id(&self) -> Option<&str> {
        self.value.str_of("framework_id")
    }
    pub fn seal(&self) -> Option<&Value> {
        self.value.get("seal")
    }
    pub fn assent_output(&self) -> Option<&Value> {
        self.value.get("assent_output")
    }
    pub fn arbiter_signing_policy(&self) -> Option<&Value> {
        self.value.get("arbiter_signing_policy")
    }
    pub fn moderation(&self) -> Option<&Value> {
        self.value.get("moderation")
    }
    pub fn config_sha256(&self) -> Option<&str> {
        self.value.str_of("config_sha256")
    }
    pub fn clause_commitments(&self) -> &[Value] {
        self.value.arr_of("clause_commitments")
    }
    /// `machine_clause_indices[]` (empty when absent).
    pub fn machine_clause_indices(&self) -> Vec<u64> {
        self.value.arr_of("machine_clause_indices").iter().filter_map(Value::as_u64).collect()
    }

    /// `(network, genesis)` equal the local pins (`CHAIN_MISMATCH`).
    pub fn check_chain(&self, cfg: &ChainConfig) -> RResult<()> {
        check_chain_pin(self.network(), self.genesis(), cfg, "contract")
    }

    /// Script-derived termination type of `seal.script_policy` (`None` without a seal).
    pub fn termination_type(&self) -> Option<TerminationType> {
        let p = ScriptPolicy::from_json(self.seal()?.get("script_policy")?).ok()?;
        TerminationType::of_policy(&p)
    }

    /// The BIP-340 policies allowed on `termination_branch == "arbiter"`: explicit
    /// `arbiter_signing_policy` and/or `{"m":1,"pks":[moderation.moderator_key]}`.
    pub fn arbiter_policies(&self) -> Vec<Value> {
        let mut v = Vec::new();
        if let Some(p) = self.arbiter_signing_policy() {
            v.push(p.clone());
        }
        if let Some(k) = self.moderation().and_then(|m| m.str_of("moderator_key")) {
            v.push(sl_chain::single_key_policy(k));
        }
        v
    }

    /// The autonomous party whose `signing_policy` equals `policy` exactly.
    pub fn party_by_signing_policy(&self, policy: &Value) -> Option<&Party> {
        self.parties.iter().find(|p| p.signing_policy().is_some_and(|sp| jcs_eq(sp, policy)))
    }

    /// Pairwise-distinct party identities (`CONTRACT_TERMS_MISMATCH`, SPEC-05 §2.1 item 1).
    pub fn check_distinct_parties(&self) -> RResult<()> {
        let mut seen = BTreeSet::new();
        for p in &self.parties {
            for k in p.identities() {
                if !seen.insert(k) {
                    return refuse(codes::CONTRACT_TERMS_MISMATCH, format!("contract parties[{}] ({}) duplicates another party identity", p.index, p.party_id));
                }
            }
        }
        Ok(())
    }
}

/// `(network, genesis)` of an object equal the verifier pins (`CHAIN_MISMATCH`).
pub fn check_chain_pin(network: Option<&str>, genesis: Option<&str>, cfg: &ChainConfig, what: &str) -> RResult<()> {
    if network != Some(cfg.pinned_network.as_str()) {
        return refuse(codes::CHAIN_MISMATCH, format!("{what}: network {network:?} != pinned {:?}", cfg.pinned_network));
    }
    if genesis != Some(cfg.pinned_genesis.as_str()) {
        return refuse(codes::CHAIN_MISMATCH, format!("{what}: genesis {genesis:?} != pinned genesis"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(nb: u64, na: Option<u64>) -> Window {
        Window { not_before_height: nb, not_after_height: na, not_after_unix: None }
    }

    #[test]
    fn window_nesting() {
        assert!(w(10, Some(20)).nests_in(&w(10, Some(20))));
        assert!(w(11, Some(19)).nests_in(&w(10, Some(20))));
        assert!(!w(9, Some(20)).nests_in(&w(10, Some(20))));
        assert!(!w(10, Some(21)).nests_in(&w(10, Some(20))));
        assert!(!w(10, None).nests_in(&w(10, Some(20))));
        assert!(w(10, None).nests_in(&w(0, None)));
    }

    #[test]
    fn termination_types() {
        let k = "02a6d7f717a921cb5264f83012170f16a7df9702cae7600d22ccc833d0b88594d6";
        let k2 = "035a61d54d6ac8a2afc7874843792cd6f670010173e731b168309614960b3ab170";
        let key = ScriptPolicy::from_json(&sl_core::obj! { "kind" => "key", "pk" => k }).unwrap();
        assert_eq!(TerminationType::of_policy(&key), Some(TerminationType::IssuerOnly));
        let e = ScriptPolicy::from_json(&sl_core::obj! { "kind" => "branch", "template" => "either_of_2", "keys" => sl_core::obj! { "a" => k, "b" => k2 } }).unwrap();
        assert_eq!(TerminationType::of_policy(&e).map(TerminationType::as_str), Some("either_party"));
    }

    #[test]
    fn distinct_parties() {
        let sp = sl_core::obj! { "m" => 1u64, "pks" => sl_core::arr!["a6d7f717a921cb5264f83012170f16a7df9702cae7600d22ccc833d0b88594d6"] };
        let party = |id: &str| sl_core::obj! { "party_id" => id, "role" => "r", "signing_policy" => sp.clone() };
        let c = |ps: Vec<Value>| Contract::from_verified(&sl_core::obj! { "parties" => Value::Array(ps), "window" => sl_core::obj! { "not_before_height" => 1u64 } }).unwrap();
        assert_eq!(c(vec![party("a"), party("b")]).check_distinct_parties().unwrap_err().code, codes::CONTRACT_TERMS_MISMATCH);
        let other = sl_core::obj! { "party_id" => "b", "role" => "r", "ward_origin_id" => "00".repeat(32), "name_pin" => sl_core::obj! {
            "name" => "id/x", "registration" => sl_core::obj! { "txid" => "11".repeat(32), "vout" => 0u64 }, "owner_policy" => sl_core::obj! { "kind" => "key", "pk" => "02a6d7f717a921cb5264f83012170f16a7df9702cae7600d22ccc833d0b88594d6" } } };
        assert!(c(vec![party("a"), other]).check_distinct_parties().is_ok());
    }
}
