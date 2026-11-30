//! Typed, fail-closed adapter over the runner `chain` object (`ChainViewSnapshot`,
//! `conformance/schemas/chainview.schema.json`, SPEC-02 §2.2 `SL-LDGR-015`).
//!
//! The snapshot is **not** schema-validated up front (CONF-G5): every member is parsed
//! leniently into `Option`s / tolerant enums, and each consuming check refuses with its own
//! domain code when a member it needs is absent or malformed (`CHAIN_UNHEALTHY`,
//! `CHAIN_OBSERVATION_VOID`, `CHAIN_CLOCK_ERROR`, `SEAL_UNAVAILABLE`,
//! `NAME_HISTORY_UNAVAILABLE`, `CHAIN_SCRIPT_UNSUPPORTED`, ...).

use sl_core::Value;
use sl_ledger::{LedgerError, OutputRef, ScriptPolicy};
use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Small value types
// ---------------------------------------------------------------------------

/// A transaction outpoint `(txid, vout)` (`common.schema.json#/$defs/Outpoint`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Outpoint {
    /// 64 lowercase hex.
    pub txid: String,
    pub vout: u64,
}

impl Outpoint {
    /// New outpoint.
    pub fn new(txid: impl Into<String>, vout: u64) -> Outpoint {
        Outpoint { txid: txid.into(), vout }
    }
    /// Parse `{txid: Hex64, vout: Vout}` (strict lowercase hex, `vout <= 2^32 - 1`).
    pub fn from_value(v: &Value) -> Option<Outpoint> {
        let txid = v.str_of("txid").filter(|t| sl_core::is_lower_hex(t, 64))?;
        let vout = v.u64_of("vout").filter(|n| *n <= u32::MAX as u64)?;
        Some(Outpoint { txid: txid.to_string(), vout })
    }
    /// `{txid, vout}`.
    pub fn to_value(&self) -> Value {
        sl_core::obj! { "txid" => self.txid.as_str(), "vout" => self.vout }
    }
    /// `"<txid>:<vout>"` (journal `reg_key` form).
    pub fn key(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
}

impl fmt::Display for Outpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.txid, self.vout)
    }
}

/// A hex member that may be absent, of the wrong JSON type, or not valid hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexField {
    Missing,
    /// Present but not a string.
    NotString,
    /// A string that is not (even-length, lowercase) hex.
    BadHex,
    Bytes(Vec<u8>),
}

impl HexField {
    fn parse(v: Option<&Value>) -> HexField {
        match v {
            None => HexField::Missing,
            Some(Value::String(s)) => {
                if s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                    sl_core::from_hex(s).map(HexField::Bytes).unwrap_or(HexField::BadHex)
                } else {
                    HexField::BadHex
                }
            }
            Some(_) => HexField::NotString,
        }
    }
    /// The bytes, if well-formed.
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            HexField::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// A `ChainViewOwnerPolicy`: a full `ScriptPolicy`, an `unknown_unspent_spk`, an
/// `unsupported_script`, or something unparseable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerPolicyField {
    Missing,
    /// A valid `ScriptPolicy` (keys on curve, canonical).
    Policy(ScriptPolicy),
    /// `{"kind":"unknown_unspent_spk","spk_hex"}`: the adapter saw only the unspent script.
    UnknownSpk(Vec<u8>),
    /// `{"kind":"unsupported_script"}` (legacy / non-SegWit / unparseable owner script).
    Unsupported,
    /// Present but not a valid policy (the ledger refusal says why).
    Invalid(LedgerError),
}

impl OwnerPolicyField {
    /// Parse a `ChainViewOwnerPolicy` value.
    pub fn parse(v: Option<&Value>) -> OwnerPolicyField {
        let Some(v) = v else { return OwnerPolicyField::Missing };
        match v.str_of("kind") {
            Some("unknown_unspent_spk") => match v.str_of("spk_hex").and_then(sl_core::from_hex) {
                Some(b) => OwnerPolicyField::UnknownSpk(b),
                None => OwnerPolicyField::Invalid(LedgerError::script("unknown_unspent_spk without spk_hex")),
            },
            Some("unsupported_script") => OwnerPolicyField::Unsupported,
            _ => match ScriptPolicy::from_json(v) {
                Ok(p) => OwnerPolicyField::Policy(p),
                Err(e) => OwnerPolicyField::Invalid(e),
            },
        }
    }
    /// The policy, if valid.
    pub fn policy(&self) -> Option<&ScriptPolicy> {
        match self {
            OwnerPolicyField::Policy(p) => Some(p),
            _ => None,
        }
    }
}

/// One `OP_RETURN` output reported by the adapter (`opreturns[]` entry or `opreturn_hex`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReturnOut {
    /// Script bytes (`None` if malformed hex).
    pub script: Option<Vec<u8>>,
    /// `value_sat` (`None` if unreported).
    pub value_sat: Option<u64>,
    /// Output index (`None` if unreported).
    pub vout: Option<u64>,
}

/// Parse the `opreturns[]` / `opreturn_hex` members of a tx or name update.
///
/// `opreturns[]` (objects `{script_pubkey_hex, value_sat, vout?}` or bare hex strings) is
/// authoritative when present; otherwise `opreturn_hex` is the transaction's single
/// zero-value data-carrier output.
// SPEC-GAP CHAIN-G1
fn parse_opreturns(v: &Value) -> Vec<OpReturnOut> {
    if let Some(Value::Array(a)) = v.get("opreturns") {
        return a
            .iter()
            .map(|o| match o {
                Value::String(s) => OpReturnOut { script: sl_core::from_hex(s), value_sat: Some(0), vout: None },
                _ => OpReturnOut {
                    script: o.str_of("script_pubkey_hex").and_then(sl_core::from_hex),
                    value_sat: o.u64_of("value_sat"),
                    vout: o.u64_of("vout"),
                },
            })
            .collect();
    }
    match v.get("opreturn_hex") {
        Some(Value::String(s)) => vec![OpReturnOut { script: sl_core::from_hex(s), value_sat: Some(0), vout: None }],
        Some(_) => vec![OpReturnOut { script: None, value_sat: Some(0), vout: None }],
        None => Vec::new(),
    }
}

/// `OutputRef`s for `sl_ledger` frame scanning (a malformed script becomes an empty
/// script, which the scanner ignores; see [`opreturns_well_formed`]).
pub fn opreturn_refs(ors: &[OpReturnOut]) -> Vec<OutputRef<'_>> {
    ors.iter()
        .enumerate()
        .map(|(i, o)| OutputRef { vout: o.vout.unwrap_or(i as u64) as u32, script_pubkey: o.script.as_deref().unwrap_or(&[]), value_sat: o.value_sat })
        .collect()
}

/// `true` iff every reported OP_RETURN script is valid hex.
pub fn opreturns_well_formed(ors: &[OpReturnOut]) -> bool {
    ors.iter().all(|o| o.script.is_some())
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

/// A `ChainViewInput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInput {
    pub prev: Option<Outpoint>,
    pub script_sig: HexField,
    pub sequence: Option<u64>,
    /// Witness items (`None` if absent or malformed).
    pub witness: Option<Vec<Vec<u8>>>,
}

/// A `ChainViewOutput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    pub script_pubkey: HexField,
    pub value_sat: Option<u64>,
    pub spent_by_txid: Option<String>,
    /// `gettxout == null` reported by the adapter.
    pub absent_from_utxo: bool,
}

/// A `ChainViewTx`.
#[derive(Clone, Debug, PartialEq)]
pub struct Tx {
    pub txid: String,
    /// Confirmed height (omitted on mempool transactions).
    pub confirmed_height: Option<u64>,
    /// `in_mempool` / `mempool` flag.
    pub in_mempool: bool,
    pub block_hash: Option<String>,
    pub block_time: Option<u64>,
    pub version: Option<u64>,
    pub inputs: Vec<TxInput>,
    pub outputs: BTreeMap<u64, TxOutput>,
    pub opreturns: Vec<OpReturnOut>,
    pub raw: Value,
}

impl Tx {
    fn parse(txid: &str, v: &Value) -> Tx {
        let inputs = v
            .arr_of("inputs")
            .iter()
            .map(|i| {
                let prev = match (i.str_of("prev_txid").filter(|t| sl_core::is_lower_hex(t, 64)), i.u64_of("prev_vout")) {
                    (Some(t), Some(n)) => Some(Outpoint::new(t, n)),
                    _ => None,
                };
                let witness = match i.get("witness") {
                    Some(Value::Array(a)) => a.iter().map(|w| w.as_str().and_then(sl_core::from_hex)).collect::<Option<Vec<_>>>(),
                    _ => None,
                };
                TxInput { prev, script_sig: HexField::parse(i.get("script_sig_hex")), sequence: i.u64_of("sequence"), witness }
            })
            .collect();
        let mut outputs = BTreeMap::new();
        if let Some(m) = v.get("outputs").and_then(Value::as_object) {
            for (k, o) in m.iter() {
                if let Ok(n) = k.parse::<u64>() {
                    outputs.insert(
                        n,
                        TxOutput {
                            script_pubkey: HexField::parse(o.get("script_pubkey_hex")),
                            value_sat: o.u64_of("value_sat"),
                            spent_by_txid: o.str_of("spent_by_txid").map(String::from),
                            absent_from_utxo: o.bool_of("absent_from_utxo") == Some(true),
                        },
                    );
                }
            }
        }
        Tx {
            txid: txid.to_string(),
            confirmed_height: v.u64_of("confirmed_height"),
            in_mempool: v.bool_of("in_mempool") == Some(true) || v.bool_of("mempool") == Some(true),
            block_hash: v.str_of("block_hash").map(String::from),
            block_time: v.u64_of("block_time"),
            version: v.u64_of("version"),
            inputs,
            outputs,
            opreturns: parse_opreturns(v),
            raw: v.clone(),
        }
    }

    /// The input spending `op`, if any.
    pub fn input_spending(&self, op: &Outpoint) -> Option<(usize, &TxInput)> {
        self.inputs.iter().enumerate().find(|(_, i)| i.prev.as_ref() == Some(op))
    }
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// A `ChainViewPrevInput` (the spent previous name output and its spending witness).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevInput {
    pub outpoint: Option<Outpoint>,
    /// Sighash bytes of every authorizing signature (`None` if absent / malformed).
    pub sighash_bytes: Option<Vec<u8>>,
    /// The policy the spending witness satisfied.
    pub witness_policy: OwnerPolicyField,
}

impl PrevInput {
    /// All authorizing signatures are strict `SIGHASH_ALL` (`0x01`, no `ANYONECANPAY`).
    pub fn sighash_all(&self) -> bool {
        matches!(&self.sighash_bytes, Some(b) if !b.is_empty() && b.iter().all(|x| *x == 0x01))
    }
}

/// A `ChainViewNameUpdate` (one `NAME_FIRSTUPDATE` / `NAME_UPDATE` output).
#[derive(Clone, Debug, PartialEq)]
pub struct NameUpdate {
    /// Index in `updates[]` (or `mempool_updates[]`).
    pub index: usize,
    pub op: Option<String>,
    pub txid: Option<String>,
    pub vout: Option<u64>,
    pub confirmed_height: Option<u64>,
    pub block_time: Option<u64>,
    pub version: Option<u64>,
    pub output_script: HexField,
    pub owner_policy: OwnerPolicyField,
    pub firstupdate_self_funded: Option<bool>,
    pub prev_input: Option<PrevInput>,
    pub opreturns: Vec<OpReturnOut>,
    pub raw: Value,
}

impl NameUpdate {
    fn parse(index: usize, v: &Value) -> NameUpdate {
        let prev_input = v.get("prev_input").map(|p| PrevInput {
            outpoint: Outpoint::from_value(p),
            sighash_bytes: match p.get("sighash_bytes") {
                Some(Value::Array(a)) => a.iter().map(|b| b.as_u64().filter(|x| *x <= 255).map(|x| x as u8)).collect(),
                _ => None,
            },
            witness_policy: OwnerPolicyField::parse(p.get("witness_policy")),
        });
        NameUpdate {
            index,
            op: v.str_of("op").map(String::from),
            txid: v.str_of("txid").filter(|t| sl_core::is_lower_hex(t, 64)).map(String::from),
            vout: v.u64_of("vout"),
            confirmed_height: v.u64_of("confirmed_height"),
            block_time: v.u64_of("block_time"),
            version: v.u64_of("version"),
            output_script: HexField::parse(v.get("output_script_hex")),
            owner_policy: OwnerPolicyField::parse(v.get("owner_policy")),
            firstupdate_self_funded: v.bool_of("firstupdate_self_funded"),
            prev_input,
            opreturns: parse_opreturns(v),
            raw: v.clone(),
        }
    }

    /// `(txid, vout)` of this name output.
    pub fn outpoint(&self) -> Option<Outpoint> {
        Some(Outpoint::new(self.txid.clone()?, self.vout?))
    }
}

/// A `ChainViewMempoolUpdate`.
#[derive(Clone, Debug, PartialEq)]
pub enum MempoolUpdate {
    Update(Box<NameUpdate>),
    /// `{unparseable: true}`: an unparseable or unfetchable mempool spend.
    Unparseable { txid: Option<String> },
}

/// A `ChainViewLineage`: one registration of a name and its confirmed update chain.
#[derive(Clone, Debug, PartialEq)]
pub struct Lineage {
    pub name: String,
    pub registration: Option<Outpoint>,
    /// Confirmed updates (`None` if `updates` is absent or not an array).
    pub updates: Option<Vec<NameUpdate>>,
    pub expired: Option<bool>,
    pub expires_at_height: Option<u64>,
    pub history_truncated: bool,
    pub first_error_height: Option<u64>,
    pub mempool_updates: Vec<MempoolUpdate>,
    pub raw: Value,
}

impl Lineage {
    /// Parse a lineage object.
    pub fn parse(name: &str, v: &Value) -> Lineage {
        let updates = v.get("updates").and_then(Value::as_array).map(|a| a.iter().enumerate().map(|(i, u)| NameUpdate::parse(i, u)).collect());
        let mempool_updates = v
            .arr_of("mempool_updates")
            .iter()
            .enumerate()
            .map(|(i, u)| {
                if u.bool_of("unparseable") == Some(true) || !u.has("op") {
                    MempoolUpdate::Unparseable { txid: u.str_of("txid").map(String::from) }
                } else {
                    MempoolUpdate::Update(Box::new(NameUpdate::parse(i, u)))
                }
            })
            .collect();
        Lineage {
            name: name.to_string(),
            registration: v.get("registration").and_then(Outpoint::from_value),
            updates,
            expired: v.bool_of("expired"),
            expires_at_height: v.u64_of("expires_at_height"),
            history_truncated: v.bool_of("history_truncated") == Some(true),
            first_error_height: v.u64_of("first_error_height"),
            mempool_updates,
            raw: v.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// ChainView
// ---------------------------------------------------------------------------

/// A `ChainViewTipRef` `{hash, height, now?}` (bracket ends / `rebracket_tip`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TipRef {
    pub hash: Option<String>,
    pub height: Option<u64>,
    pub now: Option<u64>,
    /// `rebracket_tip.header_time` / `first_sight`.
    pub header_time: Option<u64>,
    pub first_sight: Option<u64>,
}

impl TipRef {
    fn parse(v: &Value) -> TipRef {
        TipRef {
            hash: v.str_of("hash").map(String::from),
            height: v.u64_of("height"),
            now: v.u64_of("now"),
            header_time: v.u64_of("header_time"),
            first_sight: v.u64_of("first_sight"),
        }
    }
}

/// The typed observation snapshot.
#[derive(Clone, Debug)]
pub struct ChainView {
    raw: Value,
    pub network: Option<String>,
    pub genesis: Option<String>,
    pub tip_height: Option<u64>,
    pub tip_hash: Option<String>,
    pub tip_header_time: Option<u64>,
    pub tip_first_sight: Option<u64>,
    pub tip_median_time_past: Option<u64>,
    pub now: Option<u64>,
    pub clock_watermark: Option<u64>,
    pub clock_source: Option<String>,
    pub credible_utc_interval: Option<(u64, u64)>,
    pub best_header_height: Option<u64>,
    pub in_ibd: Option<bool>,
    pub txindex: Option<bool>,
    pub node_reachable: Option<bool>,
    /// `rebracket_tip` (`None` if absent or not an object).
    pub rebracket_tip: Option<TipRef>,
    txs: BTreeMap<String, Tx>,
    blocks: BTreeMap<String, u64>,
    block_times: BTreeMap<u64, u64>,
    names: BTreeMap<String, Lineage>,
    name_registrations: BTreeMap<String, Vec<Lineage>>,
    registered_bindings: BTreeMap<String, String>,
    manifests: BTreeMap<String, Value>,
}

impl ChainView {
    /// Build from the runner `chain` input (any JSON value; a non-object yields an empty view
    /// on which every check fails closed).
    pub fn from_value(v: &Value) -> ChainView {
        let mut txs = BTreeMap::new();
        if let Some(m) = v.get("txs").and_then(Value::as_object) {
            for (k, t) in m.iter() {
                if t.is_object() {
                    txs.insert(k.clone(), Tx::parse(k, t));
                }
            }
        }
        let mut blocks = BTreeMap::new();
        if let Some(m) = v.get("blocks").and_then(Value::as_object) {
            for (k, h) in m.iter() {
                if let Some(h) = h.as_u64() {
                    blocks.insert(k.clone(), h);
                }
            }
        }
        let mut block_times = BTreeMap::new();
        if let Some(m) = v.get("block_times").and_then(Value::as_object) {
            for (k, t) in m.iter() {
                if let (Ok(h), Some(t)) = (k.parse::<u64>(), t.as_u64()) {
                    block_times.insert(h, t);
                }
            }
        }
        let mut names = BTreeMap::new();
        if let Some(m) = v.get("names").and_then(Value::as_object) {
            for (k, l) in m.iter() {
                if l.is_object() {
                    names.insert(k.clone(), Lineage::parse(k, l));
                }
            }
        }
        let mut name_registrations = BTreeMap::new();
        if let Some(m) = v.get("name_registrations").and_then(Value::as_object) {
            for (k, ls) in m.iter() {
                let v: Vec<Lineage> = ls.as_array().map(|a| a.iter().filter(|l| l.is_object()).map(|l| Lineage::parse(k, l)).collect()).unwrap_or_default();
                name_registrations.insert(k.clone(), v);
            }
        }
        let mut registered_bindings = BTreeMap::new();
        if let Some(m) = v.get("registered_bindings").and_then(Value::as_object) {
            for (k, o) in m.iter() {
                if let Some(o) = o.as_str() {
                    registered_bindings.insert(k.clone(), o.to_string());
                }
            }
        }
        let mut manifests = BTreeMap::new();
        if let Some(m) = v.get("manifests").and_then(Value::as_object) {
            for (k, d) in m.iter() {
                manifests.insert(k.clone(), d.clone());
            }
        }
        let credible_utc_interval = match v.get("credible_utc_interval").and_then(Value::as_array).map(|a| a.as_slice()) {
            Some([a, b]) => a.as_u64().zip(b.as_u64()),
            _ => None,
        };
        ChainView {
            network: v.str_of("network").map(String::from),
            genesis: v.str_of("genesis").map(String::from),
            tip_height: v.u64_of("tip_height"),
            tip_hash: v.str_of("tip_hash").map(String::from),
            tip_header_time: v.u64_of("tip_header_time"),
            tip_first_sight: v.u64_of("tip_first_sight"),
            tip_median_time_past: v.u64_of("tip_median_time_past"),
            now: v.u64_of("now"),
            clock_watermark: v.u64_of("clock_watermark"),
            clock_source: v.str_of("clock_source").map(String::from),
            credible_utc_interval,
            best_header_height: v.u64_of("best_header_height"),
            in_ibd: v.bool_of("in_ibd"),
            txindex: v.bool_of("txindex"),
            node_reachable: v.bool_of("node_reachable"),
            rebracket_tip: v.get("rebracket_tip").filter(|r| r.is_object()).map(TipRef::parse),
            raw: v.clone(),
            txs,
            blocks,
            block_times,
            names,
            name_registrations,
            registered_bindings,
            manifests,
        }
    }

    /// The raw snapshot object.
    pub fn raw(&self) -> &Value {
        &self.raw
    }
    /// `true` iff the snapshot is a JSON object.
    pub fn is_present(&self) -> bool {
        self.raw.is_object()
    }
    /// Raw `observation_bracket` member (`None` if absent; may be any JSON type).
    pub fn observation_bracket(&self) -> Option<&Value> {
        self.raw.get("observation_bracket")
    }
    /// Raw `comparison_peers` member.
    pub fn comparison_peers(&self) -> Option<&Value> {
        self.raw.get("comparison_peers")
    }

    // ---- transactions & blocks ----

    /// Transaction by txid.
    pub fn tx(&self, txid: &str) -> Option<&Tx> {
        self.txs.get(txid)
    }
    /// Every transaction.
    pub fn txs(&self) -> impl Iterator<Item = &Tx> {
        self.txs.values()
    }
    /// `blocks[block_hash]`.
    pub fn block_height(&self, block_hash: &str) -> Option<u64> {
        self.blocks.get(block_hash).copied()
    }
    /// `block_times[height]` (BIP-113 `mediantime`).
    pub fn block_time(&self, height: u64) -> Option<u64> {
        self.block_times.get(&height).copied()
    }
    /// `true` iff `tx` is confirmed on the active chain: `confirmed_height` present and
    /// `<= tip_height`, and, when `block_hash` is reported, `blocks[block_hash] ==
    /// confirmed_height` (SPEC-02 §2.2 / §4 item 2).
    pub fn is_confirmed(&self, tx: &Tx) -> bool {
        let Some(h) = tx.confirmed_height else { return false };
        if self.tip_height.is_some_and(|t| h > t) {
            return false;
        }
        match &tx.block_hash {
            Some(bh) => self.blocks.get(bh) == Some(&h),
            None => true,
        }
    }
    /// Confirmation depth `H - h + 1` of a confirmed transaction (0 if unconfirmed).
    pub fn depth(&self, tx: &Tx) -> u64 {
        match (self.is_confirmed(tx), tx.confirmed_height, self.tip_height) {
            (true, Some(h), Some(t)) => t + 1 - h,
            _ => 0,
        }
    }
    /// A confirmed-on-active-chain transaction by txid.
    pub fn confirmed_tx(&self, txid: &str) -> Option<&Tx> {
        self.tx(txid).filter(|t| self.is_confirmed(t))
    }
    /// The output `op`.
    pub fn output(&self, op: &Outpoint) -> Option<&TxOutput> {
        self.tx(&op.txid)?.outputs.get(&op.vout)
    }

    /// Every observed spend of `op`: the creating output's `spent_by_txid` hint first, then each
    /// transaction (confirmed on the active chain or in the mempool) with an input spending it.
    pub fn spends_of(&self, op: &Outpoint) -> Vec<Spend<'_>> {
        let mut out: Vec<Spend<'_>> = Vec::new();
        if let Some(sb) = self.output(op).and_then(|o| o.spent_by_txid.as_deref()) {
            let tx = self.tx(sb);
            out.push(Spend { txid: sb.to_string(), tx, input_index: tx.and_then(|t| t.input_spending(op)).map(|(i, _)| i) });
        }
        for t in self.txs.values() {
            if out.iter().any(|s| s.txid == t.txid) {
                continue;
            }
            if let Some((i, _)) = t.input_spending(op) {
                if self.is_confirmed(t) || t.in_mempool || t.confirmed_height.is_none() {
                    out.push(Spend { txid: t.txid.clone(), tx: Some(t), input_index: Some(i) });
                }
            }
        }
        out
    }

    // ---- names ----

    /// The current lineage `names[name]`.
    pub fn lineage(&self, name: &str) -> Option<&Lineage> {
        self.names.get(name)
    }
    /// Every known lineage of `name` (`name_registrations[name]`, then `names[name]` if its
    /// registration is not already listed).
    pub fn lineages(&self, name: &str) -> Vec<&Lineage> {
        let mut v: Vec<&Lineage> = self.name_registrations.get(name).map(|l| l.iter().collect()).unwrap_or_default();
        if let Some(l) = self.names.get(name) {
            if !v.iter().any(|x| x.registration == l.registration) {
                v.push(l);
            }
        }
        v
    }
    /// The lineage of `name` with registration `reg`.
    pub fn lineage_by_registration(&self, name: &str, reg: &Outpoint) -> Option<&Lineage> {
        self.lineages(name).into_iter().find(|l| l.registration.as_ref() == Some(reg))
    }
    /// Every name with a current lineage.
    pub fn names(&self) -> impl Iterator<Item = (&String, &Lineage)> {
        self.names.iter()
    }
    /// `registered_bindings["<txid>:<vout>"]` (confirmed `0x0c` origin id of a registration).
    pub fn registered_binding(&self, reg: &Outpoint) -> Option<&str> {
        self.registered_bindings.get(&reg.key()).map(String::as_str)
    }
    /// Adapter-cached manifests `manifests[sha256]`.
    pub fn manifests(&self) -> &BTreeMap<String, Value> {
        &self.manifests
    }
}

/// One observed spend of an outpoint.
#[derive(Clone, Debug)]
pub struct Spend<'a> {
    pub txid: String,
    /// The spending transaction, if the adapter reported it.
    pub tx: Option<&'a Tx>,
    /// Index of the spending input in `tx`, if known.
    pub input_index: Option<usize>,
}

impl Spend<'_> {
    /// The spending input's witness, if known.
    pub fn witness(&self) -> Option<&[Vec<u8>]> {
        self.tx?.inputs.get(self.input_index?)?.witness.as_deref()
    }
}
