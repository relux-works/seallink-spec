//! Unified `ScriptPolicy` (SPEC-02 §3.1): parsing from JSON, canonical validation, compilation to
//! native SegWit v0 `scriptPubKey` / `witnessScript`, canonical JCS bytes, and normative witness
//! stack layout matching (branch attribution).
//!
//! Refusal order (SPEC-02 §3.1, CONFORMANCE §2 item 1): structural problems ->
//! `CHAIN_SCRIPT_UNSUPPORTED`; then every key on curve -> `WIRE_KEY`; then canonical-order,
//! threshold and distinct-x-coordinate rules -> `CHAIN_SCRIPT_UNSUPPORTED`.

use crate::error::{LedgerError, LedgerResult};
use crate::hashes::{hash160, sha256, to_hex};
use crate::keys::PubKey;
use crate::script::{cast_to_bool, decode_op_n, encode_csv_delay, op, op_n, push_data};
use serde_json::{Map, Value};

/// Maximum `n` for a `multisig` policy (SPEC-02 §3.1: `1 <= k <= n <= 15`).
pub const MULTISIG_MAX_KEYS: usize = 15;
/// Minimum `n` for an `m-of-n` `BranchKeySpec` object (SPEC-02 §3.1).
pub const BRANCH_MULTI_MIN_KEYS: usize = 2;
/// Maximum `n` for an `m-of-n` `BranchKeySpec` object (SPEC-02 §3.1).
pub const BRANCH_MULTI_MAX_KEYS: usize = 5;

/// An institutional branch signer: one key, or a compact native `m-of-n` multisig.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchKeySpec {
    /// Single `CompressedPubkey66`: `clause = <pk> OP_CHECKSIG`.
    Key(PubKey),
    /// `{"m": k, "pks": [...]}`: `clause = OP_k <p_1..p_n> OP_n OP_CHECKMULTISIG`.
    Multi { m: u8, pks: Vec<PubKey> },
}

impl BranchKeySpec {
    /// Parse a JSON `BranchKeySpec` (string or closed `{m, pks}` object).
    pub fn from_json(v: &Value) -> LedgerResult<BranchKeySpec> {
        match v {
            Value::String(s) => Ok(BranchKeySpec::Key(PubKey::from_hex(s)?)),
            Value::Object(o) => {
                closed(o, &["m", "pks"], &["m", "pks"])?;
                let m = small_uint(&o["m"], "m")?;
                let pks = key_array(&o["pks"])?;
                Ok(BranchKeySpec::Multi { m, pks })
            }
            _ => Err(LedgerError::script("BranchKeySpec must be a key string or {m, pks} object")),
        }
    }

    /// JSON value (`"<66hex>"` or `{"m":k,"pks":[...]}`).
    pub fn to_json(&self) -> Value {
        match self {
            BranchKeySpec::Key(k) => Value::String(k.to_hex()),
            BranchKeySpec::Multi { m, pks } => {
                let mut o = Map::new();
                o.insert("m".into(), Value::from(*m as u64));
                o.insert("pks".into(), Value::Array(pks.iter().map(|k| Value::String(k.to_hex())).collect()));
                Value::Object(o)
            }
        }
    }

    /// Canonical JCS bytes of this spec (used for the `a < b` ordering rule).
    pub fn canonical_jcs(&self) -> Vec<u8> {
        let mut s = String::new();
        match self {
            BranchKeySpec::Key(k) => push_jcs_str(&mut s, &k.to_hex()),
            BranchKeySpec::Multi { m, pks } => {
                s.push_str("{\"m\":");
                s.push_str(&m.to_string());
                s.push_str(",\"pks\":");
                push_jcs_key_array(&mut s, pks);
                s.push('}');
            }
        }
        s.into_bytes()
    }

    /// All keys of this spec, in order.
    pub fn keys(&self) -> Vec<PubKey> {
        match self {
            BranchKeySpec::Key(k) => vec![*k],
            BranchKeySpec::Multi { pks, .. } => pks.clone(),
        }
    }

    /// True for the single-key form.
    pub fn is_single(&self) -> bool {
        matches!(self, BranchKeySpec::Key(_))
    }

    /// Number of witness items produced by `sigs_of(spec)` (`1`, or `1 + m` with the NULLDUMMY).
    pub fn sigs_of_len(&self) -> usize {
        match self {
            BranchKeySpec::Key(_) => 1,
            BranchKeySpec::Multi { m, .. } => 1 + *m as usize,
        }
    }

    /// `clause(spec)` script fragment.
    pub fn clause(&self) -> Vec<u8> {
        self.clause_inner(false)
    }

    /// `clause_verify(spec)` script fragment.
    pub fn clause_verify(&self) -> Vec<u8> {
        self.clause_inner(true)
    }

    fn clause_inner(&self, verify: bool) -> Vec<u8> {
        match self {
            BranchKeySpec::Key(k) => {
                let mut v = push_data(&k.0);
                v.push(if verify { op::OP_CHECKSIGVERIFY } else { op::OP_CHECKSIG });
                v
            }
            BranchKeySpec::Multi { m, pks } => {
                multisig_fragment(*m, pks, if verify { op::OP_CHECKMULTISIGVERIFY } else { op::OP_CHECKMULTISIG })
            }
        }
    }

    fn check_semantics(&self, role: &str) -> LedgerResult<()> {
        if let BranchKeySpec::Multi { m, pks } = self {
            let n = pks.len();
            if !(BRANCH_MULTI_MIN_KEYS..=BRANCH_MULTI_MAX_KEYS).contains(&n) {
                return Err(LedgerError::script(format!("{role}: m-of-n BranchKeySpec needs 2 <= n <= 5 (got {n})")));
            }
            if *m == 0 || *m as usize > n {
                return Err(LedgerError::script(format!("{role}: BranchKeySpec needs 1 <= m <= n")));
            }
            strictly_ascending(pks, role)?;
        }
        Ok(())
    }
}

/// The `ScriptPolicy` templates of SPEC-02 §3.1 (field names follow the JSON members).
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptPolicy {
    /// `{"kind":"key","pk"}` -> P2WPKH.
    Key { pk: PubKey },
    /// `{"kind":"multisig","m","pks"}` -> P2WSH `OP_k <pks> OP_n OP_CHECKMULTISIG`.
    Multisig { m: u8, pks: Vec<PubKey> },
    /// `branch` / `either_of_2` with keys `{a, b}`.
    EitherOf2 { a: BranchKeySpec, b: BranchKeySpec },
    /// `branch` / `both_of_2` with keys `{a, b}`.
    BothOf2 { a: BranchKeySpec, b: BranchKeySpec },
    /// `branch` / `arbiter_or_both` with keys `{a, b, arbiter}`.
    ArbiterOrBoth { a: PubKey, b: PubKey, arbiter: BranchKeySpec },
    /// `branch` / `single_use_1_of_2` with keys `{issuer, grantee}`.
    SingleUse1of2 { issuer: PubKey, grantee: PubKey },
    /// `branch` / `guardian_slot_pending` with keys `{disposer, challenger, guardian}` + `delay_blocks`.
    GuardianSlotPending { disposer: BranchKeySpec, challenger: BranchKeySpec, guardian: PubKey, delay_blocks: u32 },
}

/// Compiled output of a `ScriptPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    /// Trailing native SegWit v0 `scriptPubKey` (22 bytes P2WPKH or 34 bytes P2WSH).
    pub script_pubkey: Vec<u8>,
    /// P2WSH `witnessScript` (`None` for P2WPKH `key`).
    pub witness_script: Option<Vec<u8>>,
}

/// Which spending path a witness exercised (SPEC-02 §3.1 "Normative Witness Stack Layouts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendPath {
    /// `key` P2WPKH `[sig, pk]`.
    Key,
    /// `multisig` `["", sig_1..sig_k, ws]`.
    Multisig,
    /// `either_of_2` with two single keys (`OP_1 <a> <b> OP_2 OP_CHECKMULTISIG`): signer not attributable structurally.
    EitherOf2Single,
    /// `either_of_2` `BranchKeySpec` branch `a` (truthy selector).
    EitherA,
    /// `either_of_2` `BranchKeySpec` branch `b` (false selector).
    EitherB,
    /// `both_of_2` (both forms).
    Both,
    /// `arbiter_or_both` branch `1` (both parties).
    ArbiterOrBothParties,
    /// `arbiter_or_both` branch `0` (arbiter).
    Arbiter,
    /// `single_use_1_of_2` branch `1` (issuer revoke).
    Issuer,
    /// `single_use_1_of_2` branch `0` (grantee use).
    Grantee,
    /// `guardian_slot_pending` disposer veto.
    Disposer,
    /// `guardian_slot_pending` challenger veto.
    Challenger,
    /// `guardian_slot_pending` CSV guardian branch.
    CsvGuardian,
}

/// Result of matching a witness stack against a policy's normative layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessMatch {
    /// Exercised spending path.
    pub path: SpendPath,
    /// Indices (into the witness) of every signature item.
    pub signature_indices: Vec<usize>,
}

impl ScriptPolicy {
    /// Parse + fully validate (structure, `WIRE_KEY`, canonical rules) a JSON `ScriptPolicy`.
    pub fn from_json(v: &Value) -> LedgerResult<ScriptPolicy> {
        let p = Self::parse_structure(v)?;
        p.check_keys_on_curve()?;
        p.check_semantics()?;
        Ok(p)
    }

    /// Structural parse only (closed members, types, known kind/template, key hex shape);
    /// every failure refuses `CHAIN_SCRIPT_UNSUPPORTED`. Call [`ScriptPolicy::validate`] after.
    pub fn parse_structure(v: &Value) -> LedgerResult<ScriptPolicy> {
        let o = v.as_object().ok_or_else(|| LedgerError::script("ScriptPolicy must be an object"))?;
        let kind = o.get("kind").and_then(Value::as_str).ok_or_else(|| LedgerError::script("ScriptPolicy.kind missing"))?;
        match kind {
            "key" => {
                closed(o, &["kind", "pk"], &["kind", "pk"])?;
                let pk = key_str(&o["pk"])?;
                Ok(ScriptPolicy::Key { pk })
            }
            "multisig" => {
                closed(o, &["kind", "m", "pks"], &["kind", "m", "pks"])?;
                Ok(ScriptPolicy::Multisig { m: small_uint(&o["m"], "m")?, pks: key_array(&o["pks"])? })
            }
            "branch" => {
                let template = o.get("template").and_then(Value::as_str).ok_or_else(|| LedgerError::script("branch template missing"))?;
                if template == "guardian_slot_pending" {
                    closed(o, &["kind", "template", "keys", "delay_blocks"], &["kind", "template", "keys", "delay_blocks"])?;
                } else {
                    closed(o, &["kind", "template", "keys"], &["kind", "template", "keys"])?;
                }
                let keys = o["keys"].as_object().ok_or_else(|| LedgerError::script("branch keys must be an object"))?;
                match template {
                    "either_of_2" | "both_of_2" => {
                        closed(keys, &["a", "b"], &["a", "b"])?;
                        let a = BranchKeySpec::from_json(&keys["a"])?;
                        let b = BranchKeySpec::from_json(&keys["b"])?;
                        Ok(if template == "either_of_2" { ScriptPolicy::EitherOf2 { a, b } } else { ScriptPolicy::BothOf2 { a, b } })
                    }
                    "arbiter_or_both" => {
                        closed(keys, &["a", "b", "arbiter"], &["a", "b", "arbiter"])?;
                        Ok(ScriptPolicy::ArbiterOrBoth {
                            a: key_str(&keys["a"])?,
                            b: key_str(&keys["b"])?,
                            arbiter: BranchKeySpec::from_json(&keys["arbiter"])?,
                        })
                    }
                    "single_use_1_of_2" => {
                        closed(keys, &["issuer", "grantee"], &["issuer", "grantee"])?;
                        Ok(ScriptPolicy::SingleUse1of2 { issuer: key_str(&keys["issuer"])?, grantee: key_str(&keys["grantee"])? })
                    }
                    "guardian_slot_pending" => {
                        closed(keys, &["disposer", "challenger", "guardian"], &["disposer", "challenger", "guardian"])?;
                        let d = o["delay_blocks"].as_u64().ok_or_else(|| LedgerError::script("delay_blocks must be an integer"))?;
                        if d > u32::MAX as u64 {
                            return Err(LedgerError::script("delay_blocks out of range"));
                        }
                        Ok(ScriptPolicy::GuardianSlotPending {
                            disposer: BranchKeySpec::from_json(&keys["disposer"])?,
                            challenger: BranchKeySpec::from_json(&keys["challenger"])?,
                            guardian: key_str(&keys["guardian"])?,
                            delay_blocks: d as u32,
                        })
                    }
                    other => Err(LedgerError::script(format!("unknown branch template {other:?}"))),
                }
            }
            other => Err(LedgerError::script(format!("unknown ScriptPolicy kind {other:?}"))),
        }
    }

    /// `WIRE_KEY` check then canonical/threshold/x-coordinate checks (`CHAIN_SCRIPT_UNSUPPORTED`).
    pub fn validate(&self) -> LedgerResult<()> {
        self.check_keys_on_curve()?;
        self.check_semantics()
    }

    /// Every compressed key in the policy is on secp256k1 (`WIRE_KEY` otherwise).
    pub fn check_keys_on_curve(&self) -> LedgerResult<()> {
        for k in self.all_keys() {
            k.check_on_curve()?;
        }
        Ok(())
    }

    /// Canonical ordering, threshold bounds, CSV bounds and pairwise-distinct x-coordinates
    /// (`CHAIN_SCRIPT_UNSUPPORTED`). Does not check curve membership.
    pub fn check_semantics(&self) -> LedgerResult<()> {
        match self {
            ScriptPolicy::Key { .. } => {}
            ScriptPolicy::Multisig { m, pks } => {
                let n = pks.len();
                if n == 0 || n > MULTISIG_MAX_KEYS || *m == 0 || *m as usize > n {
                    return Err(LedgerError::script(format!("multisig needs 1 <= m <= n <= 15 (m={m}, n={n})")));
                }
                strictly_ascending(pks, "multisig.pks")?;
            }
            ScriptPolicy::EitherOf2 { a, b } | ScriptPolicy::BothOf2 { a, b } => {
                a.check_semantics("a")?;
                b.check_semantics("b")?;
                canonical_pair(a, b)?;
            }
            ScriptPolicy::ArbiterOrBoth { a, b, arbiter } => {
                arbiter.check_semantics("arbiter")?;
                if a.to_hex() >= b.to_hex() {
                    return Err(LedgerError::script("arbiter_or_both requires a < b"));
                }
            }
            ScriptPolicy::SingleUse1of2 { .. } => {}
            ScriptPolicy::GuardianSlotPending { disposer, challenger, delay_blocks, .. } => {
                disposer.check_semantics("disposer")?;
                challenger.check_semantics("challenger")?;
                encode_csv_delay(*delay_blocks)?;
            }
        }
        let mut xs: Vec<[u8; 32]> = self.all_keys().iter().map(PubKey::x_only).collect();
        xs.sort_unstable();
        if xs.windows(2).any(|w| w[0] == w[1]) {
            return Err(LedgerError::script("keys within one ScriptPolicy must have pairwise distinct x-coordinates"));
        }
        Ok(())
    }

    /// Every compressed key in the policy (all roles, in template order).
    pub fn all_keys(&self) -> Vec<PubKey> {
        match self {
            ScriptPolicy::Key { pk } => vec![*pk],
            ScriptPolicy::Multisig { pks, .. } => pks.clone(),
            ScriptPolicy::EitherOf2 { a, b } | ScriptPolicy::BothOf2 { a, b } => {
                let mut v = a.keys();
                v.extend(b.keys());
                v
            }
            ScriptPolicy::ArbiterOrBoth { a, b, arbiter } => {
                let mut v = vec![*a, *b];
                v.extend(arbiter.keys());
                v
            }
            ScriptPolicy::SingleUse1of2 { issuer, grantee } => vec![*issuer, *grantee],
            ScriptPolicy::GuardianSlotPending { disposer, challenger, guardian, .. } => {
                let mut v = disposer.keys();
                v.extend(challenger.keys());
                v.push(*guardian);
                v
            }
        }
    }

    /// `kind` string.
    pub fn kind(&self) -> &'static str {
        match self {
            ScriptPolicy::Key { .. } => "key",
            ScriptPolicy::Multisig { .. } => "multisig",
            _ => "branch",
        }
    }

    /// `template` string for `branch` policies.
    pub fn template(&self) -> Option<&'static str> {
        Some(match self {
            ScriptPolicy::EitherOf2 { .. } => "either_of_2",
            ScriptPolicy::BothOf2 { .. } => "both_of_2",
            ScriptPolicy::ArbiterOrBoth { .. } => "arbiter_or_both",
            ScriptPolicy::SingleUse1of2 { .. } => "single_use_1_of_2",
            ScriptPolicy::GuardianSlotPending { .. } => "guardian_slot_pending",
            _ => return None,
        })
    }

    /// True iff allowed as `OwnerScriptPolicy` (name ownership / contract seal): not
    /// `single_use_1_of_2` and not `guardian_slot_pending` (SPEC-02 §3.1).
    pub fn is_owner_policy(&self) -> bool {
        !matches!(self, ScriptPolicy::SingleUse1of2 { .. } | ScriptPolicy::GuardianSlotPending { .. })
    }

    /// True iff in the Tier-2 SPV scope `kind ∈ {"key", "multisig"}` (PROFILE-artifact §3).
    pub fn is_tier2_supported(&self) -> bool {
        matches!(self, ScriptPolicy::Key { .. } | ScriptPolicy::Multisig { .. })
    }

    /// P2WSH `witnessScript` (`None` for `key`). Assumes a validated policy.
    pub fn witness_script(&self) -> Option<Vec<u8>> {
        let mut s = Vec::new();
        match self {
            ScriptPolicy::Key { .. } => return None,
            ScriptPolicy::Multisig { m, pks } => s = multisig_fragment(*m, pks, op::OP_CHECKMULTISIG),
            ScriptPolicy::EitherOf2 { a, b } => match (a, b) {
                (BranchKeySpec::Key(ka), BranchKeySpec::Key(kb)) => {
                    s = multisig_fragment(1, &[*ka, *kb], op::OP_CHECKMULTISIG);
                }
                _ => {
                    s.push(op::OP_IF);
                    s.extend(a.clause());
                    s.push(op::OP_ELSE);
                    s.extend(b.clause());
                    s.push(op::OP_ENDIF);
                }
            },
            ScriptPolicy::BothOf2 { a, b } => match (a, b) {
                (BranchKeySpec::Key(ka), BranchKeySpec::Key(kb)) => {
                    s = multisig_fragment(2, &[*ka, *kb], op::OP_CHECKMULTISIG);
                }
                _ => {
                    s.extend(a.clause_verify());
                    s.extend(b.clause());
                }
            },
            ScriptPolicy::ArbiterOrBoth { a, b, arbiter } => {
                s.push(op::OP_IF);
                s.extend(multisig_fragment(2, &[*a, *b], op::OP_CHECKMULTISIG));
                s.push(op::OP_ELSE);
                s.extend(arbiter.clause());
                s.push(op::OP_ENDIF);
            }
            ScriptPolicy::SingleUse1of2 { issuer, grantee } => {
                s.push(op::OP_IF);
                s.extend(BranchKeySpec::Key(*issuer).clause());
                s.push(op::OP_ELSE);
                s.extend(BranchKeySpec::Key(*grantee).clause());
                s.push(op::OP_ENDIF);
            }
            ScriptPolicy::GuardianSlotPending { disposer, challenger, guardian, delay_blocks } => {
                s.push(op::OP_IF);
                s.extend(disposer.clause());
                s.push(op::OP_ELSE);
                s.push(op::OP_IF);
                s.extend(challenger.clause());
                s.push(op::OP_ELSE);
                s.extend(encode_csv_delay(*delay_blocks).unwrap_or_default());
                s.push(op::OP_CHECKSEQUENCEVERIFY);
                s.push(op::OP_DROP);
                s.extend(BranchKeySpec::Key(*guardian).clause());
                s.push(op::OP_ENDIF);
                s.push(op::OP_ENDIF);
            }
        }
        Some(s)
    }

    /// Trailing native SegWit v0 `scriptPubKey` (`00 14 HASH160(pk)` or `00 20 SHA256(ws)`).
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            ScriptPolicy::Key { pk } => p2wpkh_script_pubkey(&hash160(&pk.0)),
            _ => p2wsh_script_pubkey(&sha256(&self.witness_script().unwrap_or_default())),
        }
    }

    /// Validate and compile (`WIRE_KEY` / `CHAIN_SCRIPT_UNSUPPORTED` on failure).
    pub fn compile(&self) -> LedgerResult<CompiledPolicy> {
        self.validate()?;
        Ok(CompiledPolicy { script_pubkey: self.script_pubkey(), witness_script: self.witness_script() })
    }

    /// Pre-spend verification (SPEC-02 §3.2 item 2): compiled trailing `scriptPubKey` must equal
    /// `trailing_spk` byte-for-byte (`CHAIN_SCRIPT_UNSUPPORTED` otherwise).
    pub fn check_matches_script_pubkey(&self, trailing_spk: &[u8]) -> LedgerResult<()> {
        let c = self.compile()?;
        if c.script_pubkey == trailing_spk {
            Ok(())
        } else {
            Err(LedgerError::script("compiled ScriptPolicy does not match on-chain trailing scriptPubKey"))
        }
    }

    /// JSON value with canonical member names (inverse of [`ScriptPolicy::parse_structure`]).
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("kind".into(), Value::String(self.kind().into()));
        let mut keys = Map::new();
        match self {
            ScriptPolicy::Key { pk } => {
                o.insert("pk".into(), Value::String(pk.to_hex()));
                return Value::Object(o);
            }
            ScriptPolicy::Multisig { m, pks } => {
                o.insert("m".into(), Value::from(*m as u64));
                o.insert("pks".into(), Value::Array(pks.iter().map(|k| Value::String(k.to_hex())).collect()));
                return Value::Object(o);
            }
            ScriptPolicy::EitherOf2 { a, b } | ScriptPolicy::BothOf2 { a, b } => {
                keys.insert("a".into(), a.to_json());
                keys.insert("b".into(), b.to_json());
            }
            ScriptPolicy::ArbiterOrBoth { a, b, arbiter } => {
                keys.insert("a".into(), Value::String(a.to_hex()));
                keys.insert("b".into(), Value::String(b.to_hex()));
                keys.insert("arbiter".into(), arbiter.to_json());
            }
            ScriptPolicy::SingleUse1of2 { issuer, grantee } => {
                keys.insert("issuer".into(), Value::String(issuer.to_hex()));
                keys.insert("grantee".into(), Value::String(grantee.to_hex()));
            }
            ScriptPolicy::GuardianSlotPending { disposer, challenger, guardian, delay_blocks } => {
                keys.insert("disposer".into(), disposer.to_json());
                keys.insert("challenger".into(), challenger.to_json());
                keys.insert("guardian".into(), Value::String(guardian.to_hex()));
                o.insert("delay_blocks".into(), Value::from(*delay_blocks as u64));
            }
        }
        o.insert("template".into(), Value::String(self.template().unwrap_or_default().into()));
        o.insert("keys".into(), Value::Object(keys));
        Value::Object(o)
    }

    /// Canonical JCS bytes (RFC 8785 member ordering; all members are ASCII) used for
    /// off-chain policy equality (SPEC-02 §3.1 "On-chain vs. off-chain policy identity").
    pub fn canonical_jcs(&self) -> Vec<u8> {
        let mut s = String::new();
        match self {
            ScriptPolicy::Key { pk } => {
                s.push_str("{\"kind\":\"key\",\"pk\":");
                push_jcs_str(&mut s, &pk.to_hex());
                s.push('}');
            }
            ScriptPolicy::Multisig { m, pks } => {
                s.push_str("{\"kind\":\"multisig\",\"m\":");
                s.push_str(&m.to_string());
                s.push_str(",\"pks\":");
                push_jcs_key_array(&mut s, pks);
                s.push('}');
            }
            _ => {
                s.push('{');
                if let ScriptPolicy::GuardianSlotPending { delay_blocks, .. } = self {
                    s.push_str("\"delay_blocks\":");
                    s.push_str(&delay_blocks.to_string());
                    s.push(',');
                }
                s.push_str("\"keys\":{");
                let mut entries: Vec<(&str, Vec<u8>)> = match self {
                    ScriptPolicy::EitherOf2 { a, b } | ScriptPolicy::BothOf2 { a, b } => {
                        vec![("a", a.canonical_jcs()), ("b", b.canonical_jcs())]
                    }
                    ScriptPolicy::ArbiterOrBoth { a, b, arbiter } => vec![
                        ("a", BranchKeySpec::Key(*a).canonical_jcs()),
                        ("arbiter", arbiter.canonical_jcs()),
                        ("b", BranchKeySpec::Key(*b).canonical_jcs()),
                    ],
                    ScriptPolicy::SingleUse1of2 { issuer, grantee } => vec![
                        ("grantee", BranchKeySpec::Key(*grantee).canonical_jcs()),
                        ("issuer", BranchKeySpec::Key(*issuer).canonical_jcs()),
                    ],
                    ScriptPolicy::GuardianSlotPending { disposer, challenger, guardian, .. } => vec![
                        ("challenger", challenger.canonical_jcs()),
                        ("disposer", disposer.canonical_jcs()),
                        ("guardian", BranchKeySpec::Key(*guardian).canonical_jcs()),
                    ],
                    _ => unreachable!(),
                };
                entries.sort_by(|x, y| x.0.cmp(y.0));
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    push_jcs_str(&mut s, k);
                    s.push(':');
                    s.push_str(std::str::from_utf8(v).expect("ascii"));
                }
                s.push_str("},\"kind\":\"branch\",\"template\":");
                push_jcs_str(&mut s, self.template().unwrap_or_default());
                s.push('}');
            }
        }
        s.into_bytes()
    }

    /// `ScriptPolicy` revealed by a P2WPKH spend (`{"kind":"key","pk"}`).
    pub fn from_p2wpkh_pubkey(pk: &[u8]) -> Option<ScriptPolicy> {
        PubKey::from_bytes(pk).map(|pk| ScriptPolicy::Key { pk })
    }

    /// Reverse-parse a bare `OP_m <pk_1..pk_n> OP_n OP_CHECKMULTISIG` witnessScript into a
    /// `multisig` policy (no canonical validation; call [`ScriptPolicy::validate`]).
    pub fn from_multisig_witness_script(ws: &[u8]) -> Option<ScriptPolicy> {
        let m = decode_op_n(*ws.first()?)?;
        let mut pos = 1;
        let mut pks = Vec::new();
        while pos < ws.len() && ws[pos] == 33 {
            let k = PubKey::from_bytes(ws.get(pos + 1..pos + 34)?)?;
            pks.push(k);
            pos += 34;
        }
        let n = decode_op_n(*ws.get(pos)?)?;
        if n as usize != pks.len() || ws.get(pos + 1) != Some(&op::OP_CHECKMULTISIG) || pos + 2 != ws.len() {
            return None;
        }
        Some(ScriptPolicy::Multisig { m, pks })
    }

    /// Recover the `key`/`multisig` policy that spent a native SegWit v0 output
    /// `trailing_spk` from its witness (P2WPKH pubkey or P2WSH multisig witnessScript), checking
    /// the revealed key/script hashes to the witness program.
    pub fn from_spend_witness(trailing_spk: &[u8], witness: &[Vec<u8>]) -> Option<ScriptPolicy> {
        if is_p2wpkh(trailing_spk) {
            let pk = witness.get(1).filter(|_| witness.len() == 2)?;
            if hash160(pk)[..] != trailing_spk[2..] {
                return None;
            }
            Self::from_p2wpkh_pubkey(pk)
        } else if is_p2wsh(trailing_spk) {
            let ws = witness.last()?;
            if sha256(ws)[..] != trailing_spk[2..] {
                return None;
            }
            Self::from_multisig_witness_script(ws)
        } else {
            None
        }
    }

    /// Match a witness stack against the normative layout for this policy (SPEC-02 §3.1 table):
    /// `wit[-1] == witnessScript` (P2WSH) or `wit[1] == pk` (P2WPKH), exact item counts, empty
    /// NULLDUMMY items, and branch selectors evaluated with `CastToBool`. Signature *validity*
    /// (DER, sighash byte, ECDSA) is not checked here. `None` if the witness does not fit.
    pub fn match_witness(&self, witness: &[Vec<u8>]) -> Option<WitnessMatch> {
        let w = witness;
        if let ScriptPolicy::Key { pk } = self {
            return (w.len() == 2 && w[1][..] == pk.0[..] && !w[0].is_empty())
                .then(|| WitnessMatch { path: SpendPath::Key, signature_indices: vec![0] });
        }
        let ws = self.witness_script()?;
        if w.last()? != &ws {
            return None;
        }
        let body = &w[..w.len() - 1];
        // `sigs_of(spec)` placed at body[start..start+len]; returns signature indices.
        fn sigs_of(spec: &BranchKeySpec, body: &[Vec<u8>], start: usize) -> Option<Vec<usize>> {
            match spec {
                BranchKeySpec::Key(_) => {
                    let s = body.get(start)?;
                    (!s.is_empty()).then(|| vec![start])
                }
                BranchKeySpec::Multi { m, .. } => multisig_items(body, start, *m as usize),
            }
        }
        fn multisig_items(body: &[Vec<u8>], start: usize, m: usize) -> Option<Vec<usize>> {
            if !body.get(start)?.is_empty() {
                return None; // NULLDUMMY
            }
            let idx: Vec<usize> = (start + 1..start + 1 + m).collect();
            for i in &idx {
                if body.get(*i)?.is_empty() {
                    return None;
                }
            }
            Some(idx)
        }
        let done = |path, sig: Option<Vec<usize>>| sig.map(|signature_indices| WitnessMatch { path, signature_indices });
        match self {
            ScriptPolicy::Key { .. } => None,
            ScriptPolicy::Multisig { m, .. } => {
                if body.len() != 1 + *m as usize {
                    return None;
                }
                done(SpendPath::Multisig, multisig_items(body, 0, *m as usize))
            }
            ScriptPolicy::EitherOf2 { a, b } => match (a, b) {
                (BranchKeySpec::Key(_), BranchKeySpec::Key(_)) => {
                    if body.len() != 2 {
                        return None;
                    }
                    done(SpendPath::EitherOf2Single, multisig_items(body, 0, 1))
                }
                _ => {
                    let (sel, rest) = body.split_last()?;
                    let (spec, path) = if cast_to_bool(sel) { (a, SpendPath::EitherA) } else { (b, SpendPath::EitherB) };
                    if rest.len() != spec.sigs_of_len() {
                        return None;
                    }
                    done(path, sigs_of(spec, rest, 0))
                }
            },
            ScriptPolicy::BothOf2 { a, b } => match (a, b) {
                (BranchKeySpec::Key(_), BranchKeySpec::Key(_)) => {
                    if body.len() != 3 {
                        return None;
                    }
                    done(SpendPath::Both, multisig_items(body, 0, 2))
                }
                _ => {
                    // [...sigs_of(b), ...sigs_of(a)]: clause_verify(a) consumes the top first.
                    if body.len() != b.sigs_of_len() + a.sigs_of_len() {
                        return None;
                    }
                    let mut idx = sigs_of(b, body, 0)?;
                    idx.extend(sigs_of(a, body, b.sigs_of_len())?);
                    done(SpendPath::Both, Some(idx))
                }
            },
            ScriptPolicy::ArbiterOrBoth { arbiter, .. } => {
                let (sel, rest) = body.split_last()?;
                if cast_to_bool(sel) {
                    if rest.len() != 3 {
                        return None;
                    }
                    done(SpendPath::ArbiterOrBothParties, multisig_items(rest, 0, 2))
                } else {
                    if rest.len() != arbiter.sigs_of_len() {
                        return None;
                    }
                    done(SpendPath::Arbiter, sigs_of(arbiter, rest, 0))
                }
            }
            ScriptPolicy::SingleUse1of2 { .. } => {
                if body.len() != 2 || body[0].is_empty() {
                    return None;
                }
                let path = if cast_to_bool(&body[1]) { SpendPath::Issuer } else { SpendPath::Grantee };
                done(path, Some(vec![0]))
            }
            ScriptPolicy::GuardianSlotPending { disposer, challenger, .. } => {
                let (sel1, rest) = body.split_last()?;
                if cast_to_bool(sel1) {
                    if rest.len() != disposer.sigs_of_len() {
                        return None;
                    }
                    return done(SpendPath::Disposer, sigs_of(disposer, rest, 0));
                }
                let (sel2, rest2) = rest.split_last()?;
                if cast_to_bool(sel2) {
                    if rest2.len() != challenger.sigs_of_len() {
                        return None;
                    }
                    done(SpendPath::Challenger, sigs_of(challenger, rest2, 0))
                } else {
                    // Exact 4-item witness [sig_guardian, "", "", witnessScript] (CastToBool false selectors).
                    if rest2.len() != 1 || rest2[0].is_empty() {
                        return None;
                    }
                    done(SpendPath::CsvGuardian, Some(vec![0]))
                }
            }
        }
    }
}

/// `OP_0 PUSH20 <hash>` (22 bytes).
pub fn p2wpkh_script_pubkey(pkh: &[u8; 20]) -> Vec<u8> {
    let mut v = vec![0x00, 0x14];
    v.extend_from_slice(pkh);
    v
}

/// `OP_0 PUSH32 <hash>` (34 bytes).
pub fn p2wsh_script_pubkey(wsh: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x00, 0x20];
    v.extend_from_slice(wsh);
    v
}

/// Exact 22-byte native P2WPKH `scriptPubKey`.
pub fn is_p2wpkh(spk: &[u8]) -> bool {
    spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14
}

/// Exact 34-byte native P2WSH `scriptPubKey`.
pub fn is_p2wsh(spk: &[u8]) -> bool {
    spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20
}

/// Native SegWit v0 (P2WPKH or P2WSH) trailing `scriptPubKey`.
pub fn is_native_segwit_v0(spk: &[u8]) -> bool {
    is_p2wpkh(spk) || is_p2wsh(spk)
}

fn multisig_fragment(m: u8, pks: &[PubKey], check: u8) -> Vec<u8> {
    let mut s = vec![op_n(m)];
    for k in pks {
        s.extend(push_data(&k.0));
    }
    s.push(op_n(pks.len() as u8));
    s.push(check);
    s
}

fn strictly_ascending(pks: &[PubKey], role: &str) -> LedgerResult<()> {
    if pks.windows(2).all(|w| w[0].0 < w[1].0) {
        Ok(())
    } else {
        Err(LedgerError::script(format!("{role}: keys must be strictly ascending")))
    }
}

fn canonical_pair(a: &BranchKeySpec, b: &BranchKeySpec) -> LedgerResult<()> {
    let ok = match (a, b) {
        (BranchKeySpec::Key(x), BranchKeySpec::Key(y)) => x.to_hex() < y.to_hex(),
        _ => a.canonical_jcs() < b.canonical_jcs(),
    };
    if ok {
        Ok(())
    } else {
        Err(LedgerError::script("unordered key pair requires a < b (hex or canonical JCS)"))
    }
}

fn closed(o: &Map<String, Value>, allowed: &[&str], required: &[&str]) -> LedgerResult<()> {
    for k in o.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(LedgerError::script(format!("unexpected ScriptPolicy member {k:?}")));
        }
    }
    for r in required {
        if !o.contains_key(*r) {
            return Err(LedgerError::script(format!("missing ScriptPolicy member {r:?}")));
        }
    }
    Ok(())
}

fn key_str(v: &Value) -> LedgerResult<PubKey> {
    PubKey::from_hex(v.as_str().ok_or_else(|| LedgerError::script("key must be a string"))?)
}

fn key_array(v: &Value) -> LedgerResult<Vec<PubKey>> {
    v.as_array()
        .ok_or_else(|| LedgerError::script("pks must be an array"))?
        .iter()
        .map(key_str)
        .collect()
}

fn small_uint(v: &Value, name: &str) -> LedgerResult<u8> {
    let n = v.as_u64().ok_or_else(|| LedgerError::script(format!("{name} must be a non-negative integer")))?;
    u8::try_from(n).map_err(|_| LedgerError::script(format!("{name} out of range")))
}

fn push_jcs_str(s: &mut String, v: &str) {
    // Only ASCII hex / identifiers reach this helper; no escaping needed beyond quotes.
    s.push('"');
    s.push_str(v);
    s.push('"');
}

fn push_jcs_key_array(s: &mut String, pks: &[PubKey]) {
    s.push('[');
    for (i, k) in pks.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        push_jcs_str(s, &k.to_hex());
    }
    s.push(']');
}

/// Lowercase hex of a compiled policy's `scriptPubKey` (convenience).
pub fn script_pubkey_hex(p: &ScriptPolicy) -> LedgerResult<String> {
    Ok(to_hex(&p.compile()?.script_pubkey))
}
