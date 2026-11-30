//! `SLNK` `OP_RETURN` framing (SPEC-02 §5.2, `registry/opreturn-actions.json`): action and
//! locator registry, strict outer-envelope + body decoding, criticality ranges, ignored sibling
//! magics, per-transaction scanning, frame encoding, and name-history forward-only evaluation.

use crate::error::{codes, LedgerError, LedgerResult};
use crate::hashes::to_hex;
use crate::script::op;
use sl_core::{Map, Value};

/// `SLNK` magic.
pub const SLNK_MAGIC: [u8; 4] = *b"SLNK";
/// Reserved sibling magic `SLSC` that SLNK parsers MUST ignore.
pub const SLSC_MAGIC: [u8; 4] = *b"SLSC";
/// Ignored sibling prefixes (`registry/opreturn-actions.json#reserved_sibling_prefixes`).
pub const IGNORED_SIBLING_MAGICS: [[u8; 4]; 1] = [SLSC_MAGIC];
/// Maximum standard relay `OP_RETURN` script size.
pub const MAX_RELAY_SCRIPT_BYTES: usize = 83;
/// Minimum framed script size (`6a 05 SLNK <action> <len> <1B payload>`).
pub const MIN_FRAME_SCRIPT_BYTES: usize = 9;
/// Frame payload version byte.
pub const FRAME_VERSION: u8 = 0x01;
/// Reserved action byte (always `CHAIN_FRAME_INVALID`).
pub const ACTION_RESERVED: u8 = 0x06;
/// `KEY_COMPROMISE_BREAK` (custom 42-byte payload).
pub const ACTION_KEY_COMPROMISE_BREAK: u8 = 0x0b;

/// Locator types (`registry/opreturn-actions.json#locator_types`): `(code, name, pointer_bytes)`.
pub const LOCATOR_TYPES: [(u8, &str, usize); 6] = [
    (0x00, "none", 0),
    (0x01, "content_sha256", 32),
    (0x02, "bt_v2", 32),
    (0x03, "ipfs_cidv1_dag_pb", 32),
    (0x04, "bt_v2_private", 32),
    (0x05, "nostr_event_id", 32),
];

/// One registered action (`registry/opreturn-actions.json#actions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionInfo {
    /// Action byte.
    pub code: u8,
    /// Registry name.
    pub name: &'static str,
    /// `allowed_locators`.
    pub allowed_locators: &'static [u8],
}

const STD_LOC: &[u8] = &[0x00, 0x01, 0x03, 0x04, 0x05];

/// Registered action table (mirrors `registry/opreturn-actions.json`; cross-checked by tests).
pub const ACTIONS: [ActionInfo; 20] = [
    ActionInfo {
        code: 0x01,
        name: "GRANT_ISSUANCE",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x02,
        name: "BATCH_ANCHOR",
        allowed_locators: &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
    },
    ActionInfo {
        code: 0x03,
        name: "GRANT_VIOLATION_TERMINATION",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x04,
        name: "NOTARY_ACT",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x05,
        name: "NOTARY_WITHDRAWAL_FOR_CAUSE",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x06,
        name: "RESERVED",
        allowed_locators: &[],
    },
    ActionInfo {
        code: 0x07,
        name: "CONTRACT_ANCHOR",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x08,
        name: "CONTRACT_TERMINATION",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x09,
        name: "CREDENTIAL_OR_ORIGIN_ANCHOR",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x0a,
        name: "CREDENTIAL_WITHDRAWAL_FOR_CAUSE",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x0b,
        name: "KEY_COMPROMISE_BREAK",
        allowed_locators: &[0x00],
    },
    ActionInfo {
        code: 0x0c,
        name: "NAME_BINDING",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x0d,
        name: "GUARDIAN_APPOINTMENT",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x0e,
        name: "GUARDIAN_ACTIVATION",
        allowed_locators: &[0x00],
    },
    ActionInfo {
        code: 0x0f,
        name: "GUARDIAN_ROSTER_TRANSITION",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x10,
        name: "RECOVERY_CANCEL",
        allowed_locators: &[0x00],
    },
    ActionInfo {
        code: 0x11,
        name: "SINGLE_USE_CONSUMPTION",
        allowed_locators: &[0x00],
    },
    ActionInfo {
        code: 0x12,
        name: "GUARDIAN_INITIAL_ACTIVATION",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x13,
        name: "VOLUNTARY_REBIND",
        allowed_locators: STD_LOC,
    },
    ActionInfo {
        code: 0x14,
        name: "LOG_CHECKPOINT",
        allowed_locators: STD_LOC,
    },
];

/// Registry entry for an action byte.
pub fn action_info(code: u8) -> Option<&'static ActionInfo> {
    ACTIONS.iter().find(|a| a.code == code)
}

/// Pointer length of a registered locator type.
pub fn locator_pointer_len(loc_type: u8) -> Option<usize> {
    LOCATOR_TYPES.iter().find(|l| l.0 == loc_type).map(|l| l.2)
}

/// Action-byte range classification (SPEC-02 §5.2 items 2–5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Known v1.0 action (`0x01..=0x05`, `0x07..=0x14`): strict body decode.
    Known,
    /// Reserved `0x06`: `CHAIN_FRAME_INVALID`.
    Reserved,
    /// Critical forward-only reserved range `0x15..=0x1f`.
    CriticalForwardOnly,
    /// Advisory ignorable range `0x20..=0x2f`.
    AdvisoryIgnorable,
    /// Any other byte: `CHAIN_FRAME_INVALID`.
    Unknown,
}

/// Classify an action byte.
pub fn action_class(action: u8) -> ActionClass {
    match action {
        0x06 => ActionClass::Reserved,
        0x01..=0x14 => ActionClass::Known,
        0x15..=0x1f => ActionClass::CriticalForwardOnly,
        0x20..=0x2f => ActionClass::AdvisoryIgnorable,
        _ => ActionClass::Unknown,
    }
}

/// A decoded, well-formed `SLNK` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlnkFrame {
    /// Known action with the standard payload `version || commitment || loc_type || pointer?`.
    Standard {
        /// Action byte.
        action: u8,
        /// 32-byte commitment.
        commitment: [u8; 32],
        /// Locator type.
        loc_type: u8,
        /// 32-byte pointer (iff `loc_type != 0x00`).
        pointer: Option<[u8; 32]>,
    },
    /// `0x0b KEY_COMPROMISE_BREAK`: `version || typed_digest || h_c_le64 || 0x00`.
    CompromiseBreak {
        /// `typed_digest(seallink-credential-break/1)`.
        typed_digest: [u8; 32],
        /// Compromise height `h_c`.
        h_c: u64,
    },
    /// Critical forward-only reserved action (`0x15..=0x1f`); payload internals not parsed.
    ForwardOnly {
        /// Action byte.
        action: u8,
        /// Opaque payload.
        payload: Vec<u8>,
    },
    /// Advisory ignorable action (`0x20..=0x2f`) with standard v1 framing.
    Advisory {
        /// Action byte.
        action: u8,
        /// 32-byte commitment.
        commitment: [u8; 32],
        /// Locator type.
        loc_type: u8,
        /// Pointer (iff `loc_type != 0x00`).
        pointer: Option<[u8; 32]>,
    },
}

impl SlnkFrame {
    /// Action byte.
    pub fn action(&self) -> u8 {
        match self {
            SlnkFrame::Standard { action, .. }
            | SlnkFrame::ForwardOnly { action, .. }
            | SlnkFrame::Advisory { action, .. } => *action,
            SlnkFrame::CompromiseBreak { .. } => ACTION_KEY_COMPROMISE_BREAK,
        }
    }

    /// Commitment (`typed_digest` for `0x0b`; `None` for forward-only frames).
    pub fn commitment(&self) -> Option<[u8; 32]> {
        match self {
            SlnkFrame::Standard { commitment, .. } | SlnkFrame::Advisory { commitment, .. } => {
                Some(*commitment)
            }
            SlnkFrame::CompromiseBreak { typed_digest, .. } => Some(*typed_digest),
            SlnkFrame::ForwardOnly { .. } => None,
        }
    }

    /// Locator type (`None` for forward-only frames).
    pub fn loc_type(&self) -> Option<u8> {
        match self {
            SlnkFrame::Standard { loc_type, .. } | SlnkFrame::Advisory { loc_type, .. } => {
                Some(*loc_type)
            }
            SlnkFrame::CompromiseBreak { .. } => Some(0x00),
            SlnkFrame::ForwardOnly { .. } => None,
        }
    }

    /// Contextual check for a frame confirmed at `confirmed_height`: `0x0b` requires
    /// `h_c <= confirmed_height` (`CHAIN_FRAME_INVALID`).
    pub fn check_confirmed_height(&self, confirmed_height: u64) -> LedgerResult<()> {
        if let SlnkFrame::CompromiseBreak { h_c, .. } = self {
            if *h_c > confirmed_height {
                return Err(LedgerError::frame(format!(
                    "0x0b h_c {h_c} > confirmed height {confirmed_height}"
                )));
            }
        }
        Ok(())
    }

    /// Encode this frame as an `OP_RETURN` script (validating registry rules).
    pub fn encode(&self) -> LedgerResult<Vec<u8>> {
        let (action, payload) = match self {
            SlnkFrame::Standard {
                action,
                commitment,
                loc_type,
                pointer,
            } => {
                if action_class(*action) != ActionClass::Known
                    || *action == ACTION_KEY_COMPROMISE_BREAK
                {
                    return Err(LedgerError::frame("not a standard known action"));
                }
                let info = action_info(*action)
                    .ok_or_else(|| LedgerError::frame("unregistered action"))?;
                if !info.allowed_locators.contains(loc_type) {
                    return Err(LedgerError::frame("locator type not allowed for action"));
                }
                (
                    *action,
                    standard_payload(commitment, *loc_type, pointer.as_ref())?,
                )
            }
            SlnkFrame::Advisory {
                action,
                commitment,
                loc_type,
                pointer,
            } => {
                if action_class(*action) != ActionClass::AdvisoryIgnorable {
                    return Err(LedgerError::frame("not an advisory action"));
                }
                (
                    *action,
                    standard_payload(commitment, *loc_type, pointer.as_ref())?,
                )
            }
            SlnkFrame::CompromiseBreak { typed_digest, h_c } => {
                let mut p = vec![FRAME_VERSION];
                p.extend_from_slice(typed_digest);
                p.extend_from_slice(&h_c.to_le_bytes());
                p.push(0x00);
                (ACTION_KEY_COMPROMISE_BREAK, p)
            }
            SlnkFrame::ForwardOnly { action, payload } => {
                if action_class(*action) != ActionClass::CriticalForwardOnly {
                    return Err(LedgerError::frame("not a forward-only action"));
                }
                (*action, payload.clone())
            }
        };
        encode_frame_raw(action, &payload)
    }

    /// Decoded JSON view as used by `vectors/ledger-scripts-and-opreturn.json`
    /// (`action`/`loc_type` as `"0xNN"`, hex `commitment`/`pointer`, `version`, `h_c`,
    /// `critical_scope`, `advisory`).
    pub fn to_decoded_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("action", Value::String(format!("0x{:02x}", self.action())));
        match self {
            SlnkFrame::Standard {
                commitment,
                loc_type,
                pointer,
                ..
            }
            | SlnkFrame::Advisory {
                commitment,
                loc_type,
                pointer,
                ..
            } => {
                o.insert("version", Value::from(1u64));
                o.insert("commitment", Value::String(to_hex(commitment)));
                o.insert("loc_type", Value::String(format!("0x{loc_type:02x}")));
                if let Some(p) = pointer {
                    o.insert("pointer", Value::String(to_hex(p)));
                }
                if matches!(self, SlnkFrame::Advisory { .. }) {
                    o.insert("advisory", Value::Bool(true));
                }
            }
            SlnkFrame::CompromiseBreak { typed_digest, h_c } => {
                o.insert("version", Value::from(1u64));
                o.insert("commitment", Value::String(to_hex(typed_digest)));
                o.insert("loc_type", Value::String("0x00".into()));
                o.insert("h_c", Value::from(*h_c));
            }
            SlnkFrame::ForwardOnly { .. } => {
                o.insert("critical_scope", Value::String("forward_only".into()));
            }
        }
        Value::Object(o)
    }
}

fn standard_payload(
    commitment: &[u8; 32],
    loc_type: u8,
    pointer: Option<&[u8; 32]>,
) -> LedgerResult<Vec<u8>> {
    let plen = locator_pointer_len(loc_type)
        .ok_or_else(|| LedgerError::frame("unregistered locator type"))?;
    let mut p = vec![FRAME_VERSION];
    p.extend_from_slice(commitment);
    p.push(loc_type);
    match (plen, pointer) {
        (0, None) => {}
        (32, Some(ptr)) => p.extend_from_slice(ptr),
        _ => {
            return Err(LedgerError::frame(
                "pointer presence does not match locator type",
            ))
        }
    }
    Ok(p)
}

/// Encode `6a 05 "SLNK" <action> <N> <payload>` (requires `1 <= N <= 75`).
pub fn encode_frame_raw(action: u8, payload: &[u8]) -> LedgerResult<Vec<u8>> {
    if payload.is_empty() || payload.len() > 0x4b {
        return Err(LedgerError::frame("payload length must be 1..=75"));
    }
    let mut s = vec![op::OP_RETURN, 0x05];
    s.extend_from_slice(&SLNK_MAGIC);
    s.push(action);
    s.push(payload.len() as u8);
    s.extend_from_slice(payload);
    Ok(s)
}

/// Build a standard known-action frame script (convenience over [`SlnkFrame::encode`]).
pub fn encode_standard_frame(
    action: u8,
    commitment: &[u8; 32],
    loc_type: u8,
    pointer: Option<&[u8; 32]>,
) -> LedgerResult<Vec<u8>> {
    SlnkFrame::Standard {
        action,
        commitment: *commitment,
        loc_type,
        pointer: pointer.copied(),
    }
    .encode()
}

/// Which magic the first push of an `OP_RETURN` script carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpReturnMagic {
    /// `SLNK` (counts as an SLNK output, even if malformed).
    Slnk,
    /// Ignored sibling magic (`SLSC`).
    IgnoredSibling([u8; 4]),
    /// Not an SLNK/SLSC output (foreign `OP_RETURN` or not an `OP_RETURN`).
    Foreign,
}

/// Detect the magic of an `OP_RETURN` output: the first push after `OP_RETURN` (any push
/// opcode, possibly truncated) whose data starts with the 4 magic bytes.
// SPEC-GAP SL-LEDGER-G6: what counts as "an SLNK OP_RETURN output" for malformed pushes.
pub fn opreturn_magic(script: &[u8]) -> OpReturnMagic {
    if script.first() != Some(&op::OP_RETURN) || script.len() < 2 {
        return OpReturnMagic::Foreign;
    }
    let data_off = match script[1] {
        0x01..=0x4b => 2,
        op::OP_PUSHDATA1 => 3,
        op::OP_PUSHDATA2 => 4,
        op::OP_PUSHDATA4 => 6,
        _ => return OpReturnMagic::Foreign,
    };
    let Some(m) = script.get(data_off..data_off + 4) else {
        return OpReturnMagic::Foreign;
    };
    if m == SLNK_MAGIC {
        OpReturnMagic::Slnk
    } else if let Some(sib) = IGNORED_SIBLING_MAGICS.iter().find(|s| m == &s[..]) {
        OpReturnMagic::IgnoredSibling(*sib)
    } else {
        OpReturnMagic::Foreign
    }
}

/// Result of decoding one `OP_RETURN` script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpReturnDecode {
    /// A well-formed `SLNK` frame.
    Slnk(SlnkFrame),
    /// Ignored: sibling magic (`SLSC`) or foreign data carrier.
    Ignored(OpReturnMagic),
}

/// Decode one `OP_RETURN` script (SPEC-02 §5.2, outer envelope first, then action range, then
/// strict body). Refuses `CHAIN_FRAME_INVALID` for non-`OP_RETURN` scripts and for any malformed
/// `SLNK` frame; `SLSC`/foreign `OP_RETURN`s decode to [`OpReturnDecode::Ignored`].
/// Context checks (`0x0b` `h_c`) need [`SlnkFrame::check_confirmed_height`].
// SPEC-GAP SL-LEDGER-G6: non-OP_RETURN input refuses; foreign OP_RETURN magics are ignored.
pub fn decode_opreturn(script: &[u8]) -> LedgerResult<OpReturnDecode> {
    if script.first() != Some(&op::OP_RETURN) {
        return Err(LedgerError::frame("not an OP_RETURN script"));
    }
    match opreturn_magic(script) {
        OpReturnMagic::Slnk => decode_slnk_frame(script).map(OpReturnDecode::Slnk),
        other => Ok(OpReturnDecode::Ignored(other)),
    }
}

/// Strictly decode a script that must be an `SLNK` frame (`CHAIN_FRAME_INVALID` otherwise).
pub fn decode_slnk_frame(script: &[u8]) -> LedgerResult<SlnkFrame> {
    // 1. Outer envelope (always first).
    if script.len() < MIN_FRAME_SCRIPT_BYTES || script.len() > MAX_RELAY_SCRIPT_BYTES {
        return Err(LedgerError::frame(format!(
            "SLNK script length {} outside 9..=83",
            script.len()
        )));
    }
    if script[0] != op::OP_RETURN || script[1] != 0x05 || script[2..6] != SLNK_MAGIC {
        return Err(LedgerError::frame(
            "SLNK frame must start with 6a 05 534c4e4b",
        ));
    }
    let action = script[6];
    let n = script[7];
    if !(0x01..=0x4b).contains(&n) {
        return Err(LedgerError::frame(
            "SLNK payload must use one direct length prefix 0x01..0x4b",
        ));
    }
    if script.len() != 8 + n as usize {
        return Err(LedgerError::frame(
            "SLNK payload push must reach end-of-script exactly",
        ));
    }
    let payload = &script[8..];
    // 2..5. Action-range classification and strict body decode.
    match action_class(action) {
        ActionClass::Reserved => Err(LedgerError::frame("reserved action 0x06")),
        ActionClass::Unknown => Err(LedgerError::frame(format!("unknown action 0x{action:02x}"))),
        ActionClass::CriticalForwardOnly => Ok(SlnkFrame::ForwardOnly {
            action,
            payload: payload.to_vec(),
        }),
        ActionClass::AdvisoryIgnorable => {
            // SPEC-GAP SL-LEDGER-G5: "standard 42B/74B SLNK v1 framing" for advisory frames.
            let (commitment, loc_type, pointer) = decode_standard_body(payload, None)?;
            Ok(SlnkFrame::Advisory {
                action,
                commitment,
                loc_type,
                pointer,
            })
        }
        ActionClass::Known if action == ACTION_KEY_COMPROMISE_BREAK => {
            if payload.len() != 42 {
                return Err(LedgerError::frame("0x0b payload must be exactly 42 bytes"));
            }
            if payload[0] != FRAME_VERSION {
                return Err(LedgerError::frame("frame version must be 0x01"));
            }
            if payload[41] != 0x00 {
                return Err(LedgerError::frame("0x0b loc_type must be 0x00"));
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(&payload[1..33]);
            let mut h = [0u8; 8];
            h.copy_from_slice(&payload[33..41]);
            Ok(SlnkFrame::CompromiseBreak {
                typed_digest: d,
                h_c: u64::from_le_bytes(h),
            })
        }
        ActionClass::Known => {
            let info =
                action_info(action).ok_or_else(|| LedgerError::frame("unregistered action"))?;
            let (commitment, loc_type, pointer) =
                decode_standard_body(payload, Some(info.allowed_locators))?;
            Ok(SlnkFrame::Standard {
                action,
                commitment,
                loc_type,
                pointer,
            })
        }
    }
}

fn decode_standard_body(
    payload: &[u8],
    allowed: Option<&[u8]>,
) -> LedgerResult<([u8; 32], u8, Option<[u8; 32]>)> {
    if payload.len() != 34 && payload.len() != 66 {
        return Err(LedgerError::frame(
            "standard payload must be 34 or 66 bytes",
        ));
    }
    if payload[0] != FRAME_VERSION {
        return Err(LedgerError::frame("frame version must be 0x01"));
    }
    let loc_type = payload[33];
    let plen = locator_pointer_len(loc_type)
        .ok_or_else(|| LedgerError::frame(format!("unregistered loc_type 0x{loc_type:02x}")))?;
    if payload.len() != 34 + plen {
        return Err(LedgerError::frame("payload length does not match loc_type"));
    }
    if let Some(allowed) = allowed {
        if !allowed.contains(&loc_type) {
            return Err(LedgerError::frame(format!(
                "loc_type 0x{loc_type:02x} not allowed for this action"
            )));
        }
    }
    let mut c = [0u8; 32];
    c.copy_from_slice(&payload[1..33]);
    let pointer = (plen == 32).then(|| {
        let mut p = [0u8; 32];
        p.copy_from_slice(&payload[34..66]);
        p
    });
    Ok((c, loc_type, pointer))
}

/// One transaction output as seen by the frame scanner.
#[derive(Debug, Clone, Copy)]
pub struct OutputRef<'a> {
    /// Output index.
    pub vout: u32,
    /// `scriptPubKey`.
    pub script_pubkey: &'a [u8],
    /// Output value in base units (`None` if the adapter did not report it; fails closed for SLNK outputs).
    pub value_sat: Option<u64>,
}

/// The single `SLNK` frame of a transaction, with its output index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedFrame {
    /// Output index of the `OP_RETURN`.
    pub vout: u32,
    /// Decoded frame.
    pub frame: SlnkFrame,
}

/// Scan a transaction's outputs (SPEC-02 §5.2 item 1): ignore non-SLNK outputs (including
/// `SLSC`), refuse `CHAIN_FRAME_INVALID` on more than one SLNK output, on a non-zero or
/// unreported value, or on any malformed frame. `Ok(None)` when the tx carries no SLNK frame.
// SPEC-GAP SL-LEDGER-G6: an unreported value fails closed.
pub fn scan_slnk_outputs(outputs: &[OutputRef<'_>]) -> LedgerResult<Option<LocatedFrame>> {
    let mut found: Option<&OutputRef<'_>> = None;
    for o in outputs {
        if opreturn_magic(o.script_pubkey) == OpReturnMagic::Slnk {
            if found.is_some() {
                return Err(LedgerError::frame("more than one SLNK OP_RETURN output"));
            }
            found = Some(o);
        }
    }
    let Some(o) = found else { return Ok(None) };
    if o.value_sat != Some(0) {
        return Err(LedgerError::frame(
            "SLNK OP_RETURN output must have value_sat == 0",
        ));
    }
    let frame = decode_slnk_frame(o.script_pubkey)?;
    Ok(Some(LocatedFrame {
        vout: o.vout,
        frame,
    }))
}

/// [`scan_slnk_outputs`] requiring exactly one frame (`CHAIN_FRAME_INVALID` if missing).
pub fn require_single_slnk_frame(outputs: &[OutputRef<'_>]) -> LedgerResult<LocatedFrame> {
    scan_slnk_outputs(outputs)?.ok_or_else(|| LedgerError::frame("missing SLNK OP_RETURN output"))
}

/// Forward-only rule: a fact/frame confirmed at `frame_height` is in effect for live evaluation
/// (`at_height == None`) or historical evaluation at `at_height >= frame_height`.
pub fn forward_only_in_effect(frame_height: u64, at_height: Option<u64>) -> bool {
    match at_height {
        None => true,
        Some(a) => a >= frame_height,
    }
}

/// Name-history `SLNK` evaluation for one confirmed entry (SPEC-02 §5.2 criticality &
/// precedence): frames in a non-owner-authored / non-`SIGHASH_ALL` update are inert (`Ok(None)`);
/// otherwise outer + body + `0x0b` height checks run first and violations refuse
/// `CHAIN_FRAME_INVALID` when [`forward_only_in_effect`]; `0x15..=0x1f` refuses
/// `ORIGIN_STATUS_INCOMPLETE` when in effect; advisory frames are ignored. Known frames are
/// returned for the caller's semantic handling (`0x0b`, `0x10`, `0x13`, ...), regardless of
/// `at_height`.
pub fn evaluate_name_history_slnk(
    outputs: &[OutputRef<'_>],
    confirmed_height: u64,
    at_height: Option<u64>,
    owner_authored_sighash_all: bool,
) -> LedgerResult<Option<LocatedFrame>> {
    if !owner_authored_sighash_all {
        return Ok(None);
    }
    let in_effect = forward_only_in_effect(confirmed_height, at_height);
    let located = match scan_slnk_outputs(outputs).and_then(|f| {
        if let Some(lf) = &f {
            lf.frame.check_confirmed_height(confirmed_height)?;
        }
        Ok(f)
    }) {
        Ok(Some(lf)) => lf,
        Ok(None) => return Ok(None),
        Err(e) => return if in_effect { Err(e) } else { Ok(None) },
    };
    match &located.frame {
        SlnkFrame::ForwardOnly { action, .. } => {
            if in_effect {
                Err(LedgerError::new(
                    codes::ORIGIN_STATUS_INCOMPLETE,
                    format!("critical forward-only SLNK action 0x{action:02x} in effect"),
                ))
            } else {
                Ok(None)
            }
        }
        SlnkFrame::Advisory { .. } => Ok(None),
        _ => Ok(Some(located)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::from_hex;

    #[test]
    fn classes() {
        assert_eq!(action_class(0x00), ActionClass::Unknown);
        assert_eq!(action_class(0x06), ActionClass::Reserved);
        assert_eq!(action_class(0x14), ActionClass::Known);
        assert_eq!(action_class(0x15), ActionClass::CriticalForwardOnly);
        assert_eq!(action_class(0x1f), ActionClass::CriticalForwardOnly);
        assert_eq!(action_class(0x20), ActionClass::AdvisoryIgnorable);
        assert_eq!(action_class(0x2f), ActionClass::AdvisoryIgnorable);
        assert_eq!(action_class(0x30), ActionClass::Unknown);
    }

    #[test]
    fn scan_rules() {
        let f = encode_standard_frame(0x01, &[7; 32], 0, None).unwrap();
        let slsc = from_hex(
            "6a05534c5343012027b91e7633a8bf29bf0a9bf181cd3fbed0028e092f26861f3a4bcc22bd010ffe",
        )
        .unwrap();
        let p2wpkh = [0u8; 22];
        let outs = [
            OutputRef {
                vout: 0,
                script_pubkey: &f,
                value_sat: Some(0),
            },
            OutputRef {
                vout: 1,
                script_pubkey: &slsc,
                value_sat: Some(0),
            },
            OutputRef {
                vout: 2,
                script_pubkey: &p2wpkh,
                value_sat: Some(1000),
            },
        ];
        assert_eq!(scan_slnk_outputs(&outs).unwrap().unwrap().vout, 0);
        let dup = [outs[0], OutputRef { vout: 3, ..outs[0] }];
        assert_eq!(
            scan_slnk_outputs(&dup).unwrap_err().code,
            "CHAIN_FRAME_INVALID"
        );
        let nonzero = [OutputRef {
            value_sat: Some(1),
            ..outs[0]
        }];
        assert!(scan_slnk_outputs(&nonzero).is_err());
        let unknown_value = [OutputRef {
            value_sat: None,
            ..outs[0]
        }];
        assert!(scan_slnk_outputs(&unknown_value).is_err());
        assert!(scan_slnk_outputs(&outs[1..]).unwrap().is_none());
        assert!(require_single_slnk_frame(&outs[1..]).is_err());
    }

    #[test]
    fn compromise_break_height() {
        let s = SlnkFrame::CompromiseBreak {
            typed_digest: [1; 32],
            h_c: 750050,
        }
        .encode()
        .unwrap();
        assert_eq!(s.len(), 50);
        let f = decode_slnk_frame(&s).unwrap();
        assert!(f.check_confirmed_height(750050).is_ok());
        assert_eq!(
            f.check_confirmed_height(750049).unwrap_err().code,
            "CHAIN_FRAME_INVALID"
        );
    }

    #[test]
    fn name_history_forward_only() {
        let bad = encode_frame_raw(0x06, &[1u8; 34]).unwrap();
        let fut = encode_frame_raw(0x15, &[9u8; 3]).unwrap();
        fn ob(s: &[u8]) -> Vec<OutputRef<'_>> {
            vec![OutputRef {
                vout: 1,
                script_pubkey: s,
                value_sat: Some(0),
            }]
        }
        // inert when not owner-authored
        assert!(evaluate_name_history_slnk(&ob(&bad), 100, None, false)
            .unwrap()
            .is_none());
        assert_eq!(
            evaluate_name_history_slnk(&ob(&bad), 100, None, true)
                .unwrap_err()
                .code,
            "CHAIN_FRAME_INVALID"
        );
        assert_eq!(
            evaluate_name_history_slnk(&ob(&bad), 100, Some(100), true)
                .unwrap_err()
                .code,
            "CHAIN_FRAME_INVALID"
        );
        assert!(evaluate_name_history_slnk(&ob(&bad), 100, Some(99), true)
            .unwrap()
            .is_none());
        assert_eq!(
            evaluate_name_history_slnk(&ob(&fut), 100, None, true)
                .unwrap_err()
                .code,
            "ORIGIN_STATUS_INCOMPLETE"
        );
        assert!(evaluate_name_history_slnk(&ob(&fut), 100, Some(99), true)
            .unwrap()
            .is_none());
        let brk = SlnkFrame::CompromiseBreak {
            typed_digest: [1; 32],
            h_c: 101,
        }
        .encode()
        .unwrap();
        assert_eq!(
            evaluate_name_history_slnk(&ob(&brk), 100, None, true)
                .unwrap_err()
                .code,
            "CHAIN_FRAME_INVALID"
        );
        let brk = SlnkFrame::CompromiseBreak {
            typed_digest: [1; 32],
            h_c: 100,
        }
        .encode()
        .unwrap();
        assert!(evaluate_name_history_slnk(&ob(&brk), 100, None, true)
            .unwrap()
            .is_some());
    }

    #[test]
    fn magic_detection() {
        assert_eq!(
            opreturn_magic(&from_hex("6a4c05534c4e4b01").unwrap()),
            OpReturnMagic::Slnk
        );
        assert_eq!(
            opreturn_magic(&from_hex("6a04534c4e4b").unwrap()),
            OpReturnMagic::Slnk
        );
        assert_eq!(
            opreturn_magic(&from_hex("6a05534c4e4c01").unwrap()),
            OpReturnMagic::Foreign
        );
        assert_eq!(
            opreturn_magic(&from_hex("6a").unwrap()),
            OpReturnMagic::Foreign
        );
        assert!(decode_slnk_frame(&from_hex("6a04534c4e4b").unwrap()).is_err());
        assert!(matches!(
            decode_opreturn(&from_hex("6a0401020304").unwrap()).unwrap(),
            OpReturnDecode::Ignored(OpReturnMagic::Foreign)
        ));
        assert!(decode_opreturn(&[0x00, 0x14]).is_err());
    }
}
