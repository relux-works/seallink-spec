//! Signature algorithm identifiers (`registry/crypto-algorithms.json`) and the `presence` order.

use crate::code::{CResult, Code};
use crate::keys::KeyKind;

/// An off-chain SealLink signature algorithm (SPEC-01 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// `bip340` (default; omitted from policies).
    Bip340,
    /// `p256` raw low-S ECDSA over the pre-hashed digest.
    P256,
    /// `ed25519` strict cofactorless PureEdDSA over the digest.
    Ed25519,
    /// `ssh-ed25519` OpenSSH `SSHSIG` wrapper.
    SshEd25519,
    /// `fido2-es256` (optional module `webauthn-fido2`).
    Fido2Es256,
    /// `fido2-eddsa` (optional module `webauthn-fido2`).
    Fido2Eddsa,
}

impl Alg {
    /// All six signature algorithms.
    pub const ALL: [Alg; 6] = [Alg::Bip340, Alg::P256, Alg::Ed25519, Alg::SshEd25519, Alg::Fido2Es256, Alg::Fido2Eddsa];

    /// Registry id of this algorithm (e.g. `"ssh-ed25519"`).
    pub fn name(&self) -> &'static str {
        match self {
            Alg::Bip340 => "bip340",
            Alg::P256 => "p256",
            Alg::Ed25519 => "ed25519",
            Alg::SshEd25519 => "ssh-ed25519",
            Alg::Fido2Es256 => "fido2-es256",
            Alg::Fido2Eddsa => "fido2-eddsa",
        }
    }

    /// Parse an explicit algorithm name such as `auth_alg` (accepts `"bip340"`).
    pub fn from_name(name: &str) -> Option<Alg> {
        Alg::ALL.iter().copied().find(|a| a.name() == name)
    }

    /// Effective algorithm of a policy/key-spec `alg` member: omitted = `bip340`; an explicit
    /// `"bip340"` or an unknown name is `WIRE_MEMBER` (single canonical encoding, SPEC-01 §4.2 rule 2).
    pub fn from_policy_alg(alg: Option<&str>) -> CResult<Alg> {
        match alg {
            None => Ok(Alg::Bip340),
            Some("bip340") => Err(Code::WireMember),
            Some(n) => Alg::from_name(n).ok_or(Code::WireMember),
        }
    }

    /// The `alg` member value this algorithm takes in a policy (`None` for `bip340`).
    pub fn policy_alg(&self) -> Option<&'static str> {
        match self {
            Alg::Bip340 => None,
            a => Some(a.name()),
        }
    }

    /// True for `fido2-es256` / `fido2-eddsa`.
    pub fn is_fido2(&self) -> bool {
        matches!(self, Alg::Fido2Es256 | Alg::Fido2Eddsa)
    }

    /// Module that owns this algorithm (`"core"` or `"webauthn-fido2"`).
    pub fn module(&self) -> &'static str {
        if self.is_fido2() {
            "webauthn-fido2"
        } else {
            "core"
        }
    }

    /// Public-key encoding used by this algorithm.
    pub fn key_kind(&self) -> KeyKind {
        match self {
            Alg::Bip340 => KeyKind::XOnlySecp256k1,
            Alg::P256 | Alg::Fido2Es256 => KeyKind::CompressedP256,
            Alg::Ed25519 | Alg::SshEd25519 | Alg::Fido2Eddsa => KeyKind::Ed25519,
        }
    }
}

/// Canonical `presence` value with the total order `none < declared < up < uv` (SPEC-01 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Presence {
    /// `"none"` (or omitted): no presence claim.
    #[default]
    None,
    /// `"declared"`: local-policy interactive key (not cryptographically checkable).
    Declared,
    /// `"up"`: authenticator-asserted user presence (`UP = 1`).
    Up,
    /// `"uv"`: authenticator-asserted user verification (`UP = 1` and `UV = 1`).
    Uv,
}

impl Presence {
    /// Parse a wire presence string.
    pub fn from_name(s: &str) -> Option<Presence> {
        Some(match s {
            "none" => Presence::None,
            "declared" => Presence::Declared,
            "up" => Presence::Up,
            "uv" => Presence::Uv,
            _ => return None,
        })
    }

    /// Wire name of this presence value.
    pub fn name(&self) -> &'static str {
        match self {
            Presence::None => "none",
            Presence::Declared => "declared",
            Presence::Up => "up",
            Presence::Uv => "uv",
        }
    }

    /// `self >= min` under the total order.
    pub fn satisfies(&self, min: Presence) -> bool {
        *self >= min
    }
}
