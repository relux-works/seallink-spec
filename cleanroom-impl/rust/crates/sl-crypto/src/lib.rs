//! `sl-crypto`: SealLink v1.0.0-draft.16 SPEC-01 §4 key encodings and signature algorithms.
//!
//! - [`keys`]: typed key validation (`bip340` x-only, compressed secp256k1, compressed P-256,
//!   strict non-small-order Ed25519, canonical non-low-order X25519) -> `WIRE_KEY`.
//! - [`schemes`]: `bip340`, `p256` (raw low-S, pre-hashed), strict cofactorless `ed25519`,
//!   `ssh-ed25519` (103-byte `SSHSIG` preimage) and `SSHSIG` blob/armor parsing.
//! - [`fido2`]: optional module `webauthn-fido2` (`fido2-es256`, `fido2-eddsa`).
//! - [`verify()`]: one-call verification of a signature over a signing digest under any [`Alg`].
//! - [`sigset`]: `SignatureSet` / `DeviceSignatureSet` threshold verification and policy binding.
//! - [`ecdsa_der`]: secp256k1 ECDSA with strict BIP-66 DER (ledger witnesses), ES256 DER normalization.
//! - [`hash`]: SHA-256/512, BIP-340 tagged hash, guardian approval digest.
//! - [`envelope`]: `sl_core::Value` -> policy/set adapters, whole-envelope and guardian-approval verification.
//!
//! All refusal codes are [`Code`] values; see its docs for step precedence.

pub mod alg;
pub mod code;
pub mod ecdsa_der;
pub mod envelope;
pub mod fido2;
pub mod hash;
pub mod hexs;
pub mod keys;
pub mod schemes;
pub mod sigset;
pub mod verify;

pub use alg::{Alg, Presence};
pub use code::{CResult, Code};
pub use envelope::{policy_from_value, sigset_from_value, verify_envelope, verify_guardian_approval};
pub use fido2::{AssertionInfo, Fido2Policy};
pub use keys::{validate_key_bytes, validate_key_hex, KeyKind};
pub use sigset::{
    check_embedded_policy, verify_signature_set, verify_signature_set_bound, Policy, PolicyKind, SetOpts, SigEntry, SignatureSet,
    VerifiedSet,
};
pub use verify::{verify, verify_hex, Fido2Evidence, VerifyOpts};
