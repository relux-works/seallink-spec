//! # sl-ledger — SealLink v1.0.0-draft.16 SPEC-02 ledger primitives
//!
//! Clean-room implementation of the ledger-level building blocks of `spec/SPEC-02` and
//! `profiles/PROFILE-artifact-v1.md` §3 (Namecoin Binding Profile v1):
//!
//! | Module | Scope |
//! | --- | --- |
//! | [`error`] | Registered refusal codes and [`LedgerError`]. |
//! | [`hashes`] | SHA-256, SHA-256d, HASH160, BIP-340 tagged hash, strict hex, display-order hashes. |
//! | [`script`] | Opcodes (§3.4), pushes, instruction reader, `CScriptNum`, CSV `<D>`, `CastToBool`, BIP-68. |
//! | [`keys`] | `CompressedPubkey66` parsing and on-curve validation (`WIRE_KEY`). |
//! | [`policy`] | `ScriptPolicy` / `BranchKeySpec` parse, validate, compile, canonical JCS, witness layouts (§3.1). |
//! | [`names`] | Namecoin `OP_NAME_*` prefix grammars, parse/build, output classification (§3.2). |
//! | [`opreturn`] | `SLNK` frames, actions/locators, criticality, `SLSC` ignore, scanning, name-history evaluation (§5.2). |
//! | [`anchor`] | TRUC v3 `tx_revoke` + `P2A` CPFP anchor rules (§6.3). |
//! | [`witness`] | Witness Profile `W` (§5.1), strict BIP-66 DER, `SIGHASH_ALL` checks. |
//! | [`tx`] | Transaction codec, txid/wtxid, coinbase / witness-commitment helpers, Merkle branches. |
//! | [`sighash`] | BIP-143 sighash, stripped `scriptCode`, consensus ECDSA verification (high-S accepted). |
//! | [`spv`] | Tier-2 SegWit inclusion checks 1–5 (64-byte rule, coinbase depth, txid/wtxid branches, BIP-141 commitment). |
//! | [`header`] | Namecoin headers, `nBits`, PoW, chain work, params, retarget, MTP, header-chain state. |
//! | [`auxpow`] | Namecoin `CAuxPow::check`. |
//! | [`u256`] | 256-bit integer for targets and chain work. |
//!
//! Every refusal is a [`LedgerError`] whose `code` is the exact registry string
//! (`CHAIN_SCRIPT_UNSUPPORTED`, `CHAIN_FRAME_INVALID`, `CHAIN_TX_CONSTRUCTION`, `WIRE_KEY`,
//! `ORIGIN_STATUS_INCOMPLETE`, `TICKET_PROOF_INVALID`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod anchor;
pub mod auxpow;
pub mod error;
pub mod hashes;
pub mod header;
pub mod keys;
pub mod names;
pub mod opreturn;
pub mod policy;
pub mod script;
pub mod sighash;
pub mod spv;
pub mod tx;
pub mod u256;
pub mod witness;

pub use anchor::{
    check_tx_revoke_shape, is_p2a, RevokeFunding, P2A_DUST_FLOOR, P2A_SCRIPT_PUBKEY, TRUC_VERSION,
};
pub use auxpow::{expected_chain_index, AuxPow, AuxPowError};
pub use error::{codes, LedgerError, LedgerResult};
pub use header::{
    block_work, calculate_next_bits, check_header_standalone, check_proof_of_work,
    compact_to_target, namecoin_binding_profile, retarget_first_height, target_to_compact,
    BlockHeader, HeaderChainState, HeaderError, LedgerBindingProfile, NamecoinParams,
};
pub use keys::PubKey;
pub use names::{
    build_name_firstupdate, build_name_new, build_name_update, classify_output,
    is_standard_witness_program, name_is_live, name_new_commitment, parse_name_output,
    trailing_script_pubkey, NameOp, NameScript, OutputClass, NAMECOIN_TX_VERSION,
};
pub use opreturn::{
    action_class, decode_opreturn, decode_slnk_frame, encode_standard_frame,
    evaluate_name_history_slnk, forward_only_in_effect, require_single_slnk_frame,
    scan_slnk_outputs, ActionClass, LocatedFrame, OpReturnDecode, OpReturnMagic, OutputRef,
    SlnkFrame,
};
pub use policy::{BranchKeySpec, CompiledPolicy, ScriptPolicy, SpendPath, WitnessMatch};
pub use script::{
    bip68_csv_satisfied, cast_to_bool, encode_csv_delay, script_num_decode, script_num_encode,
};
pub use sighash::{
    bip143_script_code, bip143_sighash, verify_checkmultisig, verify_ecdsa,
    verify_witness_signature,
};
pub use spv::{verify_segwit_inclusion, SegWitProofData, VerifiedInclusion};
pub use tx::{fold_merkle_branch, fold_merkle_branch_strict, OutPoint, Transaction, TxIn, TxOut};
pub use u256::U256;
pub use witness::{
    check_construction_profile, check_profile_w, check_profile_w_input, check_w_linkage,
    is_strict_der_sighash_all, is_strict_der_signature, AnchorInput, AnchoredSeal, WitnessInput,
};
