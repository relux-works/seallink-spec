//! SignatureSet structure / binding rules, key checks, P-256 low-S, SSHSIG, ECDSA BIP-66 DER.

mod common;

use common::*;
use ed25519_dalek::Signer;
use sl_crypto::ecdsa_der::{is_valid_bip66_encoding, p256_der_to_raw_low_s, parse_bip66, verify_secp256k1_der, EcdsaError};
use sl_crypto::hash::{guardian_approval_digest, sha256, tagged_hash};
use sl_crypto::keys::*;
use sl_crypto::schemes::*;
use sl_crypto::sigset::{check_embedded_policy, check_policy_bounds, verify_signature_set_bound};
use sl_crypto::{verify_signature_set, Alg, Code, Policy, PolicyKind, SetOpts, SigEntry, SignatureSet};

fn schnorr_key(seed: u8) -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn bip340_set(seeds: &[u8], signers: &[u8], m: u64, digest: &[u8; 32]) -> SignatureSet {
    let mut keys: Vec<(String, k256::schnorr::SigningKey)> =
        seeds.iter().map(|&s| (hx(&schnorr_key(s).verifying_key().to_bytes()), schnorr_key(s))).collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let pks: Vec<String> = keys.iter().map(|k| k.0.clone()).collect();
    let mut sigs: Vec<SigEntry> = keys
        .iter()
        .filter(|(_, sk)| signers.iter().any(|&s| schnorr_key(s).verifying_key() == sk.verifying_key()))
        .map(|(pk, sk)| SigEntry::new(pk, &hx(&sk.sign_raw(digest, &[0u8; 32]).unwrap().to_bytes())))
        .collect();
    sigs.sort_by(|a, b| a.pk.cmp(&b.pk));
    SignatureSet { policy: Policy { alg: None, m, pks, rp_id: None }, sigs }
}

/// Minimal strict DER `SEQUENCE { INTEGER r, INTEGER s }`.
fn der_encode(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn int(x: &[u8; 32]) -> Vec<u8> {
        let mut v: Vec<u8> = x.iter().copied().skip_while(|&b| b == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }
    let (ri, si) = (int(r), int(s));
    let mut out = vec![0x30, (ri.len() + si.len()) as u8];
    out.extend(ri);
    out.extend(si);
    out
}

fn th() -> SetOpts {
    SetOpts::default()
}

#[test]
fn signature_set_structure() {
    let d = sha256(b"digest");
    let base = bip340_set(&[1, 2, 3], &[1, 3], 2, &d);
    assert!(verify_signature_set(&base, &d, &th()).is_ok());
    // threshold unmet: 1 valid signature under m=2
    let one = bip340_set(&[1, 2, 3], &[2], 2, &d);
    assert_eq!(verify_signature_set(&one, &d, &th()), Err(Code::WireSignature));
    // m > n, m = 0, m > 32
    let mut s = base.clone();
    s.policy.m = 4;
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireSignature));
    s.policy.m = 0;
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    s.policy.m = 33;
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    // unsorted policy pks -> WIRE_SIGNATURE; duplicate pks -> WIRE_MEMBER (uniqueItems)
    let mut s = base.clone();
    s.policy.pks.swap(0, 2);
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireSignature));
    let mut s = base.clone();
    s.policy.pks[1] = s.policy.pks[0].clone();
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    // signer not in policy
    let other = bip340_set(&[9], &[9], 1, &d);
    let mut s = base.clone();
    s.sigs[1] = other.sigs[0].clone();
    s.sigs.sort_by(|a, b| a.pk.cmp(&b.pk));
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireSignature));
    // an extra invalid signature fails the set even though m valid ones exist
    let all = bip340_set(&[1, 2, 3], &[1, 2, 3], 2, &d);
    let mut s = all.clone();
    let bad = s.sigs[2].sig.replace(&s.sigs[2].sig[..2], if &s.sigs[2].sig[..2] == "00" { "01" } else { "00" });
    s.sigs[2].sig = bad;
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireSignature));
    // shape errors: uppercase hex, 33 keys, empty sigs, fido2 fields on bip340, rp_id on bip340
    let mut s = base.clone();
    s.sigs[0].sig = s.sigs[0].sig.to_uppercase();
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    let mut s = base.clone();
    s.sigs.clear();
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    let mut s = base.clone();
    s.sigs[0].authenticator_data_hex = Some("00".repeat(37));
    s.sigs[0].client_data_hex = Some("7b7d".into());
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    let mut s = base.clone();
    s.policy.rp_id = Some("seallink.local".into());
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    let big = Policy { alg: None, m: 1, pks: (0..33).map(|i| format!("{:064x}", i)).collect(), rp_id: None };
    assert_eq!(check_embedded_policy(&big, PolicyKind::Threshold, false), Err(Code::WireMember));
    // invalid x-only key in policy -> WIRE_KEY (x = p is not a field element)
    let mut s = base.clone();
    s.policy.pks[2] = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f".into();
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireKey));
    // Threshold kind forbids any alg; Device kind forbids explicit "bip340" but accepts omitted.
    let mut s = base.clone();
    s.policy.alg = Some("bip340".into());
    assert_eq!(verify_signature_set(&s, &d, &th()), Err(Code::WireMember));
    let dev = SetOpts { kind: PolicyKind::Device, ..Default::default() };
    assert_eq!(verify_signature_set(&s, &d, &dev), Err(Code::WireMember));
    assert!(verify_signature_set(&base, &d, &dev).is_ok());
    s.policy.alg = Some("ml-dsa-65".into());
    assert_eq!(verify_signature_set(&s, &d, &dev), Err(Code::WireMember));
}

#[test]
fn policy_binding_and_embedded_bounds() {
    let d = sha256(b"digest");
    let set = bip340_set(&[1, 2, 3], &[1, 2], 2, &d);
    assert!(verify_signature_set_bound(&set, &set.policy.clone(), &d, &th()).is_ok());
    let mut exp = set.policy.clone();
    exp.m = 1;
    assert_eq!(verify_signature_set_bound(&set, &exp, &d, &th()), Err(Code::WireSignature));
    let stranger = bip340_set(&[4, 5, 6], &[4], 1, &d);
    assert_eq!(verify_signature_set_bound(&set, &stranger.policy, &d, &th()), Err(Code::WireSignature));
    // embedded policy with m > len(pks) -> WIRE_SIGNATURE
    let mut p = set.policy.clone();
    p.m = 5;
    assert_eq!(check_policy_bounds(&p), Err(Code::WireSignature));
    assert_eq!(check_embedded_policy(&p, PolicyKind::Threshold, false), Err(Code::WireSignature));
    // Envelope policy kinds (SPEC-01 §4.2 rule 2).
    for t in ["seallink-owner-command/1", "seallink-statement/1", "seallink-auth-challenge/1", "seallink-auth-upgrade/1", "seallink-invocation/1", "seallink-session-open/1"] {
        assert_eq!(PolicyKind::for_envelope_type(t), PolicyKind::Device);
    }
    for t in ["seallink-grant/1", "seallink-credential/1", "seallink-assent/1", "seallink-contract/1", "seallink-notary/1"] {
        assert_eq!(PolicyKind::for_envelope_type(t), PolicyKind::Threshold);
    }
}

#[test]
fn device_ed25519_group_and_ssh() {
    let d = sha256(b"group digest");
    let ks: Vec<ed25519_dalek::SigningKey> = (1..=2u8).map(|i| ed25519_dalek::SigningKey::from_bytes(&[i; 32])).collect();
    let mut entries: Vec<(String, &ed25519_dalek::SigningKey)> = ks.iter().map(|k| (hx(&k.verifying_key().to_bytes()), k)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let pks: Vec<String> = entries.iter().map(|e| e.0.clone()).collect();
    for (alg, msg) in [(Alg::Ed25519, d.to_vec()), (Alg::SshEd25519, sshsig_preimage(&d).to_vec())] {
        let sigs = entries.iter().map(|(pk, k)| SigEntry::new(pk, &hx(&k.sign(&msg).to_bytes()))).collect();
        let set = SignatureSet { policy: Policy { alg: Some(alg.name().into()), m: 2, pks: pks.clone(), rp_id: None }, sigs };
        let dev = SetOpts { kind: PolicyKind::Device, ..Default::default() };
        assert!(verify_signature_set(&set, &d, &dev).is_ok(), "{alg:?}");
        assert_eq!(verify_signature_set(&set, &d, &th()), Err(Code::WireMember), "device alg on Threshold kind");
    }
}

#[test]
fn ed25519_key_and_sig_strictness() {
    // all 8 small-order points (canonical encodings) are WIRE_KEY
    let small = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    for s in small {
        assert_eq!(validate_key_hex(KeyKind::Ed25519, s), Err(Code::WireKey), "{s}");
    }
    // non-canonical y >= p encodings of valid points
    assert_eq!(validate_key_hex(KeyKind::Ed25519, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), Err(Code::WireKey));
    let k = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let pk = k.verifying_key().to_bytes();
    assert!(validate_ed25519_pubkey(&pk).is_ok());
    let msg = b"m";
    let sig = k.sign(msg).to_bytes();
    assert!(verify_ed25519_strict(&pk, msg, &sig).is_ok());
    // S + L is non-canonical
    let mut s_plus_l = sig;
    let l: [u8; 32] = h32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for i in 0..32 {
        let v = s_plus_l[32 + i] as u16 + l[i] as u16 + carry;
        s_plus_l[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(verify_ed25519_strict(&pk, msg, &s_plus_l), Err(Code::WireSignature));
    // small-order R
    let mut r_small = sig;
    r_small[..32].copy_from_slice(&h32(small[0]));
    assert_eq!(verify_ed25519_strict(&pk, msg, &r_small), Err(Code::WireSignature));
}

#[test]
fn p256_low_s_and_keys() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let sk = p256::ecdsa::SigningKey::from_bytes(&[5u8; 32].into()).unwrap();
    let pk: [u8; 33] = sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap();
    let d = sha256(b"p256");
    let s: p256::ecdsa::Signature = sk.sign_prehash(&d).unwrap();
    let low = s.normalize_s().unwrap_or(s);
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&low.to_bytes());
    assert!(verify_p256_prehash(&pk, &d, &raw).is_ok());
    // the high-S twin is refused
    let mut hi = raw;
    let n_minus_s = {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut v = P256_N[i] as i16 - raw[32 + i] as i16 - borrow;
            borrow = if v < 0 {
                v += 256;
                1
            } else {
                0
            };
            out[i] = v as u8;
        }
        out
    };
    hi[32..].copy_from_slice(&n_minus_s);
    assert_eq!(verify_p256_prehash(&pk, &d, &hi), Err(Code::WireSignature));
    // the raw path does not double-hash: signing SHA256(d) instead must fail
    let s2: p256::ecdsa::Signature = sk.sign_prehash(&sha256(&d)).unwrap();
    let mut raw2 = [0u8; 64];
    raw2.copy_from_slice(&s2.normalize_s().unwrap_or(s2).to_bytes());
    assert_eq!(verify_p256_prehash(&pk, &d, &raw2), Err(Code::WireSignature));
    // DER -> raw low-S normalization (client rule 4) recovers the canonical encoding from a high-S DER.
    let der_hi = der_encode(&hi[..32].try_into().unwrap(), &hi[32..].try_into().unwrap());
    assert_eq!(p256_der_to_raw_low_s(&der_hi), Some(raw));
    assert_eq!(p256_der_to_raw_low_s(&der_encode(&raw[..32].try_into().unwrap(), &raw[32..].try_into().unwrap())), Some(raw));
    // keys: off-curve, x >= p, bad prefix
    let mut off = pk;
    off[1..].copy_from_slice(&[0xff; 32]);
    assert_eq!(validate_p256_compressed(&off), Err(Code::WireKey));
    assert_eq!(validate_key_hex(KeyKind::CompressedP256, &format!("04{}", "11".repeat(32))), Err(Code::WireMember));
    assert_eq!(validate_key_hex(KeyKind::CompressedP256, &hx(&pk).to_uppercase()), Err(Code::WireMember));
    assert!(validate_key_hex(KeyKind::CompressedP256, &hx(&pk)).is_ok());
}

#[test]
fn secp256k1_keys_and_bip340_sanity() {
    // generator x-coordinate is a valid x-only and compressed key; x = p and off-curve x are WIRE_KEY.
    let g = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert!(validate_key_hex(KeyKind::XOnlySecp256k1, g).is_ok());
    assert!(validate_key_hex(KeyKind::CompressedSecp256k1, &format!("02{g}")).is_ok());
    let p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    assert_eq!(validate_key_hex(KeyKind::XOnlySecp256k1, p), Err(Code::WireKey));
    assert_eq!(validate_key_hex(KeyKind::CompressedSecp256k1, &format!("03{p}")), Err(Code::WireKey));
    // x = 5: 5^3 + 7 = 132 is a non-residue mod p -> off curve
    let five = format!("{:064x}", 5);
    assert_eq!(validate_key_hex(KeyKind::XOnlySecp256k1, &five), Err(Code::WireKey));
    // BIP-340 official test vector index 0.
    let pk = h32("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    let sig: [u8; 64] = sl_crypto::hexs::decode_array("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0").unwrap();
    assert!(verify_bip340(&pk, &[0u8; 32], &sig).is_ok());
    let mut bad = sig;
    bad[63] ^= 1;
    assert_eq!(verify_bip340(&pk, &[0u8; 32], &bad), Err(Code::WireSignature));
}

#[test]
fn ecdsa_bip66_der() {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let sk = k256::ecdsa::SigningKey::from_bytes(&[11u8; 32].into()).unwrap();
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let z = sha256(b"sighash");
    let s: k256::ecdsa::Signature = sk.sign_prehash(&z).unwrap();
    let low = s.normalize_s().unwrap_or(s);
    let mut der = der_encode(&low.r().to_bytes().into(), &low.s().to_bytes().into());
    der.push(0x01);
    assert!(is_valid_bip66_encoding(&der));
    assert_eq!(verify_secp256k1_der(&pk, &z, &der, false), Ok(0x01));
    // high-S: accepted only under consensus semantics
    let (r, s_low) = (low.r().to_bytes(), low.s().to_bytes());
    let n = h32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut s_hi = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut v = n[i] as i16 - s_low[i] as i16 - borrow;
        borrow = if v < 0 {
            v += 256;
            1
        } else {
            0
        };
        s_hi[i] = v as u8;
    }
    let hi = k256::ecdsa::Signature::from_scalars(r, s_hi).unwrap();
    let mut der_hi = der_encode(&hi.r().to_bytes().into(), &hi.s().to_bytes().into());
    der_hi.push(0x81);
    assert_eq!(verify_secp256k1_der(&pk, &z, &der_hi, true), Ok(0x81));
    assert_eq!(verify_secp256k1_der(&pk, &z, &der_hi, false), Err(EcdsaError::Verify));
    // BIP-66 encoding violations
    let mut padded = der.clone(); // extra zero pad on r
    let len_r = padded[3] as usize;
    padded.insert(4, 0x00);
    padded[3] = (len_r + 1) as u8;
    padded[1] += 1;
    assert!(!is_valid_bip66_encoding(&padded));
    let mut wrong_tag = der.clone();
    wrong_tag[0] = 0x31;
    assert!(!is_valid_bip66_encoding(&wrong_tag));
    let mut wrong_len = der.clone();
    wrong_len[1] -= 1;
    assert!(!is_valid_bip66_encoding(&wrong_len));
    assert!(!is_valid_bip66_encoding(&der[..der.len() - 2]));
    let neg = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01, 0x01];
    assert!(!is_valid_bip66_encoding(&neg));
    let zero_r = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x01];
    assert!(is_valid_bip66_encoding(&zero_r));
    assert_eq!(verify_secp256k1_der(&pk, &z, &zero_r, true), Err(EcdsaError::Verify));
    assert_eq!(parse_bip66(&der).unwrap().sighash_type, 0x01);
    assert_eq!(verify_secp256k1_der(&pk, &z, &wrong_tag, true), Err(EcdsaError::Encoding));
    let mut bad_key = pk.clone();
    bad_key[0] = 0x05;
    assert_eq!(verify_secp256k1_der(&bad_key, &z, &der, true), Err(EcdsaError::Key));
}

#[test]
fn x25519_full_low_order_list_and_guardian_digest() {
    for lo in X25519_LOW_ORDER {
        assert_eq!(validate_x25519(&lo), Err(Code::WireKey));
    }
    assert_eq!(validate_key_hex(KeyKind::X25519, &"00".repeat(31)), Err(Code::WireMember));
    let mut m = [0u8; 32].to_vec();
    m.extend_from_slice(&1u32.to_be_bytes());
    m.extend_from_slice(b"id/g");
    assert_eq!(guardian_approval_digest(&[0u8; 32], 1, "id/g"), tagged_hash("seallink-guardian-approval/1", &m));
}

#[test]
fn sshsig_blob_rejections() {
    let v = load_vectors("wire-jcs-and-hashes.json");
    let armored = v["artifact_and_log_primitives"]["sshsig_real_keygen"]["armored_sig"].as_str().unwrap();
    assert!(parse_sshsig_armored(armored).is_ok());
    assert!(parse_sshsig_armored(&armored.replace("BEGIN SSH SIGNATURE", "BEGIN SSH SIG")).is_err());
    assert!(parse_sshsig_armored(&armored.replace("-----END SSH SIGNATURE-----", "")).is_err());
    let blob = {
        use base64::Engine;
        let b64: String = armored.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
    };
    assert!(parse_sshsig_blob(&blob).is_ok());
    let mut trailing = blob.clone();
    trailing.push(0);
    assert!(parse_sshsig_blob(&trailing).is_err());
    assert!(parse_sshsig_blob(&blob[..blob.len() - 1]).is_err());
    let mut v2 = blob.clone();
    v2[9] = 2; // version
    assert!(parse_sshsig_blob(&v2).is_err());
}
