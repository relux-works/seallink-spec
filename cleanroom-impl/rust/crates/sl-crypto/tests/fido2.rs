//! Synthetic `webauthn-fido2` assertions exercising every SPEC-01 §4.1 FIDO2 rule.

mod common;

use common::hx;
use ed25519_dalek::Signer;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use sl_crypto::fido2::{cbor::is_single_wellformed_map, challenge_for, origin};
use sl_crypto::hash::sha256;
use sl_crypto::{verify, Alg, Code, Fido2Evidence, Fido2Policy, Presence, VerifyOpts};

const RP: &str = "seallink.local";

struct Key {
    p256: p256::ecdsa::SigningKey,
    ed: ed25519_dalek::SigningKey,
}

fn key() -> Key {
    Key {
        p256: p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap(),
        ed: ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
    }
}

fn digest() -> [u8; 32] {
    sha256(b"sl-crypto fido2 test digest")
}

fn auth_data(rp_id: &str, flags: u8, ext: &[u8]) -> Vec<u8> {
    let mut a = sha256(rp_id.as_bytes()).to_vec();
    a.push(flags);
    a.extend_from_slice(&[0, 0, 0, 7]);
    a.extend_from_slice(ext);
    a
}

fn client(origin: &str) -> String {
    format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}"}}"#, challenge_for(&digest()), origin)
}

/// Sign `(authData, clientDataJSON)` under `alg`; returns (pk, sig).
fn sign(k: &Key, alg: Alg, ad: &[u8], cd: &[u8]) -> (Vec<u8>, [u8; 64]) {
    let mut m = ad.to_vec();
    m.extend_from_slice(&sha256(cd));
    match alg {
        Alg::Fido2Es256 => {
            let s: p256::ecdsa::Signature = k.p256.sign_prehash(&sha256(&m)).unwrap();
            let s = s.normalize_s().unwrap_or(s);
            let pk = k.p256.verifying_key().to_encoded_point(true).as_bytes().to_vec();
            let mut out = [0u8; 64];
            out.copy_from_slice(&s.to_bytes());
            (pk, out)
        }
        Alg::Fido2Eddsa => (k.ed.verifying_key().to_bytes().to_vec(), k.ed.sign(&m).to_bytes()),
        _ => unreachable!(),
    }
}

fn opts(rp_id: &str, presence: Presence, allowed: &[&str]) -> VerifyOpts {
    VerifyOpts {
        fido2_enabled: true,
        rp_id: Some(rp_id.to_owned()),
        fido2: Fido2Policy {
            required_presence: presence,
            allowed_origins: allowed.iter().map(|s| s.to_string()).collect(),
            require_bs_zero: false,
        },
    }
}

/// Run one assertion for both FIDO2 algorithms; returns the two results.
fn run(rp_id_signed: &str, flags: u8, ext: &[u8], cd: &[u8], o: &VerifyOpts) -> Vec<Result<(), Code>> {
    let k = key();
    let ad = auth_data(rp_id_signed, flags, ext);
    [Alg::Fido2Es256, Alg::Fido2Eddsa]
        .iter()
        .map(|&alg| {
            let (pk, sig) = sign(&k, alg, &ad, cd);
            verify(alg, &pk, &digest(), &sig, Some(Fido2Evidence { authenticator_data: &ad, client_data_json: cd }), o).map(|_| ())
        })
        .collect()
}

fn ok(r: Vec<Result<(), Code>>) -> bool {
    r.iter().all(|x| x.is_ok())
}
fn refused(r: Vec<Result<(), Code>>) -> bool {
    r.iter().all(|x| *x == Err(Code::WireSignature))
}

#[test]
fn baseline_and_flags() {
    let cd = client("https://seallink.local");
    let up = opts(RP, Presence::Up, &[]);
    let uv = opts(RP, Presence::Uv, &[]);
    assert!(ok(run(RP, 0x01, &[], cd.as_bytes(), &up)));
    assert!(ok(run(RP, 0x05, &[], cd.as_bytes(), &uv)));
    assert!(ok(run(RP, 0x01, &[], cd.as_bytes(), &opts(RP, Presence::None, &[]))));
    assert!(ok(run(RP, 0x1d, &[], cd.as_bytes(), &uv)), "BE/BS ignored by default");
    assert!(refused(run(RP, 0x01, &[], cd.as_bytes(), &uv)), "UV required");
    assert!(refused(run(RP, 0x00, &[], cd.as_bytes(), &up)), "UP=0 forbidden");
    assert!(refused(run(RP, 0x04, &[], cd.as_bytes(), &opts(RP, Presence::None, &[]))), "UV without UP");
    assert!(refused(run(RP, 0x45, &[], cd.as_bytes(), &uv)), "AT=1");
    assert!(refused(run("other.local", 0x01, &[], cd.as_bytes(), &up)), "rpIdHash mismatch");
    assert!(refused(run(RP, 0x01, &[0x00], cd.as_bytes(), &up)), "ED=0 trailing byte");
    let mut bs = opts(RP, Presence::Up, &[]);
    bs.fido2.require_bs_zero = true;
    assert!(refused(run(RP, 0x19, &[], cd.as_bytes(), &bs)), "optional BS==0 policy");
    assert!(ok(run(RP, 0x09, &[], cd.as_bytes(), &bs)));
}

#[test]
fn short_authenticator_data() {
    let k = key();
    let cd = client("https://seallink.local");
    let ad = auth_data(RP, 0x01, &[])[..36].to_vec();
    let (pk, sig) = sign(&k, Alg::Fido2Eddsa, &ad, cd.as_bytes());
    let r = verify(Alg::Fido2Eddsa, &pk, &digest(), &sig, Some(Fido2Evidence { authenticator_data: &ad, client_data_json: cd.as_bytes() }), &opts(RP, Presence::Up, &[]));
    assert_eq!(r.unwrap_err(), Code::WireSignature);
}

#[test]
fn extensions_cbor() {
    let cd = client("https://seallink.local");
    let up = opts(RP, Presence::Up, &[]);
    for good in [&b"\xa1\x01\xf5"[..], b"\xa0", b"\xbf\x01\xf5\xff", b"\xa1\x63abc\xa1\x01\x82\x01\x02", b"\xa1\x01\x5f\x41\x00\xff", b"\xa1\x01\xc1\x1a\x00\x00\x00\x01"] {
        assert!(ok(run(RP, 0x81, good, cd.as_bytes(), &up)), "good ext {}", hx(good));
    }
    for bad in [
        &b""[..],
        b"\x81\x01",         // array, not map
        b"\xa1\x01\xf5\xff", // trailing break
        b"\xa1\x01\xf5\x00", // trailing item
        b"\xa1\x01\xf5\xa0", // two maps
        b"\xa2\x01\xf5",     // truncated
        b"\xa1\x01\xfc",     // reserved additional info
        b"\xa1\x61\xff\xf5", // invalid UTF-8 text
        b"\xa1\x01\xf8\x10", // two-byte simple < 32
        b"\xbf\x01\xff",     // indefinite map with odd item count
        b"\xa1\x01\x5f\x61\x41\xff", // indefinite bstr with text chunk
        b"\xa1\x01\x9f",     // unterminated indefinite array
        b"\xff",
    ] {
        assert!(refused(run(RP, 0x81, bad, cd.as_bytes(), &up)), "bad ext {}", hx(bad));
    }
    // Depth: 16 nested containers OK, 17 refused.
    let nest = |n: usize| {
        let mut v = vec![0xa1u8];
        for _ in 1..n {
            v.extend_from_slice(&[0x01, 0xa1]);
        }
        v.extend_from_slice(&[0x01, 0x01]);
        v
    };
    assert!(is_single_wellformed_map(&nest(16)));
    assert!(!is_single_wellformed_map(&nest(17)));
}

#[test]
fn client_data_rules() {
    let up = opts(RP, Presence::Up, &[]);
    let ch = challenge_for(&digest());
    assert_eq!(ch.len(), 43);
    let good = [
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","crossOrigin":false}}"#),
        format!(r#" {{ "type" : "webauthn.get" , "challenge" : "{ch}" , "origin" : "https:\/\/seallink.local" }} "#),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","tokenBinding":{{"status":"present","id":"x"}},"n":-1.5e3}}"#),
    ];
    for g in &good {
        assert!(ok(run(RP, 0x01, &[], g.as_bytes(), &up)), "good client data {g}");
    }
    let bad: Vec<Vec<u8>> = vec![
        format!(r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"https://seallink.local"}}"#).into_bytes(),
        format!(r#"{{"challenge":"{ch}","origin":"https://seallink.local"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}=","origin":"https://seallink.local"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://seallink.local"}}"#, challenge_for(&[0u8; 32])).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","crossOrigin":true}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","crossOrigin":"false"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","topOrigin":"https://seallink.local"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","x":{{"a":1,"a":2}}}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","type":"x"}}"#).into_bytes(),
        format!("\u{feff}{}", client("https://seallink.local")).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","n":NaN}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","n":Infinity}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","n":01}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","s":"\ud800"}}"#).into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local","s":"﷐"}}"#).into_bytes(),
        format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{ch}\",\"origin\":\"https://seallink.local\",\"s\":\"a\tb\"}}").into_bytes(),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local"}}x"#).into_bytes(),
        format!(r#"[{{"type":"webauthn.get","challenge":"{ch}","origin":"https://seallink.local"}}]"#).into_bytes(),
        {
            let mut v = client("https://seallink.local").into_bytes();
            v.insert(1, 0xff);
            v
        },
    ];
    for b in &bad {
        assert!(refused(run(RP, 0x01, &[], b, &up)), "bad client data {}", String::from_utf8_lossy(b));
    }
}

#[test]
fn origin_rules() {
    let none: Vec<String> = vec![];
    for o in ["https://seallink.local", "https://a.seallink.local", "https://a.b.seallink.local:443", "https://seallink.local:65535", "https://seallink.local:1"] {
        assert!(origin::origin_matches(o, RP, &none), "{o}");
    }
    for o in [
        "",
        "http://seallink.local",
        "HTTPS://seallink.local",
        "https://SEALLINK.local",
        "https://seallink.local/",
        "https://seallink.local/p",
        "https://seallink.local?a=1",
        "https://seallink.local#f",
        "https://evil.org\\seallink.local",
        "https://evil.org@seallink.local",
        "https://seallink.local:0",
        "https://seallink.local:65536",
        "https://seallink.local:0443",
        "https://seallink.local:",
        "https://seallink.local:44a",
        "https://seallink.local:1:2",
        "https://evilseallink.local",
        "https://seallink.local.evil.org",
        "https://a..seallink.local",
        "https://.seallink.local",
        "https://-a.seallink.local",
        "https://seallink.local.",
        "https://xn--a%41.seallink.local",
        "javascript:alert(1)",
        "android:apk-key-hash:abc",
        "local",
    ] {
        assert!(!origin::origin_matches(o, RP, &none), "{o}");
    }
    let allow = vec!["android:apk-key-hash:abc".to_string()];
    assert!(origin::origin_matches("android:apk-key-hash:abc", RP, &allow));
    assert!(!origin::origin_matches("android:apk-key-hash:abd", RP, &allow));
    for o in ["http://localhost", "https://localhost", "http://localhost:8080", "https://localhost:65535"] {
        assert!(origin::origin_matches(o, "localhost", &none), "{o}");
    }
    for o in ["http://foo.localhost", "http://localhost:0", "http://localhost/", "ws://localhost"] {
        assert!(!origin::origin_matches(o, "localhost", &none), "{o}");
    }
    // End-to-end with the allowlist.
    let cd = client("android:apk-key-hash:abc");
    assert!(refused(run(RP, 0x01, &[], cd.as_bytes(), &opts(RP, Presence::Up, &[]))));
    assert!(ok(run(RP, 0x01, &[], cd.as_bytes(), &opts(RP, Presence::Up, &["android:apk-key-hash:abc"]))));
}

#[test]
fn rp_id_syntax() {
    for r in ["localhost", "seallink.local", "a.b", "example.org", "x-1.y2.example", "127.0.0.1"] {
        assert!(origin::is_valid_rp_id(r), "{r}");
    }
    let long_label = format!("{}.com", "a".repeat(64));
    let too_long = format!("{}.com", vec!["a".repeat(62); 5].join("."));
    for r in ["com", "Example.org", "a_b.com", "-a.com", "a-.com", "a..com", ".a.com", "a.com.", "a.com:443", "a.com/x", "lo", &long_label, &too_long] {
        assert!(!origin::is_valid_rp_id(r), "{r}");
    }
    // An invalid rp_id refuses even when authData is hashed over it.
    let cd = client("https://com");
    assert!(refused(run("com", 0x01, &[], cd.as_bytes(), &opts("com", Presence::Up, &[]))));
}

#[test]
fn module_gate_and_key_errors() {
    let k = key();
    let cd = client("https://seallink.local");
    let ad = auth_data(RP, 0x01, &[]);
    let (pk, sig) = sign(&k, Alg::Fido2Es256, &ad, cd.as_bytes());
    let ev = Some(Fido2Evidence { authenticator_data: &ad, client_data_json: cd.as_bytes() });
    let mut o = opts(RP, Presence::Up, &[]);
    o.fido2_enabled = false;
    assert_eq!(verify(Alg::Fido2Es256, &pk, &digest(), &sig, ev, &o), Err(Code::ActionUnsupported));
    o.fido2_enabled = true;
    assert!(verify(Alg::Fido2Es256, &pk, &digest(), &sig, ev, &o).is_ok());
    // high-S variant of a valid ES256 signature is refused.
    let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
    let mut hi = sig;
    hi[32..].copy_from_slice(&sub_n(&s.s().to_bytes().into()));
    assert_eq!(verify(Alg::Fido2Es256, &pk, &digest(), &hi, ev, &o), Err(Code::WireSignature));
    // Off-curve key is WIRE_KEY; missing evidence is WIRE_MEMBER.
    let mut bad_pk = pk.clone();
    bad_pk[1..].copy_from_slice(&[0xff; 32]);
    assert_eq!(verify(Alg::Fido2Es256, &bad_pk, &digest(), &sig, ev, &o), Err(Code::WireKey));
    assert_eq!(verify(Alg::Fido2Es256, &pk, &digest(), &sig, None, &o), Err(Code::WireMember));
    // signCount and presence are reported.
    let info = verify(Alg::Fido2Es256, &pk, &digest(), &sig, ev, &o).unwrap().unwrap();
    assert_eq!((info.sign_count, info.presence), (7, Presence::Up));
}

fn sub_n(s: &[u8; 32]) -> [u8; 32] {
    use num_helpers::sub;
    sub(&sl_crypto::schemes::P256_N, s)
}

mod num_helpers {
    pub fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = a[i] as i16 - b[i] as i16 - borrow;
            borrow = if d < 0 {
                d += 256;
                1
            } else {
                0
            };
            out[i] = d as u8;
        }
        out
    }
}
