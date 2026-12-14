"""Phase-2 Public-API Verification for H-S1-08, H-S1-09, H-S1-10, H-S1-11, H-S1-13 & NB-S1-03."""
import copy
import json
import struct
import sys
from pathlib import Path

WT = str(Path(__file__).resolve().parents[3])
sys.path.insert(0, f"{WT}/tools")

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Strict Draft 2020-12 jsonschema MUST be active!"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW = 1750005000


def mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def mk_card_with_link(url: str) -> bytes:
    return sl.jcs_encode({
        "type": "seallink-card/1", "network": "main", "name": "id/alice", "seq": 1,
        "kind": "person", "display": "Alice", "transports": [], "relays": [],
        "role": "eng", "contact": "a@example.org", "replaces": 0,
        "links": [{"label": "x", "url": url}],
    })


def mk_card_with_transport(transport: str, addr: str) -> bytes:
    return sl.jcs_encode({
        "type": "seallink-card/1", "network": "main", "name": "id/alice", "seq": 1,
        "kind": "person", "display": "Alice",
        "transports": [{"transport": transport, "address": addr}],
        "relays": [], "role": "eng", "contact": "a@example.org", "replaces": 0,
    })


def mk_tb_stmt(transport: str, endpoint: str, key_alg: str = "ed25519", key_hex: str | None = None) -> bytes:
    k_own = mk_key("tb-own")
    k_g = mk_key("tb-g")
    if key_hex is None:
        key_hex = sl.ed25519_pubkey(sl.deterministic_ed25519_seed("tb-ed"))
    env = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": {"txid": sl.sha256(b"tbr").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}},
        "statement_kind": "transport-binding",
        "subject": {"transport": transport, "endpoint": endpoint, "key_alg": key_alg, "key_hex": key_hex},
        "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k_g["sk"]])
    return sl.jcs_encode(env)


def test_h_s1_08():
    print("=== H-S1-08: Opaque scheme & unknown authority scheme SSRF bypasses ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    payloads = [
        # 1. Uncompressed IPv6 after scheme
        "custom:fe80:0:0:0:0:0:0:1/admin",
        "custom:0:0:0:0:0:0:0:1",
        "custom:0:0:0:0:0:0:ffff:127.0.0.1",
        # 2. Bracketed IPv6 in opaque URI
        "custom:[::1]:80/admin",
        "custom:[::1]",
        "custom:[fe80::1%25eth0]:80",
        # 3. Bare private IPv4 / non-public DNS / non-canonical IPv4 / did:web / trailing-dot!
        "custom:127.0.0.1",
        "custom:169.254.169.254/latest/meta-data",
        "custom:localhost/admin",
        "custom:meta.internal",
        "custom:0177.0.0.1",
        "custom:127.1",
        "custom:2130706433",
        "did:web:localhost",
        "did:web:127.0.0.1",
        "did:web:169.254.169.254",
        "custom:localhost.",
        "custom:meta.internal.",
        "custom:127.0.0.1.",
        "custom:localhost.:80/admin",
        "custom:169.254.169.254.:80/latest/meta-data",
        # 4. Uppercase opaque schemes (tested via transport endpoint)
        "HTTP:127.0.0.1",
        "JAVASCRIPT:alert(1)",
        "HTTPS:127.0.0.1",
        "MAGNET:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=http://127.0.0.1",
        # 5. Uppercase single-label blocklist on unknown authority schemes
        "ar://LOCALHOST",
        "ar://METADATA",
        "ar://KUBERNETES",
        "ar://2130706433",
        "ar://localhost.",
        "ar://127.0.0.1.",
    ]
    admitted_loc = []
    admitted_tr = []
    for u in payloads:
        ok_l, code_l = v.verify_wire_bytes(mk_card_with_link(u))
        ok_t, code_t = v.verify_wire_bytes(mk_card_with_transport("com.example.x", u))
        ok_tb, code_tb = v.verify_wire_bytes(mk_tb_stmt("com.example.x", u))
        if ok_l or ok_t or ok_tb:
            print(f"  [BYPASS!] {u!r}: LocatorUri={ok_l}({code_l if not ok_l else 'ADMIT'}), Card.transport={ok_t}({code_t if not ok_t else 'ADMIT'}), TB={ok_tb}({code_tb if not ok_tb else 'ADMIT'})")
        if ok_l:
            admitted_loc.append(u)
        if ok_t or ok_tb:
            admitted_tr.append(u)
    print(f"  Total LocatorUri bypasses: {len(admitted_loc)} -> {admitted_loc}")
    print(f"  Total Transport bypasses:  {len(admitted_tr)} -> {admitted_tr}")
    # Control: clean opaque custom:alice.example.com and ar://txid-abc123 ADMIT, while custom:localhost and custom:127.0.0.1 REFUSE!
    assert v.verify_wire_bytes(mk_card_with_link("custom:alice.example.com"))[0] is True
    assert v.verify_wire_bytes(mk_card_with_link("ar://txid-abc123"))[0] is True
    assert v.verify_wire_bytes(mk_card_with_link("custom:localhost")) == (False, "WIRE_STRING")
    assert v.verify_wire_bytes(mk_card_with_link("custom:127.0.0.1")) == (False, "WIRE_STRING")
    print("  H-S1-08 TESTED!\n")


def test_h_s1_09():
    print("=== H-S1-09: Path traversal, query-glued dots, empty port :/, IPv6 trailing slash & canonicalize, magnet x.pe, ssh://, age Bech32 ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # 1. Query-glued dot segments & %2f/%5c/%00
    bad_uris = [
        "https://example.com/..?x=1",
        "https://example.com/a/%2e%2e?x=1",
        "https://example.com/a%2fb",
        "https://example.com/a%2Fb",
        "https://example.com/a%5cb",
        "https://example.com/a%5Cb",
        "https://example.com/a%00b",
        "wss://relay.example.com/a%2fb",
        "custom://example.com/a%2fb",
        "custom://example.com/..?x=1",
        # 2. Empty port :/
        "https://example.com:/",
        "https://[2606:4700:4700::1111]:/",
        "wss://relay.example.com:/",
        "blossom://example.com:/" + "aa" * 32,
        # 4. Magnet x.pe / x.pe.0 / %ZZ
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&x.pe=127.0.0.1:6881",
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&x.pe.0=127.0.0.1:6881",
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=%ZZ",
    ]
    for u in bad_uris:
        ok, code = v.verify_wire_bytes(mk_card_with_link(u))
        if ok:
            print(f"  [BYPASS!] LocatorUri admitted {u!r}")
        assert not ok, f"Should have rejected {u!r}"
    # Check double-encoded %252e%252e%252f and %0d%0a
    for u in ["https://example.com/%252e%252e%252f", "https://example.com/%0d%0a"]:
        ok, code = v.verify_wire_bytes(mk_card_with_link(u))
        print(f"  Double-encoded/CRLF check {u!r}: ok={ok} ({code if not ok else 'ADMIT'})")

    # 3. IPv6 trailing slash & canonicalize_endpoint equivalence via verify_statement anti-rollback scope_key!
    assert v.verify_wire_bytes(mk_card_with_link("https://[2606:4700:4700::1111]/"))[0] is True
    assert v.verify_wire_bytes(mk_card_with_transport("ssh", "[2606:4700:4700:0::ABCD]:22/"))[0] is True
    assert v.verify_wire_bytes(mk_card_with_transport("ssh", "[2606:4700:4700::abcd]:22"))[0] is True
    # Verify via public verify_statement that [2606:4700:4700:0::ABCD]:22/ and [2606:4700:4700::abcd]:22 produce IDENTICAL subject_scope_key!
    k_own, k_g = mk_key("hs109-own"), mk_key("hs109-g")
    reg = {"txid": sl.sha256(b"r109").hex(), "vout": 0}
    opol = {"kind": "key", "pk": k_own["comp"]}
    tip_h = 750000
    tip_hash = sl.sha256(b"tip109").hex()
    b748, b749 = sl.sha256(b"b748-109").hex(), sl.sha256(b"b749-109").hex()
    nh = sv.make_name_history("id/alice", reg, opol, {"link": {"grant": k_g["xonly"]}}, first_height=748000, update_height=749000)
    nh["updates"][0]["block_hash"], nh["updates"][0]["block_time"] = b748, NOW - 1200000
    nh["updates"][1]["block_hash"], nh["updates"][1]["block_time"] = b749, NOW - 600000
    ch = sv.ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": tip_hash,
        "tip_header_time": NOW - 60, "tip_median_time_past": NOW - 120, "tip_first_sight": NOW - 30,
        "now": NOW, "clock_watermark": NOW - 60, "in_ibd": False, "txindex": True, "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip_hash}, "end": {"height": tip_h, "hash": tip_hash}},
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h, b748: 748000, b749: 749000},
        "block_times": {str(tip_h): NOW - 120}, "txs": {}, "names": {"id/alice": nh},
    })
    ed_pk = sl.ed25519_pubkey(sl.deterministic_ed25519_seed("hs109-ed"))
    iss = {"name": "id/alice", "registration": reg, "owner_policy": opol}
    st1 = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": iss,
        "statement_kind": "transport-binding",
        "subject": {"transport": "ssh", "endpoint": "[2606:4700:4700:0::ABCD]:22/", "key_alg": "ed25519", "key_hex": ed_pk},
        "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k_g["sk"]])
    st2 = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": iss,
        "statement_kind": "transport-binding",
        "subject": {"transport": "ssh", "endpoint": "[2606:4700:4700::abcd]:22", "key_alg": "ed25519", "key_hex": ed_pk},
        "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k_g["sk"]])
    r1 = v.verify_statement(st1, ch)
    r2 = v.verify_statement(st2, ch)
    assert r1.verdict == "ADMIT" and r2.verdict == "ADMIT"
    print(f"  IPv6 canonical scope keys equal?: {r1.details['subject_scope_key'] == r2.details['subject_scope_key']}")
    assert r1.details["subject_scope_key"] == r2.details["subject_scope_key"]

    # 5. ssh:// on non-ssh transport & age Bech32
    assert v.verify_wire_bytes(mk_card_with_transport("matrix", "ssh://example.com")) == (False, "WIRE_STRING")
    assert v.verify_wire_bytes(mk_card_with_transport("ssh", "ssh://example.com"))[0] is True
    good_age = sl.bech32_encode("age", b"\x11" * 32)
    bad_age_chk = good_age[:-1] + ("q" if good_age[-1] != "q" else "p")
    bad_age_len = sl.bech32_encode("age", b"\x11" * 16)
    assert v.verify_wire_bytes(mk_card_with_transport("age", good_age))[0] is True
    assert v.verify_wire_bytes(mk_card_with_transport("age", bad_age_chk)) == (False, "WIRE_STRING")
    assert v.verify_wire_bytes(mk_card_with_transport("age", bad_age_len)) == (False, "WIRE_STRING")
    print("  5. ssh:// non-ssh rejected & age 32B Bech32 checksum enforced (defended in code; SPEC-01:241(2b) & (3) prose contradiction/ambiguity)")
    print("  H-S1-09 TESTED!\n")


def test_h_s1_10():
    print("=== H-S1-10: WebAuthn https://localhost contradiction, sub.localhost RpIdStr, allowed_origins ===")
    v_prod = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES, allow_localhost_fido2=False)
    v_dev = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES, allow_localhost_fido2=True)
    p256_sk = sl.deterministic_p256_privkey("hs110-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)

    # 1. C-S1-01: https://localhost with allow_localhost_fido2=False vs True
    ac_loc = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://localhost", "nonce": "c" * 64, "issued_at": NOW - 10, "expires_at": NOW + 60,
        "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "rp_id": "localhost",
    }, [p256_sk], alg="fido2-es256", rp_id="localhost")
    ok_p, code_p = v_prod.verify_wire_bytes(sl.jcs_encode(ac_loc))
    ok_d, code_d = v_dev.verify_wire_bytes(sl.jcs_encode(ac_loc))
    print(f"  1. https://localhost: allow_localhost_fido2=False -> ({ok_p}, {code_p}), True -> ({ok_d}, {None if ok_d else code_d})")
    assert not ok_p and code_p == "WIRE_SIGNATURE"
    assert ok_d

    # 2. POSITIVE DEFECT: is_valid_rp_id("sub.localhost") returns True AND AuthEntry/DeviceEntry/Grant with rp_id="sub.localhost" ADMITS verify_wire_bytes!
    print(f"  2a. sl.is_valid_rp_id('sub.localhost') -> {sl.is_valid_rp_id('sub.localhost')}")
    assert sl.is_valid_rp_id("sub.localhost") is True  # BUG! SPEC-01:203 says "Subdomains of localhost are invalid."
    k_seal = mk_key("hs110-seal")
    ae_subloc = {
        "type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice",
        "salt": sl.sha256(b"s110").hex(), "label": "passkey",
        "alg": "fido2-es256", "key": p256_pk, "rp_id": "sub.localhost", "presence": "up",
        "seal": {"txid": sl.sha256(b"tx110").hex(), "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}},
    }
    ok_ae_sub, res_ae_sub = v_prod.verify_wire_bytes(sl.jcs_encode(ae_subloc))
    print(f"  2b. AuthEntry(rp_id='sub.localhost') via verify_wire_bytes -> ok={ok_ae_sub}")
    assert ok_ae_sub is True  # BUG! Passed both Step 8 RpIdStr AND Step 9b!
    # Check fido2_verify_entry on sub.localhost (defended in fido2_verify_entry!)
    ac_subloc = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://sub.localhost", "nonce": "d" * 64, "issued_at": NOW - 10, "expires_at": NOW + 60,
        "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "rp_id": "sub.localhost",
    }, [p256_sk], alg="fido2-es256", rp_id="sub.localhost")
    ok_ac_sub, code_ac_sub = v_dev.verify_wire_bytes(sl.jcs_encode(ac_subloc))
    print(f"  2c. AuthChallenge(rp_id='sub.localhost') via verify_wire_bytes(dev) -> ({ok_ac_sub}, {code_ac_sub})")
    assert not ok_ac_sub and code_ac_sub == "WIRE_SIGNATURE"

    # 3. Native allowed_origins & invalid allowed_origins handling
    try:
        sv.Tier1Verifier(allowed_fido2_origins=["https://example.com"])
        assert False, "Init should reject web origin in allowed_fido2_origins"
    except ValueError as e:
        print(f"  3a. Tier1Verifier(allowed_fido2_origins=['https://example.com']) raises ValueError: {e}")
    # Check verify_statement with invalid executor_cfg.allowed_fido2_origins -> WIRE_SIGNATURE (never exception!)
    k_g = mk_key("hs110-g")
    k_own = mk_key("hs110-own")
    dummy_st = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": {"txid": "11" * 32, "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}},
        "statement_kind": "profile-section", "subject": {"section_kind": "example.com/bio"},
        "body_sha256": "22" * 32, "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k_g["sk"]])
    dummy_ch = sv.ChainView({"network": "main", "genesis": GENESIS, "tip_height": 750000, "tip_hash": "00" * 32, "now": NOW})
    res_bad_cfg = v_prod.verify_statement(dummy_st, dummy_ch, executor_cfg={"allowed_fido2_origins": ["https://example.com"]})
    assert res_bad_cfg.verdict == "REFUSE" and res_bad_cfg.refusal_code == "WIRE_SIGNATURE"
    # Check executor_cfg={"expected_rp_id": "sub.localhost"} -> NOT caught by _invalid_origin_config (because is_valid_rp_id("sub.localhost") is True!)
    res_sub_cfg = v_prod.verify_statement(dummy_st, dummy_ch, executor_cfg={"expected_rp_id": "sub.localhost"})
    print(f"  3b. verify_statement w/ executor_cfg.expected_rp_id='sub.localhost': {res_sub_cfg.verdict}/{res_sub_cfg.refusal_code} (control bad rp_id='bad': {v_prod.verify_statement(dummy_st, dummy_ch, executor_cfg={'expected_rp_id': 'bad'}).refusal_code})")

    # Check native android:apk-key-hash:... origin
    v_nat = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES, allowed_fido2_origins=["android:apk-key-hash:abc123"])
    digest = sl.sha256(b"nat-msg")
    ent = sl.fido2_sign_entry("fido2-es256", digest, p256_sk, "example.com", origin="android:apk-key-hash:abc123")
    ok_nat, _ = sl.fido2_verify_entry("fido2-es256", digest, ent["pk"], ent["sig"], ent["authenticator_data_hex"], ent["client_data_hex"], "example.com", allowed_origins=["android:apk-key-hash:abc123"])
    assert ok_nat is True
    # Check verify_wire_bytes with invalid allowed_fido2_origins kwarg (does NOT fail closed WIRE_SIGNATURE on a valid web-origin FIDO2 object!)
    ac_web = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://example.com", "nonce": "e" * 64, "issued_at": NOW - 10, "expires_at": NOW + 60,
        "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "rp_id": "example.com",
    }, [p256_sk], alg="fido2-es256", rp_id="example.com")
    ok_wbad, code_wbad = v_prod.verify_wire_bytes(sl.jcs_encode(ac_web), allowed_fido2_origins=["https://evil.example"])
    print(f"  3c. verify_wire_bytes(..., allowed_fido2_origins=['https://evil.example']): ok={ok_wbad}")
    print("  H-S1-10 TESTED!\n")


def test_h_s1_11():
    print("=== H-S1-11: clientDataJSON I-JSON & authenticatorData Deterministic CBOR edge cases ===")
    p256_sk = sl.deterministic_p256_privkey("hs111-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    digest = sl.sha256(b"hs111-digest")
    chal = sl.base64url_nopad(digest)
    rp_id = "example.com"

    def verify_custom(cd_bytes: bytes, ad_bytes: bytes) -> bool:
        sig = sl.p256_sign_low_s(sl.sha256(ad_bytes + sl.sha256(cd_bytes)), p256_sk)
        ok, _ = sl.fido2_verify_entry("fido2-es256", digest, p256_pk, sig, ad_bytes.hex(), cd_bytes.hex(), rp_id)
        return ok

    good_ad = sl.fido2_make_authenticator_data(rp_id, flags=0x05)
    good_cd = f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com"}}'.encode()
    assert verify_custom(good_cd, good_ad) is True

    # I-JSON clientDataJSON edge cases
    ijson_cases = [
        ("0e1000", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","x":0e1000}}'.encode(), False),
        ("-0.0e-1000", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","x":-0.0e-1000}}'.encode(), False),
        ("0e999", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","x":0e999}}'.encode(), True),
        ("underflow_0.000..1", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","x":0.{"0"*350}1}}'.encode(), False),
        ("above_2p53_frac", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","x":9007199254740991.00000000000000001}}'.encode(), False),
        ("crossOrigin_null", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","crossOrigin":null}}'.encode(), False),
        ("crossOrigin_0", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","crossOrigin":0}}'.encode(), False),
        ("crossOrigin_str_false", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","crossOrigin":"false"}}'.encode(), False),
        ("crossOrigin_false", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","crossOrigin":false}}'.encode(), True),
        ("topOrigin_null", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","topOrigin":null}}'.encode(), False),
        ("topOrigin_empty", f'{{"type":"webauthn.get","challenge":"{chal}","origin":"https://example.com","topOrigin":""}}'.encode(), False),
    ]
    for label, cd_b, want in ijson_cases:
        got = verify_custom(cd_b, good_ad)
        print(f"  I-JSON {label}: got={got}, want={want}")
        assert got == want, f"Mismatch on I-JSON {label}: got {got}, want {want}"

    # CBOR authenticatorData edge cases
    def mk_ad_ext(ext: bytes, flags: int = 0x85) -> bytes:
        return sl.fido2_make_authenticator_data(rp_id, flags=flags, extensions_cbor=ext)

    # Tag2(2^64) = c2 49 01 0000000000000000, f32(2^64) = fa 5f800000 (bytewise c2 < fa)
    tag2_2p64 = bytes.fromhex("c249010000000000000000")
    f32_2p64 = b"\xfa" + struct.pack(">f", float(2**64))
    f64_2p64 = b"\xfb" + struct.pack(">d", float(2**64))
    # Depth 16 vs 17 counting MT 6 tags (root map=1, 15 nested tags + value=16 OK; 16 nested tags + array=17 FAIL)
    d16_ok = b"\xa1\x01" + (b"\xc6" * 14) + b"\x80"  # map(1) -> 14 tags (15) -> empty array (16)
    d17_bad = b"\xa1\x01" + (b"\xc6" * 15) + b"\x80"  # map(1) -> 15 tags (16) -> empty array (17)
    d16_tag_only_ok = b"\xa1\x01" + (b"\xc6" * 15) + b"\x00"  # map(1) -> 15 tags (16) -> int(0)
    d17_tag_only_bad = b"\xa1\x01" + (b"\xc6" * 16) + b"\x00"  # map(1) -> 16 tags (17) -> int(0)
    cbor_cases = [
        ("dup_0_and_f16_neg0", b"\xa2\x00\x01\xf9\x80\x00\x02", False),
        ("dup_f16_pos0_neg0", b"\xa2\xf9\x00\x00\x01\xf9\x80\x00\x02", False),
        ("dup_tag2_f32_2p64", b"\xa2" + tag2_2p64 + b"\x01" + f32_2p64 + b"\x02", False),
        ("noncanon_f64_2p64", b"\xa1" + f64_2p64 + b"\x01", False),
        ("dup_two_f16_nan", b"\xa2\xf9\x7e\x00\x01\xf9\x7e\x00\x02", False),
        ("noncanon_f16_nan", b"\xa1\xf9\x7e\x01\x01", False),
        ("canon_f16_nan", b"\xa1\xf9\x7e\x00\x01", True),
        ("tag2_non_bstr", b"\xa1\x01\xc2\x00", False),
        ("tag2_8B", b"\xa1\x01\xc2\x48" + b"\xff" * 8, False),
        ("tag2_leading_zero", b"\xa1\x01\xc2\x49\x00" + b"\xff" * 8, False),
        ("tag2_valid_9B", b"\xa1\x01" + tag2_2p64, True),
        ("depth16_arr_ok", d16_ok, True),
        ("depth17_arr_bad", d17_bad, False),
        ("depth16_tag_ok", d16_tag_only_ok, True),
        ("depth17_tag_bad", d17_tag_only_bad, False),
        ("rfc8949_24_before_neg1_ok", b"\xa2\x18\x18\x01\x20\x02", True),
        ("ctap2_neg1_before_24_bad", b"\xa2\x20\x02\x18\x18\x01", False),
    ]
    for label, ext, want in cbor_cases:
        got = verify_custom(good_cd, mk_ad_ext(ext))
        print(f"  CBOR {label}: got={got}, want={want}")
        assert got == want, f"Mismatch on CBOR {label}: got {got}, want {want}"

    # Check BE==0 && BS==1 (flags = 0x15: UP=1, UV=4, BE=0, BS=0x10)
    got_bebs = verify_custom(good_cd, sl.fido2_make_authenticator_data(rp_id, flags=0x15))
    print(f"  BE=0 && BS=1 (flags=0x15): got={got_bebs} (SPEC-01:85 does not reject BE=0&&BS=1)")
    print("  H-S1-11 TESTED!\n")


def test_h_s1_13_and_nb_s1_03():
    print("=== H-S1-13 & NB-S1-03: SL-IDEN-003 dormant pins, AuthEntry/DeviceEntry in U, auth-challenge vs upgrade, manifest.sets={} ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    tip_h = 750000
    tip_hash = sl.sha256(b"tip113").hex()
    b748, b749 = sl.sha256(b"b748-113").hex(), sl.sha256(b"b749-113").hex()

    def mk_chain(names_map: dict, txs_map: dict | None = None, manifests_map: dict | None = None):
        return sv.ChainView({
            "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": tip_hash,
            "tip_header_time": NOW - 60, "tip_median_time_past": NOW - 120, "tip_first_sight": NOW - 30,
            "now": NOW, "clock_watermark": NOW - 60, "in_ibd": False, "txindex": True, "node_reachable": True,
            "best_header_height": tip_h,
            "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip_hash}, "end": {"height": tip_h, "hash": tip_hash}},
            "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
            "blocks": {tip_hash: tip_h, b748: 748000, b749: 749000},
            "block_times": {str(tip_h): NOW - 120},
            "txs": txs_map or {}, "names": names_map,
            **({"manifests": manifests_map} if manifests_map else {}),
        })

    def mk_nh(name, reg, opol, val):
        nh = sv.make_name_history(name, reg, opol, val, first_height=748000, update_height=749000)
        nh["updates"][0]["block_hash"], nh["updates"][0]["block_time"] = b748, NOW - 1200000
        nh["updates"][1]["block_hash"], nh["updates"][1]["block_time"] = b749, NOW - 600000
        return nh

    # --- 1. POSITIVE DEFECT (H-S1-13 Item 1): 2-key dormant pin {K_own, K_auth} bypasses SL-IDEN-003! ---
    k_own = mk_key("h113-1-own")
    k_auth = mk_key("h113-1-auth")
    k_seal = mk_key("h113-1-seal")
    reg1 = {"txid": sl.sha256(b"r113-1").hex(), "vout": 0}
    opol1 = {"kind": "key", "pk": k_own["comp"]}
    dormant_2key = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted([k_own["xonly"], k_auth["xonly"]])})).hex()
    seal_tx1 = sl.sha256(b"stx113-1").hex()
    seal_spk1, _ = sl.compile_script_policy({"kind": "key", "pk": k_seal["comp"]})
    auth_ent = {
        "type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice",
        "salt": sl.sha256(b"asalt1").hex(), "label": "login", "key": k_auth["xonly"],
        "seal": {"txid": seal_tx1, "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}},
    }
    aroot, aproofs = sl.build_salted_set_merkle([auth_ent], depth=16, mask_seed=sl.sha256(b"amask1"))
    ahead = {"type": "seallink-set-head/1", "network": "main", "owner": "id/alice", "set_kind": "auth", "seq": 1, "merkle_root": aroot}
    aproof = {"head": ahead, "entry": auth_ent, "proof": aproofs[sl.signing_digest(auth_ent).hex()]}
    man1 = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ahead)}}}
    ch1 = mk_chain(
        {"id/alice": mk_nh("id/alice", reg1, opol1, {"link": {"cred": {"p": dormant_2key}}, "m": {"h": sl.content_addr(man1), "s": 1}})},
        {seal_tx1: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"in1").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": seal_spk1.hex(), "value_sat": 1000}}}},
    )
    nonce1 = sl.sha256(b"n113-1").hex()
    j1 = sv.FencedJournal.from_dict({
        "journal_id": sl.sha256(b"j113-1").hex(),
        "auth_nonces": {nonce1: {"purpose": "auth-challenge", "service_id": "https://svc.example", "issued_at": NOW - 10, "expires_at": NOW + 60}},
    }, default_chain_scope=("main", GENESIS))
    chal1 = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://svc.example", "name": "id/alice", "nonce": nonce1,
        "issued_at": NOW - 10, "expires_at": NOW + 60, "auth_alg": "bip340", "auth_pubkey": k_auth["xonly"],
    }, [k_auth["sk"]])
    r_1a = v.verify_auth_challenge(chal1, ch1, j1, "https://svc.example", {"id/alice": man1}, auth_proof=aproof)
    print(f"  1a. H-S1-13(1) 2-key dormant pin {{K_own, K_auth}} via verify_auth_challenge: {r_1a.verdict}/{r_1a.refusal_code}")
    assert r_1a.verdict == "ADMIT"
    # Control: 1-key dormant pin {K_auth} IS caught -> NAME_VALUE_INVALID!
    dormant_1key = sl.sha256(sl.jcs_encode({"m": 1, "pks": [k_auth["xonly"]]})).hex()
    ch1_ctrl = mk_chain(
        {"id/alice": mk_nh("id/alice", reg1, opol1, {"link": {"cred": {"p": dormant_1key}}, "m": {"h": sl.content_addr(man1), "s": 1}})},
        {seal_tx1: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"in1").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": seal_spk1.hex(), "value_sat": 1000}}}},
    )
    j1_ctrl = sv.FencedJournal.from_dict({
        "journal_id": sl.sha256(b"j113-1c").hex(),
        "auth_nonces": {nonce1: {"purpose": "auth-challenge", "service_id": "https://svc.example", "issued_at": NOW - 10, "expires_at": NOW + 60}},
    }, default_chain_scope=("main", GENESIS))
    r_1c = v.verify_auth_challenge(chal1, ch1_ctrl, j1_ctrl, "https://svc.example", {"id/alice": man1}, auth_proof=aproof)
    assert r_1c.verdict == "REFUSE" and r_1c.refusal_code == "NAME_VALUE_INVALID"

    # --- 2. H-S1-13 Item 2: n=9 owner_policy 3-key subset dormant pin skipped (polynomial bound) ---
    ks9 = [mk_key(f"h113-9-{i}") for i in range(9)]
    opol9 = {"kind": "multisig", "m": 5, "pks": sorted(k["comp"] for k in ks9)}
    dormant_3of9 = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted(k["xonly"] for k in ks9[:3])})).hex()
    ch9 = mk_chain({"id/bob": mk_nh("id/bob", reg1, opol9, {"link": {"cred": {"p": dormant_3of9}}})})
    nrec9, nerr9 = v.resolve_name("id/bob", ch9)
    print(f"  2. H-S1-13(2) 3-key subset of 9-key owner_policy dormant pin: nerr={nerr9} (control: 2-key subset -> ", end="")
    dormant_2of9 = sl.sha256(sl.jcs_encode({"m": 1, "pks": sorted(k["xonly"] for k in ks9[:2])})).hex()
    ch9c = mk_chain({"id/bob": mk_nh("id/bob", reg1, opol9, {"link": {"cred": {"p": dormant_2of9}}})})
    _, nerr9c = v.resolve_name("id/bob", ch9c)
    print(f"{nerr9c})")
    assert nerr9 is None and nerr9c == "NAME_VALUE_INVALID"

    # --- 3. H-S1-13 Item 3: Duplicate dormant {"p": H} across two roles rejected at resolve_name ---
    k_x = mk_key("h113-3-x")
    dup_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": [k_x["xonly"]]})).hex()
    ch_dup = mk_chain({"id/carol": mk_nh("id/carol", reg1, opol1, {"link": {"grant": {"p": dup_h}, "cred": {"p": dup_h}}})})
    _, err_dup = v.resolve_name("id/carol", ch_dup)
    assert err_dup == "NAME_VALUE_INVALID"
    print(f"  3. H-S1-13(3) Duplicate dormant pin across two roles: {err_dup} (defended)")

    # --- 4. H-S1-13 Item 4: auth-challenge colliding key + spent seal (SPEC-03:196 prose vs code order!) ---
    # AuthEntry key == k_own (SL-IDEN-003 collision) AND entry.seal is SPENT!
    auth_ent_col = {**auth_ent, "key": k_own["xonly"]}
    aroot_c, aproofs_c = sl.build_salted_set_merkle([auth_ent_col], depth=16, mask_seed=sl.sha256(b"amask-c"))
    ahead_c = {**ahead, "merkle_root": aroot_c}
    aproof_c = {"head": ahead_c, "entry": auth_ent_col, "proof": aproofs_c[sl.signing_digest(auth_ent_col).hex()]}
    man_c = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ahead_c)}}}
    spend_tx = sl.sha256(b"spend-c").hex()
    ch_col = mk_chain(
        {"id/alice": mk_nh("id/alice", reg1, opol1, {"m": {"h": sl.content_addr(man_c), "s": 1}})},
        {
            seal_tx1: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"in1").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": seal_spk1.hex(), "value_sat": 1000, "spent_by_txid": spend_tx}}},
            spend_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(seal_tx1, 0)], "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 500}}},
        },
    )
    j_col = sv.FencedJournal.from_dict({
        "journal_id": sl.sha256(b"j113-4").hex(),
        "auth_nonces": {nonce1: {"purpose": "auth-challenge", "service_id": "https://svc.example", "issued_at": NOW - 10, "expires_at": NOW + 60}},
    }, default_chain_scope=("main", GENESIS))
    chal_col = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://svc.example", "name": "id/alice", "nonce": nonce1,
        "issued_at": NOW - 10, "expires_at": NOW + 60, "auth_alg": "bip340", "auth_pubkey": k_own["xonly"],
    }, [k_own["sk"]])
    r_col = v.verify_auth_challenge(chal_col, ch_col, j_col, "https://svc.example", {"id/alice": man_c}, auth_proof=aproof_c)
    print(f"  4. H-S1-13(4) auth-challenge colliding key + spent seal: {r_col.verdict}/{r_col.refusal_code}, writes={len(j_col.entries)} (SPEC-03:196 lists seal before SL-IDEN-003)")
    assert r_col.refusal_code == "NAME_VALUE_INVALID" and len(j_col.entries) == 0

    # --- 5. H-S1-13 Item 5: manifest.sets = {} (omitted from manifest-head!) ---
    man_empty_sets = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1, "sets": {}}
    # Check if manifest schema even allows sets: {}!
    ok_mes, code_mes = v.verify_wire_bytes(sl.jcs_encode(man_empty_sets))
    print(f"  5. H-S1-13(5) manifest with sets={{}}: verify_wire_bytes -> ({ok_mes}, {code_mes if not ok_mes else 'ADMIT'})")
    if ok_mes:
        ch_es = mk_chain({"id/alice": mk_nh("id/alice", reg1, opol1, {"m": {"h": sl.content_addr(man_empty_sets), "s": 1}})})
        j_es = sv.FencedJournal(sl.sha256(b"jes").hex(), chain_scope=("main", GENESIS))
        n_es, _ = v.resolve_name("id/alice", ch_es)
        m_es, merr_es = v.resolve_manifest("id/alice", n_es, {"id/alice": man_empty_sets}, ch_es, j_es, record_head=True)
        print(f"     resolve_manifest(sets={{}}): merr={merr_es}, journal entry={j_es.entries[-1]['body'] if j_es.entries else None}")
        assert merr_es is None and "sets" not in j_es.entries[-1]["body"]

    # --- 6. BRAND-NEW BUG NB-S1-03: SL-IDEN-003 bypass in verify_statement when:
    #        (a) manifest.role_policies.cred shares a key with statement's revealed link.grant {"p": H}!
    #        (b) manifest.service.receipt_key shares a key with statement's revealed link.grant {"p": H} when manifest is in chain.manifests! ---
    k1, k2, k3 = mk_key("nb03-k1"), mk_key("nb03-k2"), mk_key("nb03-k3")
    grant_pol = {"m": 1, "pks": sorted([k1["xonly"], k2["xonly"]])}
    cred_pol = {"m": 1, "pks": sorted([k2["xonly"], k3["xonly"]])}  # shares k2!
    h_grant = sl.sha256(sl.jcs_encode(grant_pol)).hex()
    h_cred = sl.sha256(sl.jcs_encode(cred_pol)).hex()
    man_rp = {
        "type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
        "role_policies": {"cred": cred_pol},
    }
    ch_nb3a = mk_chain({"id/alice": mk_nh("id/alice", reg1, opol1, {
        "link": {"grant": {"p": h_grant}, "cred": {"p": h_cred}},
        "m": {"h": sl.content_addr(man_rp), "s": 1},
    })})
    st_nb3a = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": reg1, "owner_policy": opol1},
        "statement_kind": "profile-section", "subject": {"section_kind": "example.com/bio"},
        "body_sha256": sl.sha256(b"bio").hex(), "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k1["sk"]], policy_pks=grant_pol["pks"], m=1)
    r_nb3a = v.verify_statement(st_nb3a, ch_nb3a, owner_manifest=man_rp)
    print(f"  6a. [BRAND-NEW NB-S1-03a] verify_statement w/ link.grant([k1,k2]) sharing k2 w/ manifest.role_policies.cred([k2,k3]): {r_nb3a.verdict}/{r_nb3a.refusal_code}")
    assert r_nb3a.verdict == "ADMIT", "Expected NB-S1-03a bypass!"

    # Control for NB-S1-03a: if manifest ALSO includes role_policies.grant, resolve_manifest catches the exact same collision!
    man_rp_ctrl = {**man_rp, "role_policies": {"cred": cred_pol, "grant": grant_pol}}
    ch_nb3a_c = mk_chain({"id/alice": mk_nh("id/alice", reg1, opol1, {
        "link": {"grant": {"p": h_grant}, "cred": {"p": h_cred}},
        "m": {"h": sl.content_addr(man_rp_ctrl), "s": 1},
    })})
    assert v.verify_statement(st_nb3a, ch_nb3a_c, owner_manifest=man_rp_ctrl).refusal_code == "NAME_VALUE_INVALID"

    # NB-S1-03b: manifest in chain.manifests (not presented_manifests) with service.receipt_key == k2!
    man_rcp = {
        "type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
        "service": {"service_type": "mail", "actions": [], "endpoint": "https://alice.example/mail", "receipt_key": k2["xonly"]},
    }
    m_rcp_h = sl.content_addr(man_rcp)
    ch_nb3b = mk_chain(
        {"id/alice": mk_nh("id/alice", reg1, opol1, {"link": {"grant": {"p": h_grant}}, "m": {"h": m_rcp_h, "s": 1}})},
        manifests_map={m_rcp_h: man_rcp},
    )
    r_nb3b_chain = v.verify_statement(st_nb3a, ch_nb3b)
    r_nb3b_pres = v.verify_statement(st_nb3a, ch_nb3b, owner_manifest=man_rcp)
    print(f"  6b. [BRAND-NEW NB-S1-03b] verify_statement receipt_key collision: via chain.manifests -> {r_nb3b_chain.verdict}/{r_nb3b_chain.refusal_code}, via owner_manifest -> {r_nb3b_pres.verdict}/{r_nb3b_pres.refusal_code}")
    assert r_nb3b_chain.verdict == "ADMIT" and r_nb3b_pres.refusal_code == "NAME_VALUE_INVALID"
    print("  H-S1-13 & NB-S1-03 TESTED!\n")


if __name__ == "__main__":
    test_h_s1_08()
    test_h_s1_09()
    test_h_s1_10()
    test_h_s1_11()
    test_h_s1_13_and_nb_s1_03()
    print("SCRIPT 3 DONE!")
