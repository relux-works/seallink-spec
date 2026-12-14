"""Phase-2 Public-API Verification for H-S1-04, H-S1-05, H-S1-06, H-S1-07."""
import copy
import json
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


def test_h_s1_04():
    print("=== H-S1-04: allow_untyped ClauseObject wire-pipeline precedence & typed confusion ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # 1. 70 KB untyped buffers with Step 2a/2c/3/4b/4c errors
    big = "a" * 70000
    cases_70k = [
        ("70KB_null", f'{{"a":null,"text":"{big}"}}'.encode(), "WIRE_VALUE"),
        ("70KB_dup", f'{{"text":"a","text":"{big}"}}'.encode(), "WIRE_DUPLICATE"),
        ("70KB_trailing_space", f'{{"text":"{big}"}} '.encode(), "WIRE_JSON"),
        ("70KB_NaN", f'{{"a":NaN,"text":"{big}"}}'.encode(), "WIRE_JSON"),
        ("70KB_float", f'{{"a":1.5,"text":"{big}"}}'.encode(), "WIRE_NUMBER"),
        ("70KB_tab", f'{{"text":"{big}\\t"}}'.encode(), "WIRE_STRING"),
        ("70KB_malformed_num", f'{{"a":01,"text":"{big}"}}'.encode(), "WIRE_NUMBER"),
    ]
    for name, raw, expected_step_order in cases_70k:
        ok, code = v.verify_wire_bytes(raw, allow_untyped=True)
        print(f"  {name}: got ({ok}, {code}) [canonical Steps 2-4 would be {expected_step_order}]")
        assert not ok

    # Check specific defects confirmed: null, dup, trailing_space, NaN, float ALL returned WIRE_SIZE instead of Step 2-4 codes!
    assert v.verify_wire_bytes(f'{{"a":null,"text":"{big}"}}'.encode(), allow_untyped=True) == (False, "WIRE_SIZE")
    assert v.verify_wire_bytes(f'{{"text":"a","text":"{big}"}}'.encode(), allow_untyped=True) == (False, "WIRE_SIZE")
    assert v.verify_wire_bytes(f'{{"text":"{big}"}} '.encode(), allow_untyped=True) == (False, "WIRE_SIZE")
    assert v.verify_wire_bytes(f'{{"a":NaN,"text":"{big}"}}'.encode(), allow_untyped=True) == (False, "WIRE_SIZE")
    assert v.verify_wire_bytes(f'{{"a":1.5,"text":"{big}"}}'.encode(), allow_untyped=True) == (False, "WIRE_SIZE")
    # Control: when <= 65536 bytes, those exact errors return their canonical Step 2-4 codes!
    assert v.verify_wire_bytes(b'{"a":null,"text":"ok"}', allow_untyped=True) == (False, "WIRE_VALUE")
    assert v.verify_wire_bytes(b'{"text":"a","text":"b"}', allow_untyped=True) == (False, "WIRE_DUPLICATE")
    assert v.verify_wire_bytes(b'{"text":"ok"} ', allow_untyped=True) == (False, "WIRE_JSON")
    assert v.verify_wire_bytes(b'{"a":NaN,"text":"ok"}', allow_untyped=True) == (False, "WIRE_JSON")
    assert v.verify_wire_bytes(b'{"a":1.5,"text":"ok"}', allow_untyped=True) == (False, "WIRE_NUMBER")

    # 2. SPEC-01:21 vs SPEC-01:201 LF-with-unknown-member contradiction
    ok_lf_u, code_lf_u = v.verify_wire_bytes(b'{"extra":1,"text":"a\\nb"}', allow_untyped=True)
    ok_lf_unsort, code_lf_unsort = v.verify_wire_bytes(b'{"text":"a\\nb","extra":1}', allow_untyped=True)
    ok_lf_f, code_lf_f = v.verify_wire_bytes(b'{"extra":1,"text":"a\\nb"}', allow_untyped=False)
    print(f"  extra+LF (allow_untyped=True): {code_lf_u} (SPEC-01:21 says WIRE_STRING, SPEC-01:201 says WIRE_MEMBER)")
    print(f"  extra+LF unsorted (allow_untyped=True): {code_lf_unsort}")
    print(f"  extra+LF (allow_untyped=False): {code_lf_f}")
    assert code_lf_u == "WIRE_MEMBER"
    assert code_lf_unsort == "WIRE_NOT_CANONICAL"
    assert code_lf_f == "WIRE_STRING"

    # 3. Typed object passed to verify_wire_bytes(..., allow_untyped=True)
    card = {
        "type": "seallink-card/1",
        "network": "main",
        "name": "id/alice",
        "seq": 1,
        "kind": "person",
        "display": "Alice",
        "transports": [],
        "relays": [],
        "role": "engineer",
        "contact": "alice@example.org",
        "replaces": 0,
    }
    ok_card, res_card = v.verify_wire_bytes(sl.jcs_encode(card), allow_untyped=True)
    print(f"  seallink-card/1 via verify_wire_bytes(allow_untyped=True): ok={ok_card}, type={res_card.get('type') if isinstance(res_card, dict) else res_card}")
    assert ok_card and res_card["type"] == "seallink-card/1"

    # 4. 100 KB valid seallink-grant/1 passed via verify_wire_bytes(allow_untyped=True)
    k_iss = mk_key("hs104-iss")
    k_own = mk_key("hs104-own")
    k_exe = mk_key("hs104-exe")
    k_rcp = mk_key("hs104-rcp")
    grant_p = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "registration": {"txid": sl.sha256(b"r104").hex(), "vout": 0},
            "owner_policy": {"kind": "key", "pk": k_own["comp"]},
            "role_policy": {"m": 1, "pks": [k_iss["xonly"]]},
        },
        "recipient": {"mode": "key", "key": k_rcp["xonly"]},
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:work"}],
        "not_before_height": 749000,
        "not_after_height": 749010,
        "recent_block": sl.sha256(b"b749000").hex(),
        "revocation": {"mode": "window_only"},
        "terms_text": "T" * 65500,
    }
    # Make >65536B valid grant cleanly within schema bounds
    grant_p["terms_text"] = "T" * 100
    grant_p["capabilities"] = [
        {
            "action": "mail/list",
            "target": f"mailbox:id/alice:box-{i}",
            "where": {"folder": {"in": sorted(f"folder-{i:02d}-{j:03d}-" + "x" * 100 for j in range(15))}},
        }
        for i in range(45)
    ]
    grant_env = sl.sign_envelope(grant_p, [k_iss["sk"]])
    grant_raw = sl.jcs_encode(grant_env)
    print(f"  Valid grant size={len(grant_raw)} bytes")
    assert len(grant_raw) > 65536
    ok_g, res_g = v.verify_wire_bytes(grant_raw, allow_untyped=True)
    print(f"  >65536B valid grant via allow_untyped=True: ok={ok_g}, err={None if ok_g else res_g}")
    assert ok_g, f"100KB grant failed: {res_g}"

    # 5. >1MiB untyped buffer with allow_untyped=True STILL parsed by json.loads BEFORE Step 1 check!
    over_1m = b'{"a":1,"text":"' + b"x" * 1050000 + b'"}'
    ok_1m, code_1m = v.verify_wire_bytes(over_1m, allow_untyped=True)
    assert not ok_1m and code_1m == "WIRE_SIZE"
    print("  H-S1-04 TESTED!\n")


def test_h_s1_05():
    print("=== H-S1-05: Step 6 vs 7b, 7b crashes, Step 9a delegate skip, MigrationExportBundle & Ticket ===")
    v_core = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules={"core"})

    # 1. Step 6 expected_type vs Step 7b ACTION_UNSUPPORTED
    k = mk_key("hs105-sopen")
    sopen = sl.sign_envelope({
        "type": "seallink-session-open/1",
        "network": "main",
        "genesis": GENESIS,
        "grant_id": sl.sha256(b"g105").hex(),
        "executor": {"name": "id/exe", "key": k["xonly"]},
        "op": "open",
        "nonce": sl.sha256(b"n105").hex()[:32],
        "iat": NOW - 10,
        "exp": NOW + 60,
        "expires_at": NOW + 600,
    }, [k["sk"]])
    sopen_raw = sl.jcs_encode(sopen)
    assert v_core.verify_wire_bytes(sopen_raw, expected_type="seallink-grant/1") == (False, "WIRE_TYPE")
    assert v_core.verify_wire_bytes(sopen_raw) == (False, "ACTION_UNSUPPORTED")
    print("  1. Step 6 expected_type precedes Step 7b: VERIFIED (WIRE_TYPE vs ACTION_UNSUPPORTED)")

    # 2. Step 7b pre-schema hostile types (zero crashes!)
    hostile_7b = [
        {"type": "seallink-journal-entry/1", "kind": "nonce", "body": "x"},
        {"type": "seallink-journal-entry/1", "kind": "reservation", "body": {"reservations": [123]}},
        {"type": "seallink-journal-entry/1", "kind": "settlement", "body": {"settlements": "bad"}},
        {"payload": {"type": "seallink-receipt/1", "settlements": "bad"}},
        {"payload": {"type": "seallink-receipt/1", "settlements": [123]}},
    ]
    for obj in hostile_7b:
        ok, code = v_core.verify_wire_bytes(sl.jcs_encode(obj))
        assert not ok and code == "WIRE_MEMBER", f"Unexpected {code} for {obj}"
    print("  2. Step 7b pre-schema hostile types: VERIFIED (all WIRE_MEMBER, zero crashes)")

    # 3. Step 9a delegate.groups[].template.capabilities[].where skipped when webauthn-fido2 disabled
    k_iss, k_own, k_exe, k_rcp, k_del, k_seal = [mk_key(f"hs105-d-{i}") for i in range(6)]
    del_grant = sl.sign_envelope({
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "registration": {"txid": sl.sha256(b"r105d").hex(), "vout": 0},
            "owner_policy": {"kind": "key", "pk": k_own["comp"]},
            "role_policy": {"m": 1, "pks": [k_iss["xonly"]]},
        },
        "recipient": {"mode": "key", "key": k_rcp["xonly"]},
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "capabilities": [{"action": "custom/op", "target": "t:1", "where": {"authenticator_data_hex": {"eq": "abc"}}}],
        "not_before_height": 749000,
        "not_after_height": 749010,
        "recent_block": sl.sha256(b"b105d").hex(),
        "revocation": {"mode": "seal", "construction": "W", "kind": "revocable", "seal": {"txid": sl.sha256(b"s105d").hex(), "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}}},
        "delegate": {
            "key": k_del["xonly"],
            "child_seal_key": k_seal["comp"],
            "pools": [],
            "groups": [{
                "ranges": [{"txid": sl.sha256(b"rng1").hex(), "first": 0, "count": 1, "script_policy": {"kind": "key", "pk": k_seal["comp"]}}],
                "template": {
                    "executor": {"name": "id/exe", "key": k_exe["xonly"]},
                    "recipient_rule": {"mode": "exact_key", "key": k_rcp["xonly"]},
                    "capabilities": [{"action": "custom/op", "target": "t:1", "where": {"authenticator_data_hex": {"eq": "abc"}}}],
                    "notary_mode": "none",
                },
            }],
        },
    }, [k_iss["sk"]])
    ok_dg, res_dg = v_core.verify_wire_bytes(sl.jcs_encode(del_grant))
    assert ok_dg, f"Step 9a false refusal on delegate where: {res_dg}"
    print("  3. Step 9a delegate.groups[].template.capabilities[].where skip: VERIFIED (ADMIT)")

    # 4. MigrationExportBundle in mode="stage": test tampered sigs, tampered guardian_approvals,
    #    AND test disabled webauthn-fido2 FIDO2 statement + illegal ScriptPolicy + SSRF locator in mode="stage"!
    v_mig = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules={"core", "service-migration"})
    k_src_own, k_src_rcp, k_dst_own, k_h_own, k_g1 = [mk_key(f"hs105-m-{i}") for i in range(5)]
    src_reg = {"txid": sl.sha256(b"sreg105").hex(), "vout": 0}
    dst_reg = {"txid": sl.sha256(b"dreg105").hex(), "vout": 0}
    h_reg = {"txid": sl.sha256(b"hreg105").hex(), "vout": 0}
    src_pin = {"name": "id/src", "registration": src_reg, "owner_policy": {"kind": "key", "pk": k_src_own["comp"]}}
    dst_pin = {"name": "id/dst", "registration": dst_reg, "owner_policy": {"kind": "key", "pk": k_dst_own["comp"]}}
    h_pin = {"name": "id/holder", "registration": h_reg, "owner_policy": {"kind": "key", "pk": k_h_own["comp"]}}
    src_man = {
        "type": "seallink-manifest/1", "network": "main", "owner": "id/src", "seq": 1,
        "service": {"service_type": "mail", "actions": ["mail/list"], "endpoint": "https://src.example/api", "receipt_key": k_src_rcp["xonly"]},
    }
    mid = sl.sha256(b"mig105").hex()
    inv = {
        "migration_id": mid, "holder_name": "id/holder", "service_type": "mail", "label": "work",
        "items": [],
    }
    inv_sha = sl.sha256(sl.jcs_encode(inv)).hex()
    j_src_commit = sl.journal_commit_init(sl.sha256(b"jsrc").hex(), "main", GENESIS)
    mig_env = sl.sign_envelope({
        "type": "seallink-migration/1", "network": "main", "genesis": GENESIS,
        "migration_id": mid, "holder": h_pin, "service_type": "mail", "label": "work",
        "source_executor": src_pin, "dest_executor": dst_pin,
        "journal_pos": 5, "journal_commitment": j_src_commit,
        "inventory_sha256": inv_sha, "outstanding_exposure": [], "issued_at": NOW - 10,
    }, [k_src_rcp["sk"]])

    tip_h = 750000
    tip_hash = sl.sha256(b"tip105").hex()
    blk748, blk749 = sl.sha256(b"b748-105").hex(), sl.sha256(b"b749-105").hex()
    def mk_nh(name, reg, opol, val):
        nh = sv.make_name_history(name, reg, opol, val, first_height=748000, update_height=749000)
        nh["updates"][0]["block_hash"], nh["updates"][0]["block_time"] = blk748, NOW - 1200000
        nh["updates"][1]["block_hash"], nh["updates"][1]["block_time"] = blk749, NOW - 600000
        return nh
    chain = sv.ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": tip_hash,
        "tip_header_time": NOW - 60, "tip_median_time_past": NOW - 120, "tip_first_sight": NOW - 30,
        "now": NOW, "clock_watermark": NOW - 60, "in_ibd": False, "txindex": True, "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip_hash}, "end": {"height": tip_h, "hash": tip_hash}},
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h, blk748: 748000, blk749: 749000},
        "block_times": {str(tip_h): NOW - 120},
        "txs": {},
        "names": {
            "id/src": mk_nh("id/src", src_reg, src_pin["owner_policy"], {"m": {"h": sl.content_addr(src_man), "s": 1}}),
            "id/dst": mk_nh("id/dst", dst_reg, dst_pin["owner_policy"], {}),
        },
    })
    j_mig = sv.FencedJournal(sl.sha256(b"jmig105").hex(), chain_scope=("main", GENESIS), enabled_modules={"core", "service-migration"})
    base_eb = {"inventory": inv, "source_journal_pos": 5, "source_journal_commitment": j_src_commit}

    # Control: clean stage ADMITS
    r_ctrl = v_mig.verify_migration(mig_env, base_eb, j_mig, chain, {"id/src": src_man}, mode="stage")
    assert r_ctrl.verdict == "ADMIT", f"Stage control failed: {r_ctrl}"

    # 4a: Tampered guardian_approvals on holder_assent in mode="stage" -> WIRE_SIGNATURE!
    assent_p = {
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
        "target_type": "seallink-migration/1", "target_id": sl.object_id(mig_env["payload"]),
        "party_id": "holder", "party_role": "holder", "party_name": "id/holder",
        "issued_at": NOW - 5, "expires_at": NOW + 3600, "nonce": sl.sha256(b"an105").hex(),
        "guardian_context": {"origin_id": sl.sha256(b"oid105").hex(), "ward_name": "id/holder", "revision": 1, "event_class": "custody_change"},
    }
    assent_g = sl.sign_guardian_envelope(assent_p, [{"slot": 1, "revision": 1, "guardian_name": "id/g1", "signers": [k_g1["sk"]]}])
    tampered_g = copy.deepcopy(assent_g)
    tampered_g["guardian_approvals"][0]["signatures"]["sigs"][0]["sig"] = "00" * 64
    r_tg = v_mig.verify_migration(mig_env, {**base_eb, "holder_assent": tampered_g}, j_mig, chain, {"id/src": src_man}, mode="stage")
    print(f"  4a. Tampered guardian_approvals in MigrationExportBundle(stage): {r_tg.verdict}/{r_tg.refusal_code}")
    assert r_tg.verdict == "REFUSE" and r_tg.refusal_code == "WIRE_SIGNATURE"

    # 4b (POSITIVE DEFECT!): Embedded FIDO2-signed fencing_statement in MigrationExportBundle(stage) when webauthn-fido2 is DISABLED!
    p256_sk = sl.deterministic_p256_privkey("hs105-fido2")
    fido2_stmt_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": src_pin, "statement_kind": "profile-section",
        "subject": {"section_kind": "example.com/bio", "visibility": "public"},
        "body_sha256": sl.sha256(b"bio").hex(),
        "seq": 1, "not_before": NOW - 50, "not_after": NOW + 3600,
    }
    fido2_stmt = sl.sign_envelope(fido2_stmt_p, [p256_sk], alg="fido2-es256", rp_id="example.com")
    # Control: verify_wire_bytes on this exact statement refuses ACTION_UNSUPPORTED!
    assert v_mig.verify_wire_bytes(sl.jcs_encode(fido2_stmt)) == (False, "ACTION_UNSUPPORTED")
    # Exploit: embedded inside MigrationExportBundle in mode="stage" -> ADMITS!!
    r_fido_stage = v_mig.verify_migration(mig_env, {**base_eb, "fencing_statement": fido2_stmt}, j_mig, chain, {"id/src": src_man}, mode="stage")
    print(f"  4b. FIDO2 fencing_statement in MigrationExportBundle(stage) w/ webauthn-fido2 DISABLED: {r_fido_stage.verdict}/{r_fido_stage.refusal_code}")

    # 4c (POSITIVE DEFECT!): Embedded illegal ScriptPolicy (either_of_2 with 2-of-2 on branch a) in MigrationExportBundle(stage)!
    ka, kb, kc = [mk_key(f"hs105-sp-{i}") for i in range(3)]
    bad_owner_pol = {
        "kind": "branch", "template": "either_of_2",
        "keys": {"a": {"m": 2, "pks": sorted([ka["comp"], kb["comp"]])}, "b": kc["comp"]},
    }
    bad_sp_stmt = sl.sign_envelope({
        **fido2_stmt_p,
        "issuer": {**src_pin, "owner_policy": bad_owner_pol},
    }, [k_src_rcp["sk"]])
    assert v_mig.verify_wire_bytes(sl.jcs_encode(bad_sp_stmt)) == (False, "CHAIN_SCRIPT_UNSUPPORTED")
    r_badsp_stage = v_mig.verify_migration(mig_env, {**base_eb, "fencing_statement": bad_sp_stmt}, j_mig, chain, {"id/src": src_man}, mode="stage")
    print(f"  4c. Illegal ScriptPolicy in MigrationExportBundle(stage): {r_badsp_stage.verdict}/{r_badsp_stage.refusal_code}")

    # 4d (POSITIVE DEFECT!): Embedded SSRF LocatorUri in MigrationExportBundle(stage)!
    ssrf_stmt = sl.sign_envelope({
        **fido2_stmt_p,
        "locators": ["http://127.0.0.1/admin"],
    }, [k_src_rcp["sk"]])
    assert v_mig.verify_wire_bytes(sl.jcs_encode(ssrf_stmt)) == (False, "WIRE_STRING")
    r_ssrf_stage = v_mig.verify_migration(mig_env, {**base_eb, "fencing_statement": ssrf_stmt}, j_mig, chain, {"id/src": src_man}, mode="stage")
    print(f"  4d. SSRF LocatorUri in MigrationExportBundle(stage): {r_ssrf_stage.verdict}/{r_ssrf_stage.refusal_code}")
    print("  H-S1-05 TESTED!\n")


def test_h_s1_06():
    print("=== H-S1-06: Step 9b.3 WIRE_KEY paths, DeviceSignatureEntry.pk length, noncharacters & UTF-16 ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # 1. DeviceSignatureEntry.pk wrong length (64-hex on p256, 66-hex on ed25519) -> WIRE_KEY (not WIRE_SIGNATURE)
    p256_sk = sl.deterministic_p256_privkey("hs106-p256")
    ed_seed = sl.deterministic_ed25519_seed("hs106-ed")
    k_bip = mk_key("hs106-bip")
    ac_p256 = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "example.com", "nonce": "a" * 64, "issued_at": NOW - 10, "expires_at": NOW + 60,
        "auth_alg": "p256", "auth_pubkey": sl.p256_compressed_pubkey(p256_sk),
    }, [p256_sk], alg="p256")
    ac_bad_len = copy.deepcopy(ac_p256)
    ac_bad_len["signatures"]["sigs"][0]["pk"] = k_bip["xonly"]  # 64-hex on p256!
    assert v.verify_wire_bytes(sl.jcs_encode(ac_bad_len)) == (False, "WIRE_KEY")
    print("  1. DeviceSignatureEntry.pk wrong length (64-hex on p256): WIRE_KEY (defended)")

    # 2. Secondary key paths: off-curve / low-order / mixed-order keys
    # Find an off-curve xonly hex
    off_xonly = next(f"{i:064x}" for i in range(1, 100) if not sl.is_valid_xonly_pubkey(f"{i:064x}"))
    off_comp = "02" + off_xonly
    # Ed25519 identity point (01 00..00) and mixed-order point
    ed_id = "01" + "00" * 31
    # x25519 low-order u=1 and bit-255 set
    x25519_low = "01" + "00" * 31
    x25519_hi = "09" + "00" * 30 + "80"
    assert not sl.is_valid_ed25519_pubkey(ed_id)
    assert not sl.is_valid_x25519_pubkey(x25519_low)
    assert not sl.is_valid_x25519_pubkey(x25519_hi)

    # 2a. manifest providers[].transport_key
    k_own = mk_key("hs106-own")
    man_bad_tk = {
        "type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1,
        "providers": [{
            "service_type": "mail", "label": "work",
            "provider": {"name": "id/p", "registration": {"txid": sl.sha256(b"p106").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}},
            "transport_key": off_xonly,
        }],
    }
    assert v.verify_wire_bytes(sl.jcs_encode(man_bad_tk)) == (False, "WIRE_KEY")

    # 2b. transport-binding key_hex (x25519 low-order, x25519 bit255, ed25519 small-order)
    for tr, ka, kh in [
        ("age", "x25519", x25519_low),
        ("age", "x25519", x25519_hi),
        ("matrix", "ed25519", ed_id),
    ]:
        tb_env = sl.sign_envelope({
            "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
            "issuer": {"name": "id/alice", "registration": {"txid": sl.sha256(b"r106").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}},
            "statement_kind": "transport-binding",
            "subject": {
                "transport": tr,
                "endpoint": sl.bech32_encode("age", b"\x11" * 32) if tr == "age" else "matrix:alice.example",
                "key_alg": ka,
                "key_hex": kh,
            },
            "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
        }, [k_bip["sk"]])
        res_tb = v.verify_wire_bytes(sl.jcs_encode(tb_env))
        assert res_tb == (False, "WIRE_KEY"), f"Expected WIRE_KEY for {tr}/{ka}, got {res_tb}"

    # 2c. log-checkpoint next_log_policy off-curve
    cp_p = {
        "type": "seallink-log-checkpoint/1", "network": "main", "genesis": GENESIS,
        "role": "cred",
        "issuer": {"name": "id/alice", "registration": {"txid": sl.sha256(b"r106").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}, "role_policy": {"m": 1, "pks": [k_bip["xonly"]]}},
        "log_id": sl.sha256(b"lid106").hex(),
        "genesis_seal_outpoint": {"txid": sl.sha256(b"gso106").hex(), "vout": 0},
        "seq": 1,
        "prev_log_outpoint": {"txid": sl.sha256(b"gso106").hex(), "vout": 0},
        "batch_count": 0, "cumulative_entries_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT, "denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "terminal": False,
        "next_log_vout": 1, "next_log_policy": {"kind": "key", "pk": k_own["comp"]},
    }
    assert v.verify_wire_bytes(sl.jcs_encode(sl.sign_envelope(cp_p, [k_bip["sk"]])))[0] is True
    cp_bad = sl.sign_envelope({**cp_p, "next_log_policy": {"kind": "key", "pk": off_comp}}, [k_bip["sk"]])
    assert v.verify_wire_bytes(sl.jcs_encode(cp_bad)) == (False, "WIRE_KEY")

    # 2d. journal-entry log-head next_log_policy off-curve
    jh_ok = {
        "type": "seallink-journal-entry/1", "journal_id": sl.sha256(b"j106").hex(),
        "pos": 1, "prev_commitment": sl.sha256(b"pc106").hex(),
        "kind": "log-head",
        "body": {
            "log_id": sl.sha256(b"lid106").hex(), "role": "cred",
            "issuer_name": "id/alice",
            "issuer_registration": {"txid": sl.sha256(b"r106").hex(), "vout": 0},
            "max_seq": 1,
            "checkpoint_id": sl.sha256(b"cid106").hex(),
            "checkpoint_object_id": sl.sha256(b"coid106").hex(),
            "checkpoint_state_id": sl.sha256(b"csid106").hex(),
            "checkpoint_txid": sl.sha256(b"ctx106").hex(),
            "block_hash": sl.sha256(b"bh106").hex(),
            "confirmed_height": 749000, "log_root_height": 749000,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "checkpoints_peaks": [sl.EMPTY_CHECKPOINTS_ROOT],
            "cumulative_entries_count": 0, "terminal": False,
            "next_log_outpoint": {"txid": sl.sha256(b"ctx106").hex(), "vout": 1},
            "next_log_policy": {"kind": "key", "pk": k_own["comp"]},
        },
    }
    assert v.verify_wire_bytes(sl.jcs_encode(jh_ok))[0] is True
    jh_bad = copy.deepcopy(jh_ok)
    jh_bad["body"]["next_log_policy"]["pk"] = off_comp
    assert v.verify_wire_bytes(sl.jcs_encode(jh_bad)) == (False, "WIRE_KEY")
    print("  2. Secondary key paths (transport_key, transport-binding, log-checkpoint, log-head): all WIRE_KEY (defended)")

    # 3. Supplementary Unicode noncharacters (U+1FFFE, U+10FFFF) and UTF-16 vs UTF-8 sort order (\U00010000 < \uE000)
    assert sl.jcs_validate(b'{"a":"\\ud83f\\udffe"}') == (False, "WIRE_STRING")
    assert sl.jcs_validate(b'{"a":"\\udbff\\udfff"}') == (False, "WIRE_STRING")
    # UTF-16 order: U+10000 is 0xD800 0xDC00, U+E000 is 0xE000 -> U+10000 MUST sort BEFORE U+E000!
    obj_u16 = {"\uE000": 1, "\U00010000": 2}
    enc_u16 = sl.jcs_encode(obj_u16)
    assert enc_u16 == '{"\U00010000":2,"\uE000":1}'.encode("utf-8")
    assert sl.jcs_validate(enc_u16)[0] is True
    assert sl.jcs_validate('{"\uE000":1,"\U00010000":2}'.encode("utf-8")) == (False, "WIRE_NOT_CANONICAL")
    print("  3. Supplementary noncharacters & UTF-16 sort order: VERIFIED (defended)")
    print("  H-S1-06 TESTED!\n")


def test_h_s1_07():
    print("=== H-S1-07: Typed Constraint Algebra narrowing, bool/int coercion, arg_types, delegate allowed_where ===")
    # 1. Standalone narrows_predicate operand pre-validation
    assert not sl.narrows_predicate({"eq": 100}, {"eq": 100})
    assert not sl.narrows_predicate({"prefix": ""}, {"prefix": ""})
    assert not sl.narrows_predicate({"in": ["b", "a"]}, {"in": ["b", "a"]})
    assert not sl.narrows_predicate({"range": ["10", "5"]}, {"range": ["10", "5"]})
    assert not sl.narrows_predicate({"eq": True}, {"range": ["0", "1"]})
    # Honest control
    assert sl.narrows_predicate({"eq": "1"}, {"range": ["0", "1"]})
    print("  1. Standalone narrows_predicate operand pre-validation: VERIFIED (defended)")

    # 2. bool/int coercion & trailing newline
    assert not sl.argument_type_matches(True, "uint53")
    assert not sl.argument_type_matches(False, "uint53")
    assert not sl.argument_type_matches(1, "boolean")
    assert not sl.match_predicate({"eq": True}, 1)
    assert not sl.match_predicate({"eq": "1"}, True)
    assert not sl.match_predicate({"range": ["0", "5"]}, True)
    assert not sl.match_predicate({"range": ["0", "10\n"]}, 5)
    assert not sl.match_predicate({"range": ["0", "10"]}, "5\n")
    assert sl.match_predicate({"range": ["0", "10"]}, "5", arg_type="string")
    assert sl.match_predicate({"range": ["0", "10"]}, 5, arg_type="uint53")
    print("  2. bool/int coercion & trailing newline: VERIFIED (defended)")

    # 3. Step 8 Invocation.arguments vs Step 9a webauthn-fido2 precedence
    v_nofido = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules={"core"})
    p256_sk = sl.deterministic_p256_privkey("hs107-f2")
    k_exe = mk_key("hs107-exe")
    inv_bad_arg = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "mail/list", "target": "mailbox:id/alice:work",
        "arguments": {"folder": "INBOX", "page": True},  # bool where integer required!
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "proof_path": [{"grant_id": sl.sha256(b"g107").hex()}],
        "nonce": "b" * 64, "iat": NOW - 10, "exp": NOW + 60,
    }, [p256_sk], alg="fido2-es256", rp_id="example.com")
    ok_inv, code_inv = v_nofido.verify_wire_bytes(sl.jcs_encode(inv_bad_arg))
    assert not ok_inv and code_inv == "WIRE_MEMBER", f"Expected WIRE_MEMBER before Step 9a, got {code_inv}"
    # Control: valid arguments with FIDO2 refuses ACTION_UNSUPPORTED at Step 9a!
    inv_ok_arg = copy.deepcopy(inv_bad_arg["payload"])
    inv_ok_arg["arguments"]["page"] = 0
    inv_ok_env = sl.sign_envelope(inv_ok_arg, [p256_sk], alg="fido2-es256", rp_id="example.com")
    assert v_nofido.verify_wire_bytes(sl.jcs_encode(inv_ok_env)) == (False, "ACTION_UNSUPPORTED")
    print("  3. Step 8 Invocation.arguments precedes Step 9a webauthn-fido2: VERIFIED (WIRE_MEMBER vs ACTION_UNSUPPORTED)")

    # 4. Step 9b.5 delegate.groups[].template.capabilities[].where allowed_where_predicates
    k_iss, k_own, k_rcp, k_del, k_seal = [mk_key(f"hs107-d-{i}") for i in range(5)]
    bad_del_where = sl.sign_envelope({
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {
            "name": "id/alice",
            "registration": {"txid": sl.sha256(b"r107").hex(), "vout": 0},
            "owner_policy": {"kind": "key", "pk": k_own["comp"]},
            "role_policy": {"m": 1, "pks": [k_iss["xonly"]]},
        },
        "recipient": {"mode": "key", "key": k_rcp["xonly"]},
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:work"}],
        "not_before_height": 749000, "not_after_height": 749010,
        "recent_block": sl.sha256(b"b107").hex(),
        "revocation": {"mode": "seal", "construction": "W", "kind": "revocable", "seal": {"txid": sl.sha256(b"s107d").hex(), "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}}},
        "delegate": {
            "key": k_del["xonly"], "child_seal_key": k_seal["comp"], "pools": [],
            "groups": [{
                "ranges": [{"txid": sl.sha256(b"rng107").hex(), "first": 0, "count": 1, "script_policy": {"kind": "key", "pk": k_seal["comp"]}}],
                "template": {
                    "executor": {"name": "id/exe", "key": k_exe["xonly"]},
                    "recipient_rule": {"mode": "exact_key", "key": k_rcp["xonly"]},
                    "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:work", "where": {"folder": {"range": ["0", "5"]}}}],
                    "notary_mode": "none",
                },
            }],
        },
    }, [k_iss["sk"]])
    assert v_nofido.verify_wire_bytes(sl.jcs_encode(bad_del_where)) == (False, "WIRE_CONSTRAINT")
    print("  4. Step 9b.5 delegate template allowed_where_predicates: VERIFIED (WIRE_CONSTRAINT)")

    # 5. Standalone capability_narrows extra invalid predicate in ccap.where (check!)
    pcap = {"action": "custom/op", "target": "t:1", "where": {"a": {"eq": "ok"}}}
    ccap_bad_extra = {"action": "custom/op", "target": "t:1", "where": {"a": {"eq": "ok"}, "b": {"eq": 123}}}
    cn_res = sl.capability_narrows(ccap_bad_extra, pcap)
    print(f"  5. Standalone capability_narrows with invalid extra ccap.where['b']={{'eq': 123}}: {cn_res}")

    # 6. Check standalone narrows_predicate prefix->eq with arg_type=None / "uint53" vs "string"
    assert not sl.narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type=None)
    assert not sl.narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type="uint53")
    assert sl.narrows_predicate({"eq": "10"}, {"prefix": "1"}, arg_type="string")
    print("  6. prefix->eq schema-type-aware narrowing: VERIFIED (defended)")
    print("  H-S1-07 TESTED!\n")


if __name__ == "__main__":
    test_h_s1_04()
    test_h_s1_05()
    test_h_s1_06()
    test_h_s1_07()
    print("SCRIPT 2 DONE!")
