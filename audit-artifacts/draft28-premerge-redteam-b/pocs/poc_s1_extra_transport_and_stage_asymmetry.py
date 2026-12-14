"""Phase-2 Public-API Extra Verification: TransportBindingSubject SSRF (H-S1-08), H-S1-07(3), H-S1-05(ticket), H-S1-06(mixed-order/delegate/mig-fence), H-S1-13(4) origin-vs-disjointness."""
import copy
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


def test_h_s1_08_transport_binding():
    print("=== H-S1-08 (TransportBindingSubject.endpoint) ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    k_own, k_g = mk_key("tb8-own"), mk_key("tb8-g")
    ed_pk = sl.ed25519_pubkey(sl.deterministic_ed25519_seed("tb8-ed"))

    def mk_tb(ep: str) -> bytes:
        env = sl.sign_envelope({
            "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
            "issuer": {"name": "id/alice", "registration": {"txid": sl.sha256(b"tb8r").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}},
            "statement_kind": "transport-binding",
            "subject": {"transport": "com.example/proto", "endpoint": ep, "key_alg": "ed25519", "key_hex": ed_pk},
            "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
        }, [k_g["sk"]])
        return sl.jcs_encode(env)

    # Control: custom:localhost refused, custom:alice.example.com admitted
    assert v.verify_wire_bytes(mk_tb("custom:localhost")) == (False, "WIRE_STRING")
    assert v.verify_wire_bytes(mk_tb("custom:alice.example.com"))[0] is True

    for u in [
        "did:web:localhost",
        "did:web:127.0.0.1",
        "did:web:169.254.169.254",
        "custom:localhost.",
        "custom:meta.internal.",
        "custom:127.0.0.1.",
        "CUSTOM:localhost.",
        "CUSTOM:foo:127.0.0.1",
        "CUSTOM:alice.example",  # uppercase opaque scheme!
    ]:
        ok, res = v.verify_wire_bytes(mk_tb(u))
        print(f"  TB {u!r}: {'ADMIT' if ok else f'REFUSE({res})'}")
        assert ok is True, f"Expected bypass on TB for {u!r}, got {res}"
    print("  H-S1-08 TransportBindingSubject CONFIRMED!\n")


def test_h_s1_07_item3_e2e():
    print("=== H-S1-07 Item 3: end-to-end admit_and_reserve with custom arg_types={'x':'string'} & omitted/permissive args_schema ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, allow_window_only=True)
    k_own, k_iss, k_exe, k_rcp = [mk_key(f"h107e2e-{i}") for i in range(4)]
    reg = {"txid": sl.sha256(b"r107e2e").hex(), "vout": 0}
    opol = {"kind": "key", "pk": k_own["comp"]}
    tip_h = 750000
    tip_hash = sl.sha256(b"tip107e2e").hex()
    b748, b749, b749995 = [sl.sha256(f"b107-{h}".encode()).hex() for h in (748, 749, 749995)]
    nh = sv.make_name_history("id/alice", reg, opol, {"link": {"grant": k_iss["xonly"]}}, first_height=748000, update_height=749000)
    nh["updates"][0]["block_hash"], nh["updates"][0]["block_time"] = b748, NOW - 1200000
    nh["updates"][1]["block_hash"], nh["updates"][1]["block_time"] = b749, NOW - 600000
    ch = sv.ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": tip_hash,
        "tip_header_time": NOW - 60, "tip_median_time_past": NOW - 120, "tip_first_sight": NOW - 30,
        "now": NOW, "clock_watermark": NOW - 60, "in_ibd": False, "txindex": True, "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip_hash}, "end": {"height": tip_h, "hash": tip_hash}},
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h, b748: 748000, b749: 749000, b749995: 749995},
        "block_times": {str(tip_h): NOW - 120}, "txs": {}, "names": {"id/alice": nh},
    })
    grant = sl.sign_envelope({
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": reg, "owner_policy": opol, "role_policy": {"m": 1, "pks": [k_iss["xonly"]]}},
        "recipient": {"mode": "key", "key": k_rcp["xonly"]},
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "capabilities": [{"action": "custom/op", "target": "t:1", "where": {"x": {"eq": "10"}}}],
        "not_before_height": 749995, "not_after_height": 750005,
        "recent_block": b749995, "revocation": {"mode": "window_only"},
    }, [k_iss["sk"]])
    gid = sl.object_id(grant["payload"])
    inv_int = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "custom/op", "target": "t:1", "arguments": {"x": 10},  # integer 10!
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "proof_path": [{"grant_id": gid}], "nonce": sl.sha256(b"n107-int").hex(), "iat": NOW - 10, "exp": NOW + 60,
    }, [k_rcp["sk"]])
    inv_str = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "action": "custom/op", "target": "t:1", "arguments": {"x": "10"},  # string "10"!
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "proof_path": [{"grant_id": gid}], "nonce": sl.sha256(b"n107-str").hex(), "iat": NOW - 10, "exp": NOW + 60,
    }, [k_rcp["sk"]])
    for label, local_prof in [
        ("omitted args_schema", {"risk_class": 2, "external_mutation": False, "discloses_data": False, "require_seal": False, "arg_types": {"x": "string"}}),
        ("conflicting permissive args_schema", {"risk_class": 2, "external_mutation": False, "discloses_data": False, "require_seal": False, "arg_types": {"x": "string"}, "args_schema": {"type": "object", "properties": {"x": {"type": "integer"}}}}),
    ]:
        ecfg = {"name": "id/exe", "key": k_exe["xonly"], "action_profiles": {"custom/op": local_prof}}
        j = sv.FencedJournal(sl.sha256(f"j107-{label}".encode()).hex(), chain_scope=("main", GENESIS))
        r_bad = v.admit_and_reserve(inv_int, {"grants": [grant]}, ch, j, ecfg)
        print(f"  {label} + int(10): {r_bad.verdict}/{r_bad.refusal_code}")
        assert r_bad.verdict == "REFUSE" and r_bad.refusal_code == "WIRE_MEMBER"
        if label == "omitted args_schema":
            r_ok = v.admit_and_reserve(inv_str, {"grants": [grant]}, ch, j, ecfg)
            print(f"  {label} + str('10'): {r_ok.verdict}/{r_ok.refusal_code}")
            assert r_ok.verdict == "ADMIT"
    print("  H-S1-07 Item 3 VERIFIED SECURE (defended)!\n")


def test_h_s1_06_extra():
    print("=== H-S1-06 Extra: Ed25519 mixed-order A+T, delegate stop_script_policy, migration-fence predecessor_grant_seals ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    # Construct genuine Ed25519 mixed-order point: valid prime-order A + order-2 point T = (0, -1 mod p)
    # Wait: using public APIs only, we know order-2 point encoded is (p-1) = edffffff...7f!
    # Adding (0, -1) to any prime-order point (x, y) on Edwards gives (-x, -y) -> y' = p - y, sign' = sign ^ 1!
    p_ed = (1 << 255) - 19
    seed = sl.deterministic_ed25519_seed("hs106-mix")
    pk_good = sl.ed25519_pubkey(seed)
    assert sl.is_valid_ed25519_pubkey(pk_good)
    raw_b = bytes.fromhex(pk_good)
    sign_a = (raw_b[31] >> 7) & 1
    y_a = int.from_bytes(raw_b, "little") & ((1 << 255) - 1)
    y_mix = (p_ed - y_a) % p_ed
    # Since (-x) has opposite parity to x (p is odd, p - x has opposite parity), sign flips!
    mix_b = bytearray(y_mix.to_bytes(32, "little"))
    mix_b[31] |= ((sign_a ^ 1) << 7)
    pk_mixed = bytes(mix_b).hex()
    # Notice: pk_mixed is literally A + T_2 (order 2*L, NOT small-order, NOT prime-order!)
    assert not sl.is_valid_ed25519_pubkey(pk_mixed), "Mixed-order A+T2 MUST fail is_valid_ed25519_pubkey!"
    print(f"  Ed25519 mixed-order A+T2 rejected by is_valid_ed25519_pubkey: True (pk_mixed={pk_mixed[:16]}...)")

    # Delegate template stop_script_policy off-curve & migration-fence predecessor_grant_seals off-curve
    off_x = next(f"{i:064x}" for i in range(1, 100) if not sl.is_valid_xonly_pubkey(f"{i:064x}"))
    off_c = "02" + off_x
    k_iss, k_own, k_exe, k_rcp, k_del, k_seal = [mk_key(f"h106ex-{i}") for i in range(6)]
    g_bad_stop = sl.sign_envelope({
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": {"txid": sl.sha256(b"r106ex").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}, "role_policy": {"m": 1, "pks": [k_iss["xonly"]]}},
        "recipient": {"mode": "key", "key": k_rcp["xonly"]},
        "executor": {"name": "id/exe", "key": k_exe["xonly"]},
        "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:work"}],
        "not_before_height": 749000, "not_after_height": 749010,
        "recent_block": sl.sha256(b"b106ex").hex(),
        "revocation": {"mode": "seal", "construction": "W", "kind": "revocable", "seal": {"txid": sl.sha256(b"s106ex").hex(), "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}}},
        "delegate": {
            "key": k_del["xonly"], "child_seal_key": k_seal["comp"], "pools": [],
            "notaries": [{"name": "id/notary", "registration": {"txid": sl.sha256(b"notr").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}}],
            "groups": [{
                "ranges": [{"txid": sl.sha256(b"rng106ex").hex(), "first": 0, "count": 1, "script_policy": {"kind": "key", "pk": k_seal["comp"]}, "stop_txid": sl.sha256(b"stx106ex").hex(), "stop_first": 0, "stop_script_policy": {"kind": "key", "pk": off_c}}],
                "template": {
                    "executor": {"name": "id/exe", "key": k_exe["xonly"]},
                    "recipient_rule": {"mode": "exact_key", "key": k_rcp["xonly"]},
                    "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:work"}],
                    "notary_mode": "optional_stop",
                    "notary_name": "id/notary",
                },
            }],
        },
    }, [k_iss["sk"]])
    assert v.verify_wire_bytes(sl.jcs_encode(g_bad_stop)) == (False, "WIRE_KEY")

    # migration-fence predecessor_grant_seals off-curve
    pin = {"name": "id/alice", "registration": {"txid": sl.sha256(b"r106mf").hex(), "vout": 0}, "owner_policy": {"kind": "key", "pk": k_own["comp"]}}
    mf_bad = sl.sign_envelope({
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": pin, "statement_kind": "migration-fence",
        "subject": {
            "migration_id": sl.sha256(b"m106").hex(), "holder": pin, "dest_executor": pin,
            "source_journal_pos": 1, "source_journal_commitment": sl.sha256(b"jc106").hex(),
            "inventory_sha256": sl.sha256(b"inv106").hex(),
            "predecessor_grant_seals": [{"txid": sl.sha256(b"ps106").hex(), "vout": 0, "script_policy": {"kind": "key", "pk": off_c}}],
        },
        "seq": 1, "not_before": NOW - 10, "not_after": NOW + 3600,
    }, [k_iss["sk"]])
    assert v.verify_wire_bytes(sl.jcs_encode(mf_bad)) == (False, "WIRE_KEY")
    print("  delegate stop_script_policy & migration-fence predecessor_grant_seals off-curve: WIRE_KEY (defended)\n")


def test_h_s1_13_stage_asymmetry_origin():
    print("=== H-S1-13 Item 4: auth-challenge vs auth-upgrade closure-write & refusal divergence (ended origin + colliding key) ===")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    k_own, k_seal, k_org_own, k_org_cred = [mk_key(f"h113-4o-{i}") for i in range(4)]
    reg = {"txid": sl.sha256(b"r113-4o").hex(), "vout": 0}
    opol = {"kind": "key", "pk": k_own["comp"]}
    seal_tx = sl.sha256(b"stx113-4o").hex()
    seal_spk, _ = sl.compile_script_policy({"kind": "key", "pk": k_seal["comp"]})

    # Build an ended origin for id/alice!
    k_end_seal = mk_key("h113-endseal")
    end_seal_spk, _ = sl.compile_script_policy({"kind": "key", "pk": k_end_seal["comp"]})
    k_bind_seal = mk_key("h113-bindseal")
    bind_seal_spk, _ = sl.compile_script_policy({"kind": "key", "pk": k_bind_seal["comp"]})
    org_reg = {"txid": sl.sha256(b"orgreg-113").hex(), "vout": 0}
    org_opol = {"kind": "key", "pk": k_org_own["comp"]}
    v_pin = sv.Tier1Verifier(
        pinned_network="main", pinned_genesis=GENESIS,
        trusted_origin_issuer_pins=[{"name": "id/origin-ca", "registration": org_reg}],
    )
    end_seal_tx = sl.sha256(b"end-seal-tx").hex()
    bind_seal_tx = sl.sha256(b"bind-seal-tx").hex()
    origin_env = sl.sign_envelope({
        "type": "seallink-origin/1", "network": "main", "genesis": GENESIS,
        "origin_class": "person", "subject_initial_key": mk_key("h113-subjinit")["xonly"],
        "request_sha256": sl.sha256(b"req113").hex(),
        "issuer": {"name": "id/origin-ca", "registration": org_reg, "owner_policy": org_opol, "role_policy": {"m": 1, "pks": [k_org_cred["xonly"]]}},
        "status_seal": {"txid": end_seal_tx, "vout": 0, "script_policy": {"kind": "key", "pk": k_end_seal["comp"]}},
        "binding_seal": {"txid": bind_seal_tx, "vout": 0, "script_policy": {"kind": "key", "pk": k_bind_seal["comp"]}},
        "claims": {"intended_name": "id/alice", "intended_owner_policy": opol},
        "name_recovery": {"mode": "none"},
    }, [k_org_cred["sk"]])
    assert v_pin.verify_wire_bytes(sl.jcs_encode(origin_env))[0] is True
    oid = sl.object_id(origin_env["payload"])
    nb_obj = {
        "type": "seallink-name-binding/1", "network": "main", "genesis": GENESIS,
        "origin_id": oid, "seq": 1, "binding_mode": "initial",
        "name": "id/alice", "registration": reg, "owner_policy": opol,
    }
    assert v_pin.verify_wire_bytes(sl.jcs_encode(nb_obj))[0] is True
    nb_tx = sl.sha256(b"nb-tx-113").hex()
    end_env = sl.sign_envelope({
        "type": "seallink-end/1", "network": "main", "genesis": GENESIS,
        "origin_id": oid,
        "issuer": {"name": "id/origin-ca", "registration": org_reg, "owner_policy": org_opol, "role_policy": {"m": 1, "pks": [k_org_cred["xonly"]]}},
        "status_prev_outpoint": {"txid": end_seal_tx, "vout": 0},
        "reason": "death", "basis_sha256": sl.sha256(b"basis113").hex(), "issued_at": NOW - 1000,
    }, [k_org_cred["sk"]])
    assert v_pin.verify_wire_bytes(sl.jcs_encode(end_env))[0] is True
    end_spend_tx = sl.sha256(b"end-spend-tx").hex()
    origin_anchor_tx = sl.sha256(b"origin-anc-tx").hex()

    # AuthEntry collides with owner_policy (key == k_own["xonly"]!)
    auth_ent = {
        "type": "seallink-auth-entry/1", "network": "main", "owner": "id/alice",
        "salt": sl.sha256(b"as113-4o").hex(), "label": "login", "key": k_own["xonly"],
        "seal": {"txid": seal_tx, "vout": 0, "script_policy": {"kind": "key", "pk": k_seal["comp"]}},
    }
    aroot, aproofs = sl.build_salted_set_merkle([auth_ent], depth=16, mask_seed=sl.sha256(b"am113-4o"))
    ahead = {"type": "seallink-set-head/1", "network": "main", "owner": "id/alice", "set_kind": "auth", "seq": 1, "merkle_root": aroot}
    aproof = {"head": ahead, "entry": auth_ent, "proof": aproofs[sl.signing_digest(auth_ent).hex()]}
    man = {"type": "seallink-manifest/1", "network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ahead)}}}

    tip_h = 750000
    tip_hash = sl.sha256(b"tip113-4o").hex()
    b748, b749, b7495 = [sl.sha256(f"b113-4o-{x}".encode()).hex() for x in (748, 749, 7495)]
    def mk_nh(name, r, op, val):
        nh = sv.make_name_history(name, r, op, val, first_height=748000, update_height=749000)
        nh["updates"][0]["block_hash"], nh["updates"][0]["block_time"] = b748, NOW - 1200000
        nh["updates"][1]["block_hash"], nh["updates"][1]["block_time"] = b749, NOW - 600000
        return nh
    ch = sv.ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": tip_hash,
        "tip_header_time": NOW - 60, "tip_median_time_past": NOW - 120, "tip_first_sight": NOW - 30,
        "now": NOW, "clock_watermark": NOW - 60, "in_ibd": False, "txindex": True, "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": tip_hash}, "end": {"height": tip_h, "hash": tip_hash}},
        "comparison_peers": [{"id": "p1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h, b748: 748000, b749: 749000, b7495: 749500},
        "block_times": {str(tip_h): NOW - 120},
        "txs": {
            seal_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"i1").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 1000}}},
            origin_anchor_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"i2").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex(), "value_sat": 0}}},
            end_seal_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"i3").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": end_seal_spk.hex(), "value_sat": 1000, "spent_by_txid": end_spend_tx}}},
            bind_seal_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(sl.sha256(b"i4").hex(), 0)], "outputs": {"0": {"script_pubkey_hex": bind_seal_spk.hex(), "value_sat": 1000, "spent_by_txid": nb_tx}}},
            nb_tx: {"confirmed_height": 749000, "block_hash": b749, "block_time": NOW - 600000, "inputs": [sv.make_segwit_input(bind_seal_tx, 0, witness_extra=[k_bind_seal["comp"]], prevout_script_pubkey_hex=bind_seal_spk.hex())], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(nb_obj), reg_txid_hex=reg["txid"], reg_vout=reg["vout"]).hex(), "value_sat": 0}}},
            end_spend_tx: {"confirmed_height": 749500, "block_hash": b7495, "block_time": NOW - 300000, "inputs": [sv.make_segwit_input(end_seal_tx, 0, witness_extra=[k_end_seal["comp"]], prevout_script_pubkey_hex=end_seal_spk.hex())], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "value_sat": 0}}},
        },
        "names": {
            "id/alice": mk_nh("id/alice", reg, opol, {"link": {"origin": oid}, "m": {"h": sl.content_addr(man), "s": 1}}),
            "id/origin-ca": mk_nh("id/origin-ca", org_reg, org_opol, {"link": {"cred": k_org_cred["xonly"]}}),
        },
    })
    ob = {"origin": origin_env, "origin_anchor_txid": origin_anchor_tx, "name_binding": nb_obj, "name_binding_txid": nb_tx, "end_record": end_env}

    # Now run verify_auth_challenge vs verify_auth_upgrade on the EXACT SAME ended origin + colliding AuthEntry!
    n_ac = sl.sha256(b"nac-113-4o").hex()
    j_ac = sv.FencedJournal.from_dict({
        "journal_id": sl.sha256(b"jac-113-4o").hex(),
        "auth_nonces": {n_ac: {"purpose": "auth-challenge", "service_id": "https://svc.example", "issued_at": NOW - 10, "expires_at": NOW + 60}},
    }, default_chain_scope=("main", GENESIS))
    chal = sl.sign_envelope({
        "type": "seallink-auth-challenge/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://svc.example", "name": "id/alice", "nonce": n_ac,
        "issued_at": NOW - 10, "expires_at": NOW + 60, "auth_alg": "bip340", "auth_pubkey": k_own["xonly"],
    }, [k_own["sk"]])
    r_ac = v_pin.verify_auth_challenge(chal, ch, j_ac, "https://svc.example", {"id/alice": man}, auth_proof=aproof, origin_bundle=ob)

    n_au = sl.sha256(b"nau-113-4o").hex()
    j_au = sv.FencedJournal.from_dict({
        "journal_id": sl.sha256(b"jau-113-4o").hex(),
        "auth_nonces": {n_au: {"purpose": "auth-upgrade", "service_id": "https://svc.example", "account_id": "acct-1", "issued_at": NOW - 10, "expires_at": NOW + 60}},
    }, default_chain_scope=("main", GENESIS))
    upg = sl.sign_envelope({
        "type": "seallink-auth-upgrade/1", "network": "main", "genesis": GENESIS,
        "service_id": "https://svc.example", "account_id": "acct-1", "name": "id/alice",
        "auth_alg": "bip340", "auth_pubkey": k_own["xonly"], "firstupdate_txid": reg["txid"],
        "nonce": n_au, "issued_at": NOW - 10, "expires_at": NOW + 60,
    }, [k_own["sk"]])
    r_au = v_pin.verify_auth_upgrade(upg, "https://svc.example", k_own["xonly"], ch, j_au, {"id/alice": man}, auth_proof=aproof, origin_bundle=ob)

    print(f"  verify_auth_challenge: {r_ac.verdict}/{r_ac.refusal_code}, journal_entries={len(j_ac.entries)}")
    print(f"  verify_auth_upgrade:   {r_au.verdict}/{r_au.refusal_code}, journal_entries={len(j_au.entries)}")
    assert r_ac.refusal_code == "SUBJECT_ENDED" and len(j_ac.entries) == 1
    assert r_au.refusal_code == "NAME_VALUE_INVALID" and len(j_au.entries) == 0
    print("  H-S1-13(4) asymmetry empirically confirmed!\n")


if __name__ == "__main__":
    test_h_s1_08_transport_binding()
    test_h_s1_07_item3_e2e()
    test_h_s1_06_extra()
    test_h_s1_13_stage_asymmetry_origin()
    print("EXTRA SCRIPT DONE!")
