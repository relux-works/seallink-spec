"""Phase-2 Public-API Verification for H-S1-01, H-S1-02, H-S1-03, H-S1-12."""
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


def mk_chain_and_device_setup(tag: str, *, dev_set_seq: int = 1):
    k_owner = mk_key(f"{tag}-owner")
    k_grant = mk_key(f"{tag}-grant")
    k_dev = mk_key(f"{tag}-dev")
    k_seal = mk_key(f"{tag}-devseal")

    reg = {"txid": sl.sha256(f"{tag}-reg".encode()).hex(), "vout": 0}
    owner_pol = {"kind": "key", "pk": k_owner["comp"]}

    # Device entry + seal
    seal_pol = {"kind": "key", "pk": k_seal["comp"]}
    seal_spk, _ = sl.compile_script_policy(seal_pol)
    seal_txid = sl.sha256(f"{tag}-seal-tx".encode()).hex()
    dev_seal = {"txid": seal_txid, "vout": 0, "script_policy": seal_pol}

    dev_entry = {
        "type": "seallink-device-entry/1",
        "network": "main",
        "owner": "id/alice",
        "salt": sl.sha256(f"{tag}-salt".encode()).hex(),
        "label": "laptop",
        "key": k_dev["xonly"],
        "presence": "declared",
        "ceiling": 2,
        "seal": dev_seal,
    }
    mask_seed = sl.sha256(f"{tag}-mask-{dev_set_seq}".encode())
    root_hex, proofs = sl.build_salted_set_merkle([dev_entry], depth=16, mask_seed=mask_seed)
    leaf_digest = sl.signing_digest(dev_entry).hex()
    set_head = {
        "type": "seallink-set-head/1",
        "network": "main",
        "owner": "id/alice",
        "set_kind": "devices",
        "seq": dev_set_seq,
        "merkle_root": root_hex,
    }
    dev_proof = {"head": set_head, "entry": dev_entry, "proof": proofs[leaf_digest]}

    manifest = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/alice",
        "seq": dev_set_seq,
        "sets": {"devices": {"seq": dev_set_seq, "sha256": sl.content_addr(set_head)}},
    }
    name_val = {
        "link": {"grant": k_grant["xonly"]},
        "m": {"h": sl.content_addr(manifest), "s": dev_set_seq},
    }
    tip_h = 750000
    tip_hash = sl.sha256(f"{tag}-tip".encode()).hex()
    blk_749k = sl.sha256(f"{tag}-blk749000".encode()).hex()
    nh = sv.make_name_history(
        "id/alice", reg, owner_pol, name_val, first_height=748000, update_height=749000
    )
    blk_748k = sl.sha256(f"{tag}-blk748000".encode()).hex()
    nh["updates"][0]["block_hash"] = blk_748k
    nh["updates"][0]["block_time"] = NOW - 1200000
    nh["updates"][1]["block_hash"] = blk_749k
    nh["updates"][1]["block_time"] = NOW - 600000
    chain_dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": NOW - 60,
        "tip_median_time_past": NOW - 120,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 60,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash},
        ],
        "blocks": {
            tip_hash: tip_h,
            blk_748k: 748000,
            blk_749k: 749000,
        },
        "block_times": {str(tip_h): NOW - 120},
        "txs": {
            seal_txid: {
                "confirmed_height": 749000,
                "block_hash": blk_749k,
                "block_time": NOW - 600000,
                "inputs": [sv.make_segwit_input(sl.sha256(f"{tag}-in".encode()).hex(), 0)],
                "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 1000}},
            }
        },
        "names": {
            "id/alice": nh,
        },
    }
    trust_root = {"name": "id/alice", "registration": reg, "owner_policy": owner_pol}
    return {
        "chain": sv.ChainView(chain_dict),
        "chain_dict": chain_dict,
        "k_owner": k_owner,
        "k_grant": k_grant,
        "k_dev": k_dev,
        "dev_proof": dev_proof,
        "manifest": manifest,
        "trust_root": trust_root,
        "reg": reg,
        "owner_pol": owner_pol,
    }


def mk_stmt(issuer: dict, sk: bytes, seq: int, nb: int, na: int, body_tag: str):
    payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": issuer,
        "statement_kind": "config-section",
        "subject": {"host_id": "id/host-1", "section": "net"},
        "body_sha256": sl.sha256(body_tag.encode()).hex(),
        "seq": seq,
        "not_before": nb,
        "not_after": na,
    }
    return sl.sign_envelope(payload, [sk])


def test_h_s1_01():
    print("=== H-S1-01: statement-head device-at-equality replacement duplicate rank ===")
    fx = mk_chain_and_device_setup("hs101", dev_set_seq=1)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    jid = sl.sha256(b"hs101-j").hex()
    j = sv.FencedJournal(jid, chain_scope=("main", GENESIS))

    # Step 1: Device commits S_A (seq=10, ID_A)
    s_a_dev = mk_stmt(fx["trust_root"], fx["k_dev"]["sk"], 10, NOW - 100, NOW + 3600, "body-A")
    r1 = v.verify_statement(
        s_a_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    )
    assert r1.verdict == "ADMIT", f"Step 1 failed: {r1}"

    # Step 2: Role commits S_B (seq=10, ID_B != ID_A) -> permitted (role.seq >= device.seq)
    s_b_role = mk_stmt(fx["trust_root"], fx["k_grant"]["sk"], 10, NOW - 100, NOW + 3600, "body-B")
    r2 = v.verify_statement(
        s_b_role, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    )
    assert r2.verdict == "ADMIT", f"Step 2 failed: {r2}"

    # Step 3: Device signs identical payload S_B (seq=10, ID_B) -> explicitly permitted by SPEC-03:104!
    s_b_dev = sl.sign_envelope(s_b_role["payload"], [fx["k_dev"]["sk"]])
    r3 = v.verify_statement(
        s_b_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    )
    assert r3.verdict == "ADMIT", f"Step 3 failed: {r3}"

    sh_entries = [e["body"] for e in j.entries if e["kind"] == "statement-head"]
    print(f"  Produced {len(sh_entries)} statement-head journal entries:")
    for idx, b in enumerate(sh_entries):
        print(f"    [{idx}] class={b['signer_class']} set={b.get('devices_set_head_seq')} seq={b['seq']} id={b['statement_id'][:12]}...")
    assert len(sh_entries) == 3
    assert sh_entries[0]["signer_class"] == "device" and sh_entries[2]["signer_class"] == "device"
    assert sh_entries[0]["seq"] == sh_entries[2]["seq"] == 10
    assert sh_entries[0]["devices_set_head_seq"] == sh_entries[2]["devices_set_head_seq"] == 1
    assert sh_entries[0]["statement_id"] != sh_entries[2]["statement_id"]

    # Step 4 (POSITIVE DEFECT): Order-independent seeding of all persisted statement-head entries -> JOURNAL_LOST!
    j_reloaded = sv.FencedJournal.from_dict(
        {"journal_id": jid, "statement_heads": sh_entries},
        default_chain_scope=("main", GENESIS),
    )
    cont_err = j_reloaded.check_continuity()
    print(f"  Order-independent seed (in-order) check_continuity -> {cont_err}")
    assert cont_err == "JOURNAL_LOST", f"Expected JOURNAL_LOST, got {cont_err}"

    # Permuted order also fails JOURNAL_LOST
    j_perm = sv.FencedJournal.from_dict(
        {"journal_id": jid, "statement_heads": list(reversed(sh_entries))},
        default_chain_scope=("main", GENESIS),
    )
    assert j_perm.check_continuity() == "JOURNAL_LOST"

    # Using reloaded journal in verify_statement refuses JOURNAL_LOST (self-bricked!)
    r4 = v.verify_statement(
        s_b_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_reloaded,
    )
    print(f"  Post-reload verify_statement -> {r4.verdict} / {r4.refusal_code}")
    assert r4.verdict == "REFUSE" and r4.refusal_code == "JOURNAL_LOST"

    # PAIRED HONEST CONTROL: If device advances seq=11 instead of replacing at seq=10, order-independent seeding succeeds cleanly!
    j_ctrl = sv.FencedJournal(sl.sha256(b"hs101-ctrl").hex(), chain_scope=("main", GENESIS))
    assert v.verify_statement(s_a_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    assert v.verify_statement(s_b_role, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    s_c_dev = mk_stmt(fx["trust_root"], fx["k_dev"]["sk"], 11, NOW - 90, NOW + 3600, "body-C")
    assert v.verify_statement(s_c_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    ctrl_heads = [e["body"] for e in j_ctrl.entries if e["kind"] == "statement-head"]
    j_ctrl_re = sv.FencedJournal.from_dict({"journal_id": j_ctrl.journal_id, "statement_heads": list(reversed(ctrl_heads))}, default_chain_scope=("main", GENESIS))
    assert j_ctrl_re.check_continuity() is None
    r_ctrl = v.verify_statement(s_c_dev, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl_re)
    assert r_ctrl.verdict == "ADMIT"
    print("  H-S1-01 CONFIRMED (Class I) + paired control PASS!\n")


def test_h_s1_02():
    print("=== H-S1-02: statement-head silent rollback & idempotence break on reload ===")
    fx = mk_chain_and_device_setup("hs102", dev_set_seq=1)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    jid = sl.sha256(b"hs102-j").hex()
    j = sv.FencedJournal(jid, chain_scope=("main", GENESIS))

    # Step 1: Role commits R1(seq=1, nb=NOW-100)
    r1_stmt = mk_stmt(fx["trust_root"], fx["k_grant"]["sk"], 1, NOW - 100, NOW + 3600, "role-1")
    res1 = v.verify_statement(r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j)
    assert res1.verdict == "ADMIT"

    # Step 2: Device commits D1(seq=2, nb=NOW-500) -> valid window (NOW-500 <= NOW < NOW+3600), seq 2 > role seq 1!
    d1_stmt = mk_stmt(fx["trust_root"], fx["k_dev"]["sk"], 2, NOW - 500, NOW + 3600, "dev-2")
    res2 = v.verify_statement(
        d1_stmt, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    )
    assert res2.verdict == "ADMIT"

    # Live check BEFORE reload: D1 idempotent replay ADMITS, superseded R1 REFUSES MANIFEST_ROLLBACK!
    assert v.verify_statement(
        d1_stmt, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    ).verdict == "ADMIT"
    assert v.verify_statement(
        r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    ).refusal_code == "MANIFEST_ROLLBACK"

    # Step 3 (POSITIVE DEFECT A): Reload via FencedJournal.from_dict with final per-class statement_heads!
    sh_entries = [e["body"] for e in j.entries if e["kind"] == "statement-head"]
    j_seed = sv.FencedJournal.from_dict({"journal_id": jid, "statement_heads": sh_entries}, default_chain_scope=("main", GENESIS))
    assert j_seed.check_continuity() is None
    res_d1_post_seed = v.verify_statement(
        d1_stmt, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_seed,
    )
    res_r1_post_seed = v.verify_statement(
        r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_seed,
    )
    print(f"  After statement_heads reload: D1 -> {res_d1_post_seed.verdict}/{res_d1_post_seed.refusal_code}, superseded R1 -> {res_r1_post_seed.verdict}/{res_r1_post_seed.refusal_code}")
    assert res_d1_post_seed.verdict == "REFUSE" and res_d1_post_seed.refusal_code == "MANIFEST_ROLLBACK"
    assert res_r1_post_seed.verdict == "ADMIT"

    # Step 4 (POSITIVE DEFECT B): EVEN reloading via FencedJournal.from_dict(initial_entries=...) triggers the exact same silent rollback!
    j_init = sv.FencedJournal.from_dict(
        {"journal_id": jid, "initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j.entries]},
        default_chain_scope=("main", GENESIS),
    )
    assert j_init.check_continuity() is None
    res_d1_init = v.verify_statement(
        d1_stmt, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_init,
    )
    res_r1_init = v.verify_statement(
        r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_init,
    )
    print(f"  After initial_entries reload: D1 -> {res_d1_init.verdict}/{res_d1_init.refusal_code}, superseded R1 -> {res_r1_init.verdict}/{res_r1_init.refusal_code}")
    assert res_d1_init.verdict == "REFUSE" and res_d1_init.refusal_code == "MANIFEST_ROLLBACK"
    assert res_r1_init.verdict == "ADMIT"

    # PAIRED HONEST CONTROL: When D1.not_before >= R1.not_before (e.g. NOW-50), reload preserves latest=D1!
    j_ctrl = sv.FencedJournal(sl.sha256(b"hs102-ctrl").hex(), chain_scope=("main", GENESIS))
    assert v.verify_statement(r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    d1_ctrl = mk_stmt(fx["trust_root"], fx["k_dev"]["sk"], 2, NOW - 50, NOW + 3600, "dev-2-ctrl")
    assert v.verify_statement(d1_ctrl, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    j_ctrl_re = sv.FencedJournal.from_dict(
        {"journal_id": j_ctrl.journal_id, "statement_heads": [e["body"] for e in j_ctrl.entries if e["kind"] == "statement-head"]},
        default_chain_scope=("main", GENESIS),
    )
    assert v.verify_statement(d1_ctrl, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl_re).verdict == "ADMIT"
    assert v.verify_statement(r1_stmt, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl_re).refusal_code == "MANIFEST_ROLLBACK"
    print("  H-S1-02 CONFIRMED (Class I) + paired control PASS!\n")


def test_h_s1_03():
    print("=== H-S1-03: compromised-device resurrection after second role update ===")
    fx = mk_chain_and_device_setup("hs103", dev_set_seq=1)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    jid = sl.sha256(b"hs103-j").hex()
    j = sv.FencedJournal(jid, chain_scope=("main", GENESIS))

    # Step 1: Compromised device commits D1(seq=100, nb=NOW-500)
    d1 = mk_stmt(fx["trust_root"], fx["k_dev"]["sk"], 100, NOW - 500, NOW + 3600, "compromised-dev-100")
    assert v.verify_statement(
        d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    ).verdict == "ADMIT"

    # Step 2: Owner recovers via R1(role, seq=1, nb=NOW-100) [NOW-100 > NOW-500]
    r1 = mk_stmt(fx["trust_root"], fx["k_grant"]["sk"], 1, NOW - 100, NOW + 3600, "owner-rec-1")
    assert v.verify_statement(r1, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j).verdict == "ADMIT"

    # Step 3: Owner signs R2(role, seq=2, nb=NOW-600) [valid window, seq=2 > 1, but nb <= D1.nb!]
    r2 = mk_stmt(fx["trust_root"], fx["k_grant"]["sk"], 2, NOW - 600, NOW + 3600, "owner-upd-2")
    res_r2_live = v.verify_statement(r2, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j)
    print(f"  Live R2(seq=2, nb=NOW-600) -> {res_r2_live.verdict}/{res_r2_live.refusal_code}")
    assert res_r2_live.verdict == "ADMIT"

    # Live check BEFORE reload: R2 ADMITS, compromised D1 REFUSES MANIFEST_ROLLBACK
    assert v.verify_statement(r2, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j).verdict == "ADMIT"
    assert v.verify_statement(
        d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j,
    ).refusal_code == "MANIFEST_ROLLBACK"

    # Step 4 (POSITIVE DEFECT): Reload journal (both via final per-class heads AND via initial_entries)!
    final_heads = [e["body"] for e in j.entries if e["kind"] == "statement-head"]
    # Final per-class heads are D1 and R2 (or all 3 entries via statement_heads -> max role is R2, max dev is D1)
    j_seed = sv.FencedJournal.from_dict({"journal_id": jid, "statement_heads": final_heads}, default_chain_scope=("main", GENESIS))
    assert j_seed.check_continuity() is None
    res_d1_resurrect = v.verify_statement(
        d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_seed,
    )
    res_r2_bricked = v.verify_statement(r2, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_seed)
    print(f"  After reload (statement_heads): compromised D1 -> {res_d1_resurrect.verdict}, owner R2 -> {res_r2_bricked.verdict}/{res_r2_bricked.refusal_code}")
    assert res_d1_resurrect.verdict == "ADMIT", "Expected compromised D1 to resurrect!"
    assert res_r2_bricked.verdict == "REFUSE" and res_r2_bricked.refusal_code == "MANIFEST_ROLLBACK"

    j_init = sv.FencedJournal.from_dict(
        {"journal_id": jid, "initial_entries": [{"kind": e["kind"], "body": e["body"]} for e in j.entries]},
        default_chain_scope=("main", GENESIS),
    )
    assert v.verify_statement(
        d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"],
        trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_init,
    ).verdict == "ADMIT"
    assert v.verify_statement(r2, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_init).refusal_code == "MANIFEST_ROLLBACK"

    # PAIRED HONEST CONTROL: When R2.not_before > D1.not_before (NOW-50), reload keeps latest=R2 and blocks D1!
    j_ctrl = sv.FencedJournal(sl.sha256(b"hs103-ctrl").hex(), chain_scope=("main", GENESIS))
    assert v.verify_statement(d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    assert v.verify_statement(r1, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    r2_ctrl = mk_stmt(fx["trust_root"], fx["k_grant"]["sk"], 2, NOW - 50, NOW + 3600, "owner-upd-2-ctrl")
    assert v.verify_statement(r2_ctrl, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl).verdict == "ADMIT"
    j_ctrl_re = sv.FencedJournal.from_dict(
        {"journal_id": j_ctrl.journal_id, "statement_heads": [e["body"] for e in j_ctrl.entries if e["kind"] == "statement-head"]},
        default_chain_scope=("main", GENESIS),
    )
    assert v.verify_statement(r2_ctrl, fx["chain"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl_re).verdict == "ADMIT"
    assert v.verify_statement(d1, fx["chain"], device_proof=fx["dev_proof"], owner_manifest=fx["manifest"], trust_root_pin=fx["trust_root"], local_host_id="id/host-1", journal=j_ctrl_re).refusal_code == "MANIFEST_ROLLBACK"
    print("  H-S1-03 CONFIRMED (Class I) + paired control PASS!\n")


def test_h_s1_12():
    print("=== H-S1-12: root-rotate off-chain new_role_policy hijack surviving 0x0b(grant) ===")
    fx = mk_chain_and_device_setup("hs112", dev_set_seq=1)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    k_old = fx["k_grant"]
    k_attacker = mk_key("hs112-attacker")
    k_safe = mk_key("hs112-safe")
    pol_old = {"m": 1, "pks": [k_old["xonly"]]}
    pol_att = {"m": 1, "pks": [k_attacker["xonly"]]}
    pol_safe = {"m": 1, "pks": [k_safe["xonly"]]}

    # Step 1: Pre-0x0b, compromised K_old signs off-chain root-rotate -> K_attacker (never on-chain!)
    rr_hijack = sl.sign_envelope({
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": fx["trust_root"],
        "statement_kind": "root-rotate",
        "subject": {"host_id": "id/host-1", "new_role_policy": pol_att},
        "seq": 1,
        "not_before": NOW - 100,
        "not_after": NOW + 3600,
    }, [k_old["sk"]])
    r_hijack = v.verify_statement(
        rr_hijack, fx["chain"], expected_policy=pol_old, local_host_id="id/host-1",
    )
    print(f"  Step 1 (pre-0x0b off-chain root-rotate to K_attacker): {r_hijack.verdict}/{r_hijack.refusal_code}")
    assert r_hijack.verdict == "ADMIT"

    # Step 2: Owner discovers K_old compromise, publishes on-chain 0x0b(role="grant", compromised_policy=K_old) AND rotates link.grant -> K_safe!
    ch2 = copy.deepcopy(fx["chain_dict"])
    rec = ch2["names"]["id/alice"]
    prev_u = rec["updates"][-1]
    break_txid = sl.sha256(b"hs112-0x0b-tx").hex()
    name_inp = {"txid": prev_u["txid"], "vout": prev_u["vout"]}
    break_obj = {
        "type": "seallink-credential-break/1",
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "registration": fx["reg"]},
        "role": "grant",
        "compromised_policy": pol_old,
        "h_c": 749000,
        "name_input": name_inp,
    }
    break_commit = sl.signing_digest(break_obj)
    opret_0x0b = sl.encode_opreturn(0x0B, break_commit.hex(), h_c=749000)
    # Append confirmed update rotating link.grant to K_safe and carrying 0x0b(K_old)
    new_val = {"link": {"grant": k_safe["xonly"]}}
    new_spk, _ = sl.compile_script_policy(fx["owner_pol"])
    s_upd = sl.encode_name_output("NAME_UPDATE", new_spk, name=b"id/alice", value=sl.jcs_encode(new_val))
    blk_749500 = sl.sha256(b"hs112-blk749500").hex()
    ch2["blocks"][blk_749500] = 749500
    rec["updates"].append({
        "op": "NAME_UPDATE",
        "txid": break_txid,
        "vout": 0,
        "confirmed_height": 749500,
        "block_hash": blk_749500,
        "block_time": NOW - 300000,
        "owner_policy": copy.deepcopy(fx["owner_pol"]),
        "output_script_hex": s_upd.hex(),
        "opreturn_hex": opret_0x0b.hex(),
        "prev_input": {
            "txid": prev_u["txid"],
            "vout": prev_u["vout"],
            "witness_policy": copy.deepcopy(fx["owner_pol"]),
            "sighash_bytes": [0x01],
        },
    })
    chain_post = sv.ChainView(ch2)

    # Step 3 (POSITIVE DEFECT 1): Attacker uses K_attacker to cancel host's delayed admin override -> ADMITS despite 0x0b(K_old) + K_safe rotation!
    ov_id = sl.sha256(b"hs112-admin-override-1").hex()
    pending_ov = {"override_id": ov_id, "host_id": "id/host-1", "started_height": 749900, "effective_height": 749900 + 1008, "state": "pending"}
    rc_attacker = sl.sign_envelope({
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": fx["trust_root"],
        "statement_kind": "root-cancel",
        "subject": {"host_id": "id/host-1", "override_id": ov_id},
        "seq": 1,
        "not_before": NOW - 50,
        "not_after": NOW + 3600,
    }, [k_attacker["sk"]])
    r_att_cancel = v.verify_statement(
        rc_attacker, chain_post, expected_policy=pol_att, local_host_id="id/host-1", pending_override=pending_ov,
    )
    print(f"  Step 3a (post-0x0b attacker K_attacker root-cancel): {r_att_cancel.verdict}/{r_att_cancel.refusal_code}")
    assert r_att_cancel.verdict == "ADMIT", "Attacker's off-chain K_attacker survived 0x0b(K_old)!"

    # Step 4 (POSITIVE DEFECT 2): Legitimate owner signs root-rotate(K_safe) using live rotated K_safe -> REFUSES WIRE_SIGNATURE (0x0b fallback deadlocked)!
    rr_owner = sl.sign_envelope({
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": fx["trust_root"],
        "statement_kind": "root-rotate",
        "subject": {"host_id": "id/host-1", "new_role_policy": pol_safe},
        "seq": 2,
        "not_before": NOW - 50,
        "not_after": NOW + 3600,
    }, [k_safe["sk"]])
    r_owner_recover = v.verify_statement(
        rr_owner, chain_post, expected_policy=pol_att, local_host_id="id/host-1",
    )
    print(f"  Step 3b (post-0x0b owner K_safe root-rotate recovery against pinned K_attacker): {r_owner_recover.verdict}/{r_owner_recover.refusal_code}")
    assert r_owner_recover.verdict == "REFUSE" and r_owner_recover.refusal_code == "WIRE_SIGNATURE"

    # PAIRED HONEST CONTROL: If host had NOT rotated off-chain (still pinned pol_old), post-0x0b:
    # (a) K_old is refused CRED_ISSUER_CLOSED, and (b) K_safe recovers via 0x0b fallback (ADMIT)!
    rc_old = sl.sign_envelope(rc_attacker["payload"], [k_old["sk"]])
    assert v.verify_statement(rc_old, chain_post, expected_policy=pol_old, local_host_id="id/host-1", pending_override=pending_ov).refusal_code == "CRED_ISSUER_CLOSED"
    assert v.verify_statement(rr_owner, chain_post, expected_policy=pol_old, local_host_id="id/host-1").verdict == "ADMIT"
    print("  H-S1-12 CONFIRMED (Class I) + paired control PASS!\n")


if __name__ == "__main__":
    test_h_s1_01()
    test_h_s1_02()
    test_h_s1_03()
    test_h_s1_12()
    print("ALL 4 TESTS PASSED!")
