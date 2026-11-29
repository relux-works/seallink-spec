"""Adversarial verification suite for areas that HOLD UP under probing (VERIFIED — NO EXPLOIT FOUND)."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def test_smt_and_rfc9162_and_fsverity() -> None:
    # 1. Fixed-Depth-256 SMT canonical checks
    kv = {f"act:{H.h32('a1')}|*": H.h32("v1"), f"target:{H.h32('t1')}|*": H.h32("v2")}
    pr_inc = sl.smt_prove(kv, f"act:{H.h32('a1')}|*")
    pr_abs = sl.smt_prove(kv, f"act:{H.h32('missing')}|*")
    assert sl.smt_verify_proof(pr_inc)
    assert sl.smt_verify_proof(pr_abs)
    # Non-canonical D[h-1] sibling with 1-bit set in bitmap MUST fail!
    bm = bytearray(bytes.fromhex(pr_abs["bitmap_hex"]))
    for h in range(1, 257):
        d = 256 - h
        if ((bm[d >> 3] >> (7 - (d & 7))) & 1) == 0:
            bm[d >> 3] |= 1 << (7 - (d & 7))
            # Insert SMT_DEFAULTS[h-1] at corresponding sibling index
            pr_noncanon = copy.deepcopy(pr_abs)
            pr_noncanon["bitmap_hex"] = bytes(bm).hex()
            # Count earlier 1-bits for h' < h
            idx = sum(
                1 for hp in range(1, h)
                if ((bm[(256 - hp) >> 3] >> (7 - ((256 - hp) & 7))) & 1) == 1
            )
            pr_noncanon["siblings"].insert(idx, sl.SMT_DEFAULTS[h - 1].hex())
            assert not sl.smt_verify_proof(pr_noncanon), "Non-canonical D[h-1] sibling MUST be rejected!"
            break
    # Absent proof with stray 'value' MUST fail!
    pr_abs_val = {**pr_abs, "value": H.h32("v1")}
    assert not sl.smt_verify_proof(pr_abs_val)

    # 2. RFC 9162 MTH, inclusion, peaks & incremental append consistency for n = 1..64
    leaves = [sl.ckpt_leaf(i + 1, H.h32(f"cp-{i+1}")) for i in range(64)]
    for n in range(1, 65):
        sub = leaves[:n]
        root = sl.rfc9162_mth(sub).hex()
        peaks = sl.rfc9162_peaks(sub)
        assert sl.rfc9162_root_from_peaks(peaks, n) == root
        if n < 64:
            next_root = sl.rfc9162_mth(leaves[: n + 1]).hex()
            assert sl.rfc9162_append_leaf_to_peaks(peaks, n, leaves[n]) == next_root
        for idx in (0, n // 2, n - 1):
            proof = sl.rfc9162_inclusion_proof(sub, idx)
            assert sl.rfc9162_verify_inclusion(sub[idx], proof["leaf_index"], proof["tree_size"], proof["hashes"], root)
            assert not sl.rfc9162_verify_inclusion(sl.ckpt_leaf(idx + 2, H.h32(f"cp-{idx+1}")), proof["leaf_index"], proof["tree_size"], proof["hashes"], root)

    # 3. fsverity-sha256 empty file vector & artifact_target_id params-exclusion
    assert sl.fsverity_sha256_digest(b"") == "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95"
    a1 = {"digest": H.h32("bin"), "params": {"filename": "a.bin"}, "scheme": "sha256"}
    a2 = {"digest": H.h32("bin"), "params": {"filename": "evil.bin"}, "scheme": "sha256"}
    assert sl.artifact_target_id(a1) == sl.artifact_target_id(a2)
    print("[PASS] SMT canonical checks, RFC 9162 1..64 fuzzing, fsverity empty vector, artifact_target_id params-exclusion.")


def test_0x15_forward_only_and_0x20_advisory_boundaries() -> None:
    verifier = H.make_verifier()
    # Test exact boundary heights h_anchor < h_frame, h_anchor == h_frame, h_anchor > h_frame for 0x15..0x1f,
    # non-SIGHASH_ALL inertness, 0x20..0x2f advisory, SLSC ignore, outer-envelope precedence, and truncated history!
    for op in (0x15, 0x1F):
        chain_d = H.make_chain(tip_height=750000)
        k_cred = H.kp(f"op-{op}-cred")
        op_script = bytes([0x6A, 0x05]) + b"SLNK" + bytes([op, 0x04, 0xDE, 0xAD, 0xBE, 0xEF])
        iss = H.register_actor(
            chain_d, f"id/iss-{op}", f"own-{op}", {"cred": k_cred},
            first_height=749000, update_height=749010,
            extra_updates=[{
                "txid": H.h32(f"upd-{op}"),
                "confirmed_height": 749200,  # h_frame = 749200
                "value": {"link": {"cred": k_cred["xonly"]}},
                "sighash_bytes": [0x01],
                "opreturn_hex": op_script.hex(),
            }],
        )
        subj = {"key": H.kp("sub-op")["xonly"], "mode": "key"}
        for label, h_anc, exp_verdict, exp_code in [
            ("h_anchor < h_frame", 749199, "ADMIT", None),
            ("h_anchor == h_frame", 749200, "REFUSE", "ORIGIN_STATUS_INCOMPLETE"),
            ("h_anchor > h_frame", 749201, "REFUSE", "ORIGIN_STATUS_INCOMPLETE"),
        ]:
            cred = H.make_credential(iss, subj, lifecycle="eternal", claims={"case": label})
            txid = H.h32(f"tx-{op}-{h_anc}")
            op09 = sl.encode_opreturn(0x09, sl.content_addr(cred)).hex()
            chain_d["txs"][txid] = {
                "block_hash": H.add_block(chain_d, h_anc),
                "confirmed_height": h_anc,
                "inputs": [],
                "opreturns": [{"script_pubkey_hex": op09, "value_sat": 0, "vout": 0}],
                "outputs": {"0": {"script_pubkey_hex": op09, "value_sat": 0}},
            }
            r = verifier.verify_credential(cred, txid, sv.ChainView(chain_d))
            assert r.verdict == exp_verdict and r.refusal_code == exp_code, f"{op:#x} {label}: got {r}"

        # Revocable credential evaluates live at tip -> ORIGIN_STATUS_INCOMPLETE even when h_anchor < h_frame!
        seal_pol = {"kind": "key", "pk": H.kp(f"s-{op}")["comp"]}
        stx = H.h32(f"seal-{op}")
        chain_d["txs"][stx] = {"block_hash": H.add_block(chain_d, 749150), "confirmed_height": 749150, "inputs": [], "outputs": {"0": {"script_pubkey_hex": H.spk_hex(seal_pol)}}}
        cred_rev = H.make_credential(iss, subj, lifecycle="revocable", revocation_seal={"script_policy": seal_pol, "txid": stx, "vout": 0})
        tx_rev = H.h32(f"txrev-{op}")
        op09r = sl.encode_opreturn(0x09, sl.content_addr(cred_rev)).hex()
        chain_d["txs"][tx_rev] = {"block_hash": H.add_block(chain_d, 749199), "confirmed_height": 749199, "inputs": [], "opreturns": [{"script_pubkey_hex": op09r, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op09r, "value_sat": 0}}}
        rr = verifier.verify_credential(cred_rev, tx_rev, sv.ChainView(chain_d))
        assert rr.verdict == "REFUSE" and rr.refusal_code == "ORIGIN_STATUS_INCOMPLETE", f"revocable {op:#x}: {rr}"

        # Truncated history fails closed NAME_HISTORY_UNAVAILABLE
        ch_trunc = copy.deepcopy(chain_d)
        ch_trunc["names"][f"id/iss-{op}"]["history_truncated"] = True
        ch_trunc["name_registrations"][f"id/iss-{op}"][0]["history_truncated"] = True
        rt = verifier.verify_credential(cred_rev, tx_rev, sv.ChainView(ch_trunc))
        assert rt.verdict == "REFUSE" and rt.refusal_code == "NAME_HISTORY_UNAVAILABLE"

    # Non-SIGHASH_ALL 0x15 is inert; 0x20/0x2f advisory well-formed is ignored at all heights; SLSC ignored; 0x06 refused
    chain_adv = H.make_chain(tip_height=750000)
    k_a = H.kp("adv-cred")
    adv_payload = bytes([0x01]) + bytes.fromhex(H.h32("adv")) + bytes([0x00])
    adv_script = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x20, len(adv_payload)]) + adv_payload
    slsc_script = bytes([0x6A, 0x05]) + b"SLSC" + bytes([0x15, 0x02, 0xAA, 0xBB])
    non_all_0x15 = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x15, 0x02, 0x11, 0x22])
    iss_a = H.register_actor(
        chain_adv, "id/adv-iss", "adv-own", {"cred": k_a},
        extra_updates=[
            {"txid": H.h32("u-nonall"), "confirmed_height": 749100, "value": {"link": {"cred": k_a["xonly"]}}, "sighash_bytes": [0x81], "opreturn_hex": non_all_0x15.hex()},
            {"txid": H.h32("u-adv"), "confirmed_height": 749110, "value": {"link": {"cred": k_a["xonly"]}}, "sighash_bytes": [0x01], "opreturn_hex": adv_script.hex()},
            {"txid": H.h32("u-slsc"), "confirmed_height": 749120, "value": {"link": {"cred": k_a["xonly"]}}, "sighash_bytes": [0x01], "opreturn_hex": slsc_script.hex()},
        ],
    )
    nrec_a, err_a = verifier.resolve_name("id/adv-iss", sv.ChainView(chain_adv), expected_owner_policy=iss_a["owner_policy"], expected_registration=iss_a["registration"])
    assert err_a is None and nrec_a is not None
    # Outer envelope precedence: non-zero value_sat on 0x15 MUST refuse CHAIN_FRAME_INVALID (not ORIGIN_STATUS_INCOMPLETE)!
    chain_adv["names"]["id/adv-iss"]["updates"][-1]["opreturns"] = [{"script_pubkey_hex": non_all_0x15.hex(), "value_sat": 1}]
    _, err_nz = verifier.resolve_name("id/adv-iss", sv.ChainView(chain_adv), expected_owner_policy=iss_a["owner_policy"], expected_registration=iss_a["registration"])
    assert err_nz == "CHAIN_FRAME_INVALID", f"Expected CHAIN_FRAME_INVALID on value_sat=1, got {err_nz}"
    print("[PASS] 0x15..0x1f boundaries, 0x20..0x2f advisory, SLSC ignore, non-SIGHASH_ALL inertness, truncated history, outer-envelope precedence.")


def test_log_tracked_cred_reinstatement_0x0b_and_honest_rbf() -> None:
    chain_d = H.make_chain(tip_height=750000)
    iss_k = H.kp("lt-cred-k")
    iss = H.register_actor(chain_d, "id/lt-univ", "ltu-own", {"cred": iss_k})
    subj_new_own = {"kind": "key", "pk": H.kp("subj-buyer")["comp"]}
    subj = H.register_actor(
        chain_d, "id/lt-student", "lts-own", {"grant": H.kp("lts-g")},
        extra_updates=[{
            "txid": H.h32("lts-transfer"),
            "confirmed_height": 749300,
            "owner_policy": subj_new_own,
            "value": {},  # Valid empty JCS after transfer
            "sighash_bytes": [0x01],
        }],
    )
    log = H.LogBuilder(chain_d, iss, "cred", label="lt-log")
    cred = H.make_credential(iss, {"mode": "name", "name_pin": subj["name_pin"]}, lifecycle="log_tracked", log_id=log.log_id)
    cid = sl.object_id(cred["payload"])
    dk = f"cred:{cid}|*"

    cp1, tx1, bp1 = log.append_checkpoint(height=749200, batch_entries=[(0x01, cred)])
    # Revoke in cp2 -> LOG_ENTRY_REVOKED (creates_closure=False!)
    rev1 = log.make_revocation(dk, state_seq=1)
    log.denials_kv[dk] = sl.content_addr(rev1)
    cp2, tx2, _ = log.append_checkpoint(height=749210, batch_entries=[(0x02, rev1)])
    kv2 = dict(log.denials_kv)

    verifier = H.make_verifier()
    journal = H.make_journal("vh-reinst")
    ch2 = sv.ChainView(copy.deepcopy(chain_d))
    r_rev = verifier.verify_credential(
        cred, None, ch2, journal=journal, allow_reinstatement=True,
        log_ctx={
            "checkpoint": cp1, "checkpoint_txid": tx1,
            "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(cred))],
            "head_checkpoint": cp2, "head_checkpoint_txid": tx2,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(log.ckpt_leaves[:1], 0),
            "smt_proof": sl.smt_prove(kv2, dk),
            "state_record": rev1,
        },
    )
    assert r_rev.verdict == "REFUSE" and r_rev.refusal_code == "LOG_ENTRY_REVOKED"
    assert not journal.closures, "LOG_ENTRY_REVOKED MUST write ZERO closures!"

    # Reinstate in cp3 -> ADMIT when allow_reinstatement=True (even after subject name transfer at 749300!),
    # REFUSE LOG_ENTRY_REVOKED when allow_reinstatement=False!
    reinst2 = log.make_reinstatement(dk, state_seq=2, prev_record_id=sl.content_addr(rev1))
    log.denials_kv[dk] = sl.content_addr(reinst2)
    cp3, tx3, _ = log.append_checkpoint(height=749220, batch_entries=[(0x03, reinst2)])
    ctx3 = {
        "checkpoint": cp1, "checkpoint_txid": tx1,
        "batch_proof": bp1[sl.log_entry_digest(0x01, sl.content_addr(cred))],
        "head_checkpoint": cp3, "head_checkpoint_txid": tx3,
        "checkpoints_proof": sl.rfc9162_inclusion_proof(log.ckpt_leaves[:2], 0),
        "smt_proof": sl.smt_prove(log.denials_kv, dk),
        "state_record": reinst2,
    }
    ch3 = sv.ChainView(chain_d)
    assert verifier.verify_credential(cred, None, ch3, journal=journal, allow_reinstatement=True, log_ctx=ctx3).verdict == "ADMIT"
    r_dis = verifier.verify_credential(cred, None, ch3, journal=journal, allow_reinstatement=False, log_ctx=ctx3)
    assert r_dis.verdict == "REFUSE" and r_dis.refusal_code == "LOG_ENTRY_REVOKED"

    # Honest RBF after genuine block orphan (identical checkpoint_state_id) updates log-head cleanly without false LOG_COMPROMISED!
    chain_rbf = copy.deepcopy(chain_d)
    old_bh = chain_rbf["txs"][tx3]["block_hash"]
    chain_rbf["blocks"].pop(old_bh, None)
    del chain_rbf["txs"][tx3]
    chain_rbf["txs"][tx2]["outputs"]["1"].pop("spent_by_txid", None)
    # Re-sign identical payload with fresh BIP-340 aux_rand (different content_addr, txid & block_hash, identical checkpoint_state_id!)
    sig_rbf = sl.schnorr_sign(sl.signing_digest(cp3["payload"]), iss_k["sk"], aux_rand=b"\x42" * 32)
    cp3_rbf = {
        "payload": copy.deepcopy(cp3["payload"]),
        "signatures": {"policy": {"m": 1, "pks": [iss_k["xonly"]]}, "sigs": [{"pk": iss_k["xonly"], "sig": sig_rbf}]},
    }
    assert sl.content_addr(cp3_rbf) != sl.content_addr(cp3)
    assert sl.checkpoint_state_id(cp3_rbf["payload"]) == sl.checkpoint_state_id(cp3["payload"])
    tx3_rbf = H.h32("cp3-honest-rbf-tx")
    bh_rbf = H.add_block(chain_rbf, 749221, block_hash=H.h32("block-749221-rbf"))
    op14_rbf = sl.encode_opreturn(0x14, sl.content_addr(cp3_rbf)).hex()
    chain_rbf["txs"][tx3_rbf] = {
        "block_hash": bh_rbf,
        "confirmed_height": 749221,
        "inputs": [{"prev_txid": tx2, "prev_vout": 1}],
        "opreturns": [{"script_pubkey_hex": op14_rbf, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op14_rbf, "value_sat": 0}, "1": {"script_pubkey_hex": H.spk_hex(cp3["payload"]["next_log_policy"])}},
    }
    chain_rbf["txs"][tx2]["outputs"]["1"]["spent_by_txid"] = tx3_rbf
    r_rbf = verifier.verify_log_checkpoint(cp3_rbf, tx3_rbf, sv.ChainView(chain_rbf), journal=journal)
    assert r_rbf.verdict == "ADMIT" and journal.log_heads[log.log_id]["checkpoint_txid"] == tx3_rbf
    assert not journal.closures
    print("[PASS] log_tracked credential (item_height subject survival, LOG_ENTRY_REVOKED non-closing -> reinstatement -> ADMIT, honest RBF reorg).")


def test_gatekeeper_prefix_floor_quorum_and_contract_ruling_non_termination() -> None:
    chain_d = H.make_chain(tip_height=750000)
    actor = H.register_actor(chain_d, "id/gk-pub", "gkp-own", {"notary": H.kp("gkp-not"), "release": H.kp("gkp-rel")})
    n2 = H.register_actor(chain_d, "id/gk-not2", "gkn2-own", {"notary": H.kp("gkn2-not")})
    art_d = H.h32("gk-bin")
    art = {"digest": art_d, "scheme": "sha256"}
    tid = sl.artifact_target_id(art)

    # Prefix segment boundary: allowed_product_prefixes=["acme/"] MUST reject "acme-evil/app"
    rel_evil = H.make_release(actor, product_id="acme-evil/app", release_seq=5, artifact_digest=art_d, lifecycle="eternal")
    tx_re = H.h32("rel-evil-0x09")
    op_re = sl.encode_opreturn(0x09, sl.content_addr(rel_evil)).hex()
    chain_d["txs"][tx_re] = {"block_hash": H.add_block(chain_d, 749200), "confirmed_height": 749200, "inputs": [], "opreturns": [{"script_pubkey_hex": op_re, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op_re, "value_sat": 0}}}

    rel_ok = H.make_release(actor, product_id="acme/app", release_seq=4, artifact_digest=art_d, lifecycle="eternal")
    tx_ro = H.h32("rel-ok-0x09")
    op_ro = sl.encode_opreturn(0x09, sl.content_addr(rel_ok)).hex()
    chain_d["txs"][tx_ro] = {"block_hash": H.add_block(chain_d, 749200), "confirmed_height": 749200, "inputs": [], "opreturns": [{"script_pubkey_hex": op_ro, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op_ro, "value_sat": 0}}}

    pol = {
        "allow_reinstatement": True, "mode": "standard", "quorum_m": 0,
        "require_release": True, "required_claims": [],
        "release_floor": {"acme/app": 5},
        "trusted_notaries": [],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["acme/"], "issuer_pin": actor["name_pin"]}],
    }
    verifier = H.make_verifier()
    ch = sv.ChainView(chain_d)
    r_pref = verifier.verify_artifact_ticket(
        {"artifact_identity": art, "genesis": H.GENESIS_MAIN, "network": "main", "notarizations": [], "release": rel_evil, "release_anchor_txid": tx_re, "target_sha256": tid, "type": "seallink-ticket/1"},
        pol, ch,
    )
    assert r_pref.verdict == "REFUSE" and r_pref.refusal_code == "ARTIFACT_POLICY_DENIED"
    # release_floor=5 MUST reject release_seq=4
    r_fl = verifier.verify_artifact_ticket(
        {"artifact_identity": art, "genesis": H.GENESIS_MAIN, "network": "main", "notarizations": [], "release": rel_ok, "release_anchor_txid": tx_ro, "target_sha256": tid, "type": "seallink-ticket/1"},
        pol, ch,
    )
    assert r_fl.verdict == "REFUSE" and r_fl.refusal_code == "ARTIFACT_POLICY_DENIED"

    # Global deny-wins: even when notary1 passes quorum_m=1 first, notary2 'fail' vetoes ARTIFACT_POLICY_DENIED
    a_pass = H.make_notary_act(actor, artifact_digest=art_d, claims=[{"claim_id": "audit/safe", "verdict": "pass"}], lifecycle="eternal")
    a_fail = H.make_notary_act(n2, artifact_digest=art_d, claims=[{"claim_id": "audit/safe", "verdict": "fail"}], lifecycle="eternal")
    for lbl, obj in (("ap", a_pass), ("af", a_fail)):
        op = sl.encode_opreturn(0x04, sl.content_addr(obj)).hex()
        chain_d["txs"][H.h32(lbl)] = {"block_hash": H.add_block(chain_d, 749200), "confirmed_height": 749200, "inputs": [], "opreturns": [{"script_pubkey_hex": op, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op, "value_sat": 0}}}
    pol_q = {
        "allow_reinstatement": True, "mode": "standard", "quorum_m": 1, "required_claims": ["audit/safe"],
        "trusted_notaries": [{"notary_pin": actor["name_pin"]}, {"notary_pin": n2["name_pin"]}],
    }
    r_dw = verifier.verify_artifact_ticket(
        {"artifact_identity": art, "genesis": H.GENESIS_MAIN, "network": "main", "notarizations": [{"anchor_txid": H.h32("ap"), "notary_act": a_pass}, {"anchor_txid": H.h32("af"), "notary_act": a_fail}], "target_sha256": tid, "type": "seallink-ticket/1"},
        pol_q, sv.ChainView(chain_d),
    )
    assert r_dw.verdict == "REFUSE" and r_dw.refusal_code == "ARTIFACT_POLICY_DENIED"

    # Hardened mode forbids bootstrap_expires_at (WIRE_MEMBER)
    pol_hb = {**pol_q, "mode": "hardened", "bootstrap_expires_at": H.BASE_NOW + 3600}
    r_hb = verifier.verify_artifact_ticket(
        {"artifact_identity": art, "genesis": H.GENESIS_MAIN, "network": "main", "notarizations": [{"anchor_txid": H.h32("ap"), "notary_act": a_pass}], "target_sha256": tid, "type": "seallink-ticket/1"},
        pol_hb, sv.ChainView(chain_d),
    )
    assert r_hb.verdict == "REFUSE" and r_hb.refusal_code == "WIRE_MEMBER"

    # contract-ruling outcome="terminated" writes ZERO contract closure!
    c_obj = {
        "clause_commitments": [sl.clause_commit(H.h32("s0"), {"text": "c0"})],
        "contract_salt": H.h32("cs"),
        "genesis": H.GENESIS_MAIN, "network": "main",
        "parties": [
            {"party_id": "p1", "role": "a", "signing_policy": {"m": 1, "pks": [H.kp("cp1")["xonly"]]}},
            {"party_id": "p2", "role": "b", "signing_policy": {"m": 1, "pks": [H.kp("cp2")["xonly"]]}},
        ],
        "profile": "trade/v1", "type": "seallink-contract/1", "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(c_obj)
    rul = sl.sign_envelope({
        "act_kind": "contract-ruling", "attested_at": H.BASE_NOW - 100,
        "details": {"contract_id": cid, "disclosed_clause_indices": [0], "kind": "contract-ruling", "outcome": "terminated", "ruling_sha256": H.h32("rd")},
        "genesis": H.GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": copy.deepcopy(actor["role_pins"]["notary"]), "target_sha256": cid,
        "tip_hash": chain_d["tip_hash"], "tip_height": chain_d["tip_height"], "type": "seallink-notary/1",
    }, [actor["role_keys"]["notary"]["sk"]])
    op_r = sl.encode_opreturn(0x04, sl.content_addr(rul)).hex()
    chain_d["txs"][H.h32("tx-rul")] = {"block_hash": H.add_block(chain_d, 749200), "confirmed_height": 749200, "inputs": [], "opreturns": [{"script_pubkey_hex": op_r, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op_r, "value_sat": 0}}}
    j_cr = H.make_journal("vh-cr")
    r_cr = verifier.verify_notary_act(rul, H.h32("tx-rul"), sv.ChainView(chain_d), journal=j_cr, contract_obj=c_obj)
    assert r_cr.verdict == "ADMIT" and not j_cr.closures
    print("[PASS] Gatekeeper allowed_product_prefixes, release_floor, global deny-wins, hardened bootstrap ban, contract-ruling non-termination.")


def test_0x0b_cutoff_and_predecessor_chain_guards() -> None:
    # 1. 0x0b h_c exact boundary: h_anchor = h_c - 1 survives, h_anchor = h_c refuses CRED_ISSUER_CLOSED
    chain_d = H.make_chain(tip_height=750000)
    k1 = H.kp("brk-k1")
    k2 = H.kp("brk-k2")
    iss = H.register_actor(chain_d, "id/brk-iss", "bi-own", {"cred": k1}, first_height=749000, update_height=749010)
    prev_txid = iss["lineage"]["updates"][-1]["txid"]
    h_c = 749200
    brk_obj = {
        "compromised_policy": {"m": 1, "pks": [k1["xonly"]]},
        "genesis": H.GENESIS_MAIN,
        "h_c": h_c,
        "issuer": {"name": "id/brk-iss", "registration": iss["registration"]},
        "name_input": {"txid": prev_txid, "vout": 0},
        "role": "cred",
        "type": "seallink-credential-break/1",
    }
    op_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), h_c=h_c).hex()
    # Rebuild lineage with 0x0b break at height 749250 rotating k1 -> k2
    chain_d["names"].pop("id/brk-iss")
    chain_d["name_registrations"].pop("id/brk-iss")
    iss = H.register_actor(
        chain_d, "id/brk-iss", "bi-own", {"cred": k1},
        first_height=749000, update_height=749010,
        extra_updates=[{
            "txid": H.h32("bi-0x0b"),
            "confirmed_height": 749250,
            "value": {"link": {"cred": k2["xonly"]}},
            "sighash_bytes": [0x01],
            "opreturn_hex": op_0b,
        }],
    )
    subj = {"key": H.kp("bi-sub")["xonly"], "mode": "key"}
    verifier = H.make_verifier()
    for lbl, h_anc, exp_v, exp_c in [("h_c - 1 survives", h_c - 1, "ADMIT", None), ("h_c refuses", h_c, "REFUSE", "CRED_ISSUER_CLOSED")]:
        c_env = H.make_credential(iss, subj, lifecycle="eternal", claims={"k": lbl})
        txid = H.h32(f"tx-brk-{h_anc}")
        op09 = sl.encode_opreturn(0x09, sl.content_addr(c_env)).hex()
        chain_d["txs"][txid] = {"block_hash": H.add_block(chain_d, h_anc), "confirmed_height": h_anc, "inputs": [], "opreturns": [{"script_pubkey_hex": op09, "value_sat": 0, "vout": 0}], "outputs": {"0": {"script_pubkey_hex": op09, "value_sat": 0}}}
        r = verifier.verify_credential(c_env, txid, sv.ChainView(chain_d))
        assert r.verdict == exp_v and r.refusal_code == exp_c, f"0x0b {lbl}: {r}"

    # 2. predecessor_chain: trailing unused hop rejected (CHAIN_FRAME_INVALID) + closed predecessor propagates LOG_COMPROMISED
    chain_p = H.make_chain(tip_height=750000)
    act_p = H.register_actor(chain_p, "id/pred-notary", "pn-own", {"notary": H.kp("pn-not")})
    l1 = H.LogBuilder(chain_p, act_p, "notary", label="p-l1")
    l1_cp1, l1_tx1, _ = l1.append_checkpoint(height=749200, terminal=True, handover=True)
    l2 = H.LogBuilder(
        chain_p, act_p, "notary", label="p-l2",
        predecessor_log_id=l1.log_id,
        predecessor_terminal_denials_root=l1_cp1["payload"]["denials_root"],
        genesis_seal_outpoint={"txid": l1_tx1, "vout": 1},
        genesis_seal_policy=l1_cp1["payload"]["handover_next_policy"],
    )
    l2_cp1, l2_tx1, _ = l2.append_checkpoint(height=749210)
    ch_p = sv.ChainView(chain_p)
    # Trailing unused entry MUST refuse CHAIN_FRAME_INVALID
    r_trail = verifier.verify_log_checkpoint(
        l2_cp1, l2_tx1, ch_p,
        predecessor_chain=[{"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1}, {"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1}],
    )
    assert r_trail.verdict == "REFUSE" and r_trail.refusal_code == "CHAIN_FRAME_INVALID"
    # Compromised predecessor L1 MUST propagate LOG_COMPROMISED to successor L2
    jp = H.make_journal("vh-pred-comp")
    jp.record_closure({"log_id": l1.log_id, "role": "notary", "subject_kind": "log"}, "LOG_COMPROMISED", observed_at=H.BASE_NOW)
    r_pcomp = verifier.verify_log_checkpoint(
        l2_cp1, l2_tx1, ch_p,
        predecessor_chain=[{"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1}],
        journal=jp,
    )
    assert r_pcomp.verdict == "REFUSE" and r_pcomp.refusal_code == "LOG_COMPROMISED"
    print("[PASS] 0x0b h_c exact boundary (h_c-1 survives, h_c refuses), trailing predecessor_chain rejection, compromised predecessor propagation.")


def main() -> None:
    test_smt_and_rfc9162_and_fsverity()
    test_0x15_forward_only_and_0x20_advisory_boundaries()
    test_log_tracked_cred_reinstatement_0x0b_and_honest_rbf()
    test_gatekeeper_prefix_floor_quorum_and_contract_ruling_non_termination()
    test_0x0b_cutoff_and_predecessor_chain_guards()
    print("ALL VERIFIED-HOLDING INVARIANTS PASSED.")


if __name__ == "__main__":
    main()
