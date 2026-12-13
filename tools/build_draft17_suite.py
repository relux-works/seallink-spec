#!/usr/bin/env python3
"""
Permanent v1.0.0-draft.17 Security, Architectural-Decision & Clean-Room Parity Conformance Suite.

Appends `d17-*` regression and boundary cases into `vectors/security-conformance.json`,
covering:
  - Decision #1: 0x14 transitive checkpoint_state_id (3-step parent-swap RBF ADMIT vs reorg mutation LOG_COMPROMISED)
  - Decision #2 (D17-B01): 80-byte self-describing 0x13 (wire validation, forged hidden B_2 split-brain immunity + 0x0c rescue, inert bad b2_reg)
  - Decision #3: record_head=True default manifest rollback protection & removed_sets non-resurrection
  - Decision #4 (D17-B07): migration-accept receipt_key binding + stage zero journal writes
  - Decision #5 (D17-B16, L4-01..05): Tier-2 SPV mandatory non-regtest checkpoint, expected_cursor, Page-1 FIRSTUPDATE, unconditional expiry, nc28.0 short MTP(min(h+1,11))
  - Decision #6b & #6d (D17-B08, B1-28): Ward historical assent 0x01/0x02 only (0x07 assent_output refused), termination_branch vs seal policy, 0x08 seal spend + Profile W
  - Blind Spots #1–#4: prevout-bound Profile W witness, single_use+mode="name" replay/uncertain ordering, FIDO2 expected_rp_id + exact origin + purpose tag, active-chain blocks[block_hash]
  - D17-B02/B03/B05/B11/B12/H01/H07/H12/H20/H22 + Clean-room B1-01/B1-02/B1-05/L3-22/L3-23/L3-40/L3-50
"""

from __future__ import annotations

import copy
import json
import struct
from typing import Any, Callable

import build_draft11_suite as bd11
import build_draft13_suite as bd13
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = rm.GENESIS_MAIN
GENESIS_REG = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def _h32(label: str) -> str:
    return sl.sha256(f"seallink-d17:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"d17-{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def _issuance_digest(grant_env: dict[str, Any], *, genesis: str = GENESIS_MAIN) -> str:
    return sl.signing_digest({
        "genesis": genesis,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": sl.object_id(grant_env["payload"]),
        "type": "seallink-issuance/1",
    }).hex()


def _b64u(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _raw_fido2_env(
    payload: dict[str, Any],
    p256_sk: int,
    *,
    rp_id: str,
    auth_data: bytes,
    client_data_bytes: bytes,
) -> dict[str, Any]:
    pk = sl.p256_compressed_pubkey(p256_sk)
    sig_hex = sl.p256_sign_low_s(sl.sha256(auth_data + sl.sha256(client_data_bytes)), p256_sk)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"alg": "fido2-es256", "m": 1, "pks": [pk], "rp_id": rp_id},
            "sigs": [{
                "authenticator_data_hex": auth_data.hex(),
                "client_data_hex": client_data_bytes.hex(),
                "pk": pk,
                "sig": sig_hex,
            }],
        },
    }


def _nested_cbor_map(depth: int) -> bytes:
    """Build canonical CBOR map nested to exact depth (root map = depth 1): {1: {1: ... true}}."""
    assert depth >= 1
    out = b"\xf5"  # CBOR true
    for _ in range(depth):
        out = b"\xa1\x01" + out
    return out


def add_draft17_conformance_cases(add: Callable[..., None]) -> None:
    fx0 = rm._base_invocation_fixture()
    now0 = fx0["chain"]["now"]

    # ========================================================================
    # SECTION 1: Decision #1 — Transitive 0x14 checkpoint_state_id (RBF + Reorg)
    # ========================================================================
    eco1 = bd11._build_log_ecosystem("d17-rbf3", role="notary", with_4_checkpoints=True)
    # 3-step parent-swap RBF: cp1 -> cp1_rbf (new txid, same state_id), cp2 -> cp2_rbf (points to cp1_rbf), cp3 -> cp3_rbf (points to cp2_rbf)
    cp1_rbf_tx = _h32("d17-rbf3-cp1-new")
    cp2_rbf_tx = _h32("d17-rbf3-cp2-new")
    cp3_rbf_tx = _h32("d17-rbf3-cp3-new")
    cp1_rbf_p = copy.deepcopy(eco1["cp1_env"]["payload"])
    cp1_rbf_env = sl.sign_envelope(cp1_rbf_p, [eco1["iss_role"]["sk"]])
    cp1_sid = sl.checkpoint_state_id(cp1_rbf_p)
    cp2_rbf_p = {
        **copy.deepcopy(eco1["cp2_env"]["payload"]),
        "prev_checkpoint_id": cp1_sid,
        "prev_log_outpoint": {"txid": cp1_rbf_tx, "vout": 1},
    }
    cp2_rbf_env = sl.sign_envelope(cp2_rbf_p, [eco1["iss_role"]["sk"]])
    cp2_sid = sl.checkpoint_state_id(cp2_rbf_p)
    assert cp2_sid == sl.checkpoint_state_id(eco1["cp2_env"]["payload"])
    cp3_rbf_p = {
        **copy.deepcopy(eco1["cp3_env"]["payload"]),
        "prev_checkpoint_id": cp2_sid,
        "prev_log_outpoint": {"txid": cp2_rbf_tx, "vout": 1},
    }
    cp3_rbf_env = sl.sign_envelope(cp3_rbf_p, [eco1["iss_role"]["sk"]])
    assert sl.checkpoint_state_id(cp3_rbf_p) == sl.checkpoint_state_id(eco1["cp3_env"]["payload"])

    ch_rbf3 = copy.deepcopy(eco1["chain_at_cp3"])
    # Orphan original cp1/cp2/cp3 txs cleanly (removing any block hashes at their heights) and replace chain with cp1_rbf -> cp2_rbf -> cp3_rbf!
    old_heights = set()
    for old_tx in (eco1["cp1_tx"], eco1["cp2_tx"], eco1["cp3_tx"]):
        old_rec = ch_rbf3["txs"].get(old_tx, {})
        old_bh = old_rec.get("block_hash")
        if old_bh:
            ch_rbf3["blocks"].pop(old_bh, None)
        if old_rec.get("confirmed_height") is not None:
            old_heights.add(int(old_rec["confirmed_height"]))
        ch_rbf3["txs"].pop(old_tx, None)
    for bh_k in [k for k, v in ch_rbf3["blocks"].items() if int(v) in old_heights]:
        ch_rbf3["blocks"].pop(bh_k, None)
    ch_rbf3["txs"][eco1["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = cp1_rbf_tx
    ch_rbf3["txs"][cp1_rbf_tx] = {
        "block_hash": _h32("d17-rbf3-blk1"),
        "confirmed_height": 749201,
        "inputs": [rm.make_policy_input(eco1["gen_op"]["txid"], 0, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_rbf_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"]), "spent_by_txid": cp2_rbf_tx}},
    }
    ch_rbf3["txs"][cp2_rbf_tx] = {
        "block_hash": _h32("d17-rbf3-blk2"),
        "confirmed_height": 749211,
        "inputs": [rm.make_policy_input(cp1_rbf_tx, 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_rbf_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"]), "spent_by_txid": cp3_rbf_tx}},
    }
    ch_rbf3["txs"][cp3_rbf_tx] = {
        "block_hash": _h32("d17-rbf3-blk3"),
        "confirmed_height": 749221,
        "inputs": [rm.make_policy_input(cp2_rbf_tx, 1, eco1["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3_rbf_env)).hex(),
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(eco1["seal_pol"])}},
    }
    ch_rbf2 = copy.deepcopy(ch_rbf3)
    ch_rbf2["txs"].pop(cp3_rbf_tx, None)
    ch_rbf2["txs"][cp2_rbf_tx]["outputs"]["1"].pop("spent_by_txid", None)
    add(
        "d17-dec1-0x14-3step-parent-swap-rbf-admit",
        ["SL-CONT-012"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d17-rbf3-j")},
            "steps": [
                {"chain": eco1["chain_at_cp2"], "checkpoint": eco1["cp2_env"], "checkpoint_txid": eco1["cp2_tx"], "kind": "log_checkpoint", "label": "persist-orig-cp2", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_rbf2, "checkpoint": cp2_rbf_env, "checkpoint_txid": cp2_rbf_tx, "kind": "log_checkpoint", "label": "rbf-same-state-id-cp2", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_rbf3, "checkpoint": cp3_rbf_env, "checkpoint_txid": cp3_rbf_tx, "kind": "log_checkpoint", "label": "advance-cp3-post-rbf", "want_refusal": None, "want_verdict": "ADMIT"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (#1): Transitive checkpoint_state_id preserves honest 3-step parent-swap RBF (cp1_rbf -> cp2_rbf -> cp3_rbf) with zero false LOG_COMPROMISED.",
    )

    # Same-seq reorg mutating batch_root (even with identical denials_root!) MUST refuse LOG_COMPROMISED!
    cp2_mut_br_p = {**cp2_rbf_p, "batch_count": 1, "batch_root": _h32("d17-forged-batch-root"), "cumulative_entries_count": cp2_rbf_p["cumulative_entries_count"] + 1}
    cp2_mut_br_env = sl.sign_envelope(cp2_mut_br_p, [eco1["iss_role"]["sk"]])
    ch_rbf_mut_br = copy.deepcopy(ch_rbf2)
    ch_rbf_mut_br["txs"][cp2_rbf_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(cp2_mut_br_env)).hex()
    add(
        "d17-dec1-0x14-reorg-mutated-batch-root-compromised",
        ["SL-CONT-012", "SL-CONT-013"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d17-reorg-br-j")},
            "steps": [
                {"chain": eco1["chain_at_cp2"], "checkpoint": eco1["cp2_env"], "checkpoint_txid": eco1["cp2_tx"], "kind": "log_checkpoint", "label": "persist-orig-cp2", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_rbf_mut_br, "checkpoint": cp2_mut_br_env, "checkpoint_txid": cp2_rbf_tx, "expect_closures_delta": 1, "kind": "log_checkpoint", "label": "reorg-mutated-batch-root", "want_refusal": "LOG_COMPROMISED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (#1): Same-seq reorg mutating batch_root (identical denials_root) changes checkpoint_state_id and MUST refuse LOG_COMPROMISED + persist closure.",
    )

    # ========================================================================
    # SECTION 2: Decision #2 (D17-B01) — 80-Byte Self-Describing 0x13
    # ========================================================================
    # 2.1 Wire framing: valid 82B 0x13 (D19-DEC-2A: uint32 b2_reg_vout) decodes; old 34B 0x13 or loc_type!=0x00 refuses CHAIN_FRAME_INVALID!
    cand_80 = _h32("d17-0x13-cand")
    b2reg_80 = _h32("d17-0x13-b2reg")
    spk_80_ok = sl.encode_opreturn(0x13, cand_80, b2_reg_txid_hex=b2reg_80, b2_reg_vout=2, delay_blocks=144)
    assert len(spk_80_ok) == 82
    # Construct legacy 34B 0x13 frame & bad loc_type=0x01 82B frame
    pl_short_13 = bytes([0x01]) + bytes.fromhex(cand_80) + bytes([0x00])
    spk_short_13 = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x13, len(pl_short_13)]) + pl_short_13
    spk_bad_loc_13 = spk_80_ok[:-1] + bytes([0x01])
    add(
        "d17-dec2-0x13-82b-frame-valid-decode-admit",
        ["SL-LDGR-010", "SL-ORIG-017"],
        "opreturn_decode",
        {"script_pubkey_hex": spk_80_ok.hex()},
        "ADMIT",
        None,
        "draft.17 (#2): 82-byte self-describing 0x13 OP_RETURN (74B payload, loc_type=0x00) decodes cleanly.",
    )
    add(
        "d17-dec2-0x13-legacy-34b-frame-refuse",
        ["SL-LDGR-010", "SL-ORIG-017"],
        "opreturn_decode",
        {"script_pubkey_hex": spk_short_13.hex()},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (#2): Legacy 34-byte 0x13 payload without (b2_reg_txid, b2_reg_vout, delay_blocks) MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d17-dec2-0x13-nonzero-loc-type-refuse",
        ["SL-LDGR-010", "SL-ORIG-017"],
        "opreturn_decode",
        {"script_pubkey_hex": spk_bad_loc_13.hex()},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (#2): 80-byte 0x13 frame with loc_type != 0x00 MUST refuse CHAIN_FRAME_INVALID.",
    )

    # 2.2 Split-brain immunity: attacker broadcasts on-chain-valid 80B 0x13 with real b2_reg + forged cand_id of invalid B_2_fake!
    #     - Verifier A sees B_2_fake -> ORIGIN_BINDING_INVALID (NEVER rolls back to B_1!)
    #     - Verifier B never sees B_2_fake -> ORIGIN_STATUS_INCOMPLETE (NEVER rolls back to B_1!)
    #     - Dual-party 0x0c (supersedes == forged_cand_id, seq == 3) rescues BOTH verifiers identically to B_3!
    rb_sb = bd11._build_autonomous_origin_rebind_fixture("d17-sb", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    b2_fake = {**copy.deepcopy(rb_sb["_b2"]), "supersedes_binding_id": _h32("d17-wrong-supersedes")}
    fake_cid = sl.object_id(b2_fake)
    fake_opret = sl.encode_opreturn(
        0x13, fake_cid,
        b2_reg_txid_hex=rb_sb["_b2"]["registration"]["txid"],
        b2_reg_vout=rb_sb["_b2"]["registration"]["vout"],
        delay_blocks=144,
    ).hex()
    t_reb_sb = rb_sb["chain"]["names"][rb_sb["_b1"]["name"]]["updates"][-1]["txid"]
    rb_sb["chain"]["names"][rb_sb["_b1"]["name"]]["updates"][-1]["opreturn_hex"] = fake_opret
    rb_sb["chain"]["txs"][t_reb_sb]["opreturn_hex"] = fake_opret
    ob_sb_shown = copy.deepcopy(rb_sb["origin_bundle"])
    ob_sb_shown["voluntary_rebind_bindings"] = [b2_fake]
    ob_sb_hidden = copy.deepcopy(rb_sb["origin_bundle"])
    ob_sb_hidden.pop("voluntary_rebind_bindings", None)
    add(
        "d17-dec2-0x13-forged-b2-shown-refuses-no-rollback",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_sb["chain"], "origin_bundle": ob_sb_shown, "trusted_origin_issuer_pins": rb_sb["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_BINDING_INVALID",
        "draft.17 (#2): Matured 80B 0x13 with invalid off-chain B_2_fake refuses ORIGIN_BINDING_INVALID and NEVER rolls back to B_1.",
    )
    add(
        "d17-dec2-0x13-forged-b2-hidden-refuses-no-rollback",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_sb["chain"], "origin_bundle": ob_sb_hidden, "trusted_origin_issuer_pins": rb_sb["trusted_origin_issuer_pins"]},
        "REFUSE",
        "ORIGIN_STATUS_INCOMPLETE",
        "draft.17 (#2): Matured 80B 0x13 with withheld B_2_fake refuses ORIGIN_STATUS_INCOMPLETE and NEVER rolls back to B_1.",
    )
    # 0x0c rescuing deterministically from (active_id=fake_cid, seq=2) -> B_3 (seq=3) regardless of whether B_2_fake was shown or hidden!
    ch_sb_resc = copy.deepcopy(rb_sb["chain"])
    rm.sync_chain_tip(ch_sb_resc, height=749900)
    b3_sb_pol = {"kind": "key", "pk": _kp("d17-sb-b3")["comp"]}
    b3_sb = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/d17-sb-b3", "network": "main",
        "next_recovery_policy": rb_sb["_rec_pol"], "next_recovery_vout": 0, "origin_id": rb_sb["_oid"],
        "owner_policy": b3_sb_pol, "registration": {"txid": _h32("d17-sb-b3-reg"), "vout": 0},
        "seq": 3, "supersedes_binding_id": fake_cid, "type": "seallink-name-binding/1",
    }
    rtx_sb = _h32("d17-sb-0x0c")
    ch_sb_resc["txs"][rb_sb["_rec_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = rtx_sb
    ch_sb_resc["txs"][rtx_sb] = {
        "confirmed_height": 749660,
        "inputs": [rm.make_policy_input(rb_sb["_rec_seal_tx"], 0, rb_sb["_rec_pol"])],
        "opreturn_hex": rm.encode_0c(b3_sb).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rb_sb["_rec_pol"])}},
    }
    ch_sb_resc["names"]["id/d17-sb-b3"] = sv.make_name_history(
        "id/d17-sb-b3", b3_sb["registration"], b3_sb_pol, {"link": {"origin": rb_sb["_oid"]}},
        first_height=749650, update_height=749655,
    )
    ob_sb_resc_shown = {**copy.deepcopy(ob_sb_shown), "recovery_bindings": [b3_sb]}
    ob_sb_resc_hidden = {**copy.deepcopy(ob_sb_hidden), "recovery_bindings": [b3_sb]}
    add(
        "d17-dec2-0x13-forged-b2-rescued-by-0x0c-shown-admit",
        ["SL-ORIG-017", "SL-ORIG-011"],
        "origin_status",
        {"chain": ch_sb_resc, "expect_active_name": "id/d17-sb-b3", "origin_bundle": ob_sb_resc_shown, "trusted_origin_issuer_pins": rb_sb["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "draft.17 (#2): 0x0c (supersedes=fake_cid, seq=3) rescues deterministically to B_3 when B_2_fake is shown.",
    )
    add(
        "d17-dec2-0x13-forged-b2-rescued-by-0x0c-hidden-admit",
        ["SL-ORIG-017", "SL-ORIG-011"],
        "origin_status",
        {"chain": ch_sb_resc, "expect_active_name": "id/d17-sb-b3", "origin_bundle": ob_sb_resc_hidden, "trusted_origin_issuer_pins": rb_sb["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "draft.17 (#2): 0x0c (supersedes=fake_cid, seq=3) rescues deterministically to B_3 identically when B_2_fake is withheld (zero split-brain).",
    )

    # 2.3 On-chain invalid b2_reg (positively absent txid in 82B 0x13 via absent_txids, D19-DEC-2C) is inert -> B_1 survives!
    rb_inert = bd11._build_autonomous_origin_rebind_fixture("d17-inert", h_offer=749450, h_13=749500, h_act=None, tip_h=749700)
    nonexist_reg_txid = _h32("d17-nonexistent-reg")
    inert_opret = sl.encode_opreturn(0x13, _h32("d17-inert-cid"), b2_reg_txid_hex=nonexist_reg_txid, b2_reg_vout=0, delay_blocks=144).hex()
    t_reb_in = rb_inert["chain"]["names"][rb_inert["_b1"]["name"]]["updates"][-1]["txid"]
    rb_inert["chain"]["names"][rb_inert["_b1"]["name"]]["updates"][-1]["opreturn_hex"] = inert_opret
    rb_inert["chain"]["txs"][t_reb_in]["opreturn_hex"] = inert_opret
    rb_inert["chain"]["absent_txids"] = [nonexist_reg_txid]
    rb_inert["origin_bundle"].pop("voluntary_rebind_bindings", None)
    add(
        "d17-dec2-0x13-unregistered-b2-reg-inert-b1-survives",
        ["SL-ORIG-017"],
        "origin_status",
        {"chain": rb_inert["chain"], "expect_active_name": rb_inert["_b1"]["name"], "expect_rebind_outcome": "rejected", "origin_bundle": rb_inert["origin_bundle"], "trusted_origin_issuer_pins": rb_inert["trusted_origin_issuer_pins"]},
        "ADMIT_AUTONOMOUS",
        None,
        "draft.17 (#2) / D19-DEC-2C: 82B 0x13 referencing a positively absent b2_reg (in absent_txids) is rejected inertly on-chain and B_1 survives.",
    )

    # ========================================================================
    # SECTION 3: Decision #3 (record_head=True) & Decision #4 (Migration)
    # ========================================================================
    fx_rh = rm._base_invocation_fixture()
    man_rh1 = {"network": "main", "owner": "id/alice", "seq": 1, "type": "seallink-manifest/1"}
    man_rh2 = {"network": "main", "owner": "id/alice", "seq": 2, "type": "seallink-manifest/1"}
    mh_rh1, mh_rh2 = sl.content_addr(man_rh1), sl.content_addr(man_rh2)
    ch_rh1 = copy.deepcopy(fx_rh["chain"])
    ch_rh1["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_rh["_alice_reg"], fx_rh["_alice_owner_pol"],
        {"link": {"grant": fx_rh["_keys"]["alice_gr"]["xonly"]}, "m": {"h": mh_rh1, "s": 1}},
        first_height=748000, update_height=749000,
    )
    ch_rh2 = copy.deepcopy(fx_rh["chain"])
    ch_rh2["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx_rh["_alice_reg"], fx_rh["_alice_owner_pol"],
        {"link": {"grant": fx_rh["_keys"]["alice_gr"]["xonly"]}, "m": {"h": mh_rh2, "s": 2}},
        first_height=748000, update_height=749000,
    )
    add(
        "d17-dec3-record-head-default-catches-manifest-rollback",
        ["SL-IDEN-008"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d17-rh-j")},
            "steps": [
                {"chain": ch_rh2, "expect_entries_delta": 1, "expected_owner_policy": fx_rh["_alice_owner_pol"], "expected_registration": fx_rh["_alice_reg"], "kind": "manifest", "label": "resolve-seq2", "manifests": {mh_rh2: man_rh2}, "name": "id/alice", "want_refusal": None, "want_verdict": "ADMIT"},
                {"chain": ch_rh2, "expect_entries_delta": 0, "expected_owner_policy": fx_rh["_alice_owner_pol"], "expected_registration": fx_rh["_alice_reg"], "kind": "manifest", "label": "malformed-map", "manifests": {mh_rh2: "not-a-manifest"}, "name": "id/alice", "want_refusal": "WIRE_MEMBER", "want_verdict": "REFUSE"},
                {"kind": "replay_restart", "label": "restart"},
                {"chain": ch_rh1, "expect_entries_delta": 0, "expected_owner_policy": fx_rh["_alice_owner_pol"], "expected_registration": fx_rh["_alice_reg"], "kind": "manifest", "label": "rollback-seq1-refuse", "manifests": {mh_rh1: man_rh1}, "name": "id/alice", "want_refusal": "MANIFEST_ROLLBACK", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (#3): Default record_head=True persists manifest-head at seq=2 and refuses eclipsed seq=1 rollback across restart with MANIFEST_ROLLBACK.",
    )

    # Decision #4 (D17-B07): migration-accept receipt_key binding + stage zero journal writes + L3-40/41 export filter
    def _mk_d17_mig(tag: str, items: list[dict[str, Any]], *, accept_sk: int | None = None) -> dict[str, Any]:
        fx_m = rm._base_invocation_fixture()
        src_rcpt = fx_m["_keys"]["host_rcpt"]
        dst_rcpt = _kp(f"d17-mig-dst-rcpt-{tag}")
        mid = _h32(f"d17-mig-id-{tag}")
        inv_obj = {"holder_name": "id/alice", "items": items, "label": "work", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_obj)).hex()
        dest_pin = {"name": "id/mail-svc-d17", "owner_policy": fx_m["_host_owner_pol"], "registration": {"txid": _h32(f"d17-dst-reg-{tag}"), "vout": 0}}
        src_pin = {"name": "id/mail-host-a", "owner_policy": fx_m["_host_owner_pol"], "registration": fx_m["_host_reg"]}
        holder_pin = {"name": "id/alice", "owner_policy": fx_m["_alice_owner_pol"], "registration": fx_m["_alice_reg"]}
        mp = {
            "dest_executor": dest_pin, "genesis": GENESIS_MAIN, "holder": holder_pin, "inventory_sha256": inv_sha,
            "issued_at": now0, "journal_commitment": _h32(f"d17-mig-jc-{tag}"), "journal_pos": 10,
            "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
            "source_executor": src_pin, "type": "seallink-migration/1",
        }
        menv = sl.sign_envelope(mp, [src_rcpt["sk"]])
        ch_m = copy.deepcopy(fx_m["chain"])
        mans = copy.deepcopy(fx_m["bundle"]["manifests"])
        dst_man = {
            "network": "main", "owner": "id/mail-svc-d17", "seq": 1,
            "service": {"actions": ["mail/read"], "endpoint": "https://mail-d17.example.org/seallink", "receipt_key": dst_rcpt["xonly"], "service_type": "mail"},
            "type": "seallink-manifest/1",
        }
        dst_man_h = sl.content_addr(dst_man)
        ch_m["names"]["id/mail-svc-d17"] = sv.make_name_history(
            "id/mail-svc-d17", dest_pin["registration"], dest_pin["owner_policy"],
            {"m": {"h": dst_man_h, "s": 1}}, first_height=748000, update_height=749000,
        )
        al_man_d = copy.deepcopy(fx_m["_alice_man"])
        al_man_d["providers"] = [{"label": "work", "provider": dest_pin, "service_type": "mail"}]
        al_man_d_h = sl.content_addr(al_man_d)
        ch_m["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx_m["_alice_reg"], fx_m["_alice_owner_pol"],
            {"link": {"grant": fx_m["_keys"]["alice_gr"]["xonly"]}, "m": {"h": al_man_d_h, "s": 1}},
            first_height=748000, update_height=749000,
        )
        mans[dst_man_h] = dst_man
        mans[al_man_d_h] = al_man_d
        f_stmt = sl.sign_envelope({
            "genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10,
            "seq": 1, "statement_kind": "migration-fence",
            "subject": {
                "dest_executor": dest_pin, "holder": holder_pin, "inventory_sha256": inv_sha, "migration_id": mid,
                "predecessor_grant_seals": [], "source_journal_commitment": _h32(f"d17-mig-jc-{tag}"), "source_journal_pos": 10,
            },
            "type": "seallink-statement/1",
        }, [src_rcpt["sk"]])
        h_assent = sl.sign_envelope({
            "expires_at": now0 + 600, "genesis": GENESIS_MAIN, "issued_at": now0 - 10, "network": "main",
            "nonce": _h32(f"d17-mig-ha-{tag}"), "party_id": "holder-1", "party_name": "id/alice", "party_role": "holder",
            "target_id": sl.object_id(mp), "target_type": "seallink-migration/1", "type": "seallink-assent/1",
        }, [fx_m["_keys"]["alice_gr"]["sk"]])
        acc_stmt = sl.sign_envelope({
            "genesis": GENESIS_MAIN, "issuer": dest_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10,
            "seq": 1, "statement_kind": "migration-accept",
            "subject": {"fencing_statement_id": sl.object_id(f_stmt["payload"]), "holder": holder_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
            "type": "seallink-statement/1",
        }, [dst_rcpt["sk"] if accept_sk is None else accept_sk])
        return {
            "chain": ch_m,
            "dest_accept_stmt": acc_stmt,
            "export_bundle": {"fencing_statement": f_stmt, "inventory": inv_obj, "source_journal_commitment": _h32(f"d17-mig-jc-{tag}"), "source_journal_pos": 10},
            "holder_assent": h_assent,
            "journal": {"journal_id": _h32(f"d17-mig-j-{tag}")},
            "local_executor_pin": dest_pin,
            "manifests": mans,
            "migration": menv,
        }

    std_item = [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("d17-m1"), "size_bytes": "128"}]
    add(
        "d17-dec4-migration-accept-service-receipt-key-admit",
        ["SL-SERV-003"],
        "migration",
        {**_mk_d17_mig("rk-ok", std_item), "mode": "activate"},
        "ADMIT",
        None,
        "draft.17 (#4 / D17-B07): migration-accept signed by destination manifest service.receipt_key admits cleanly.",
        module="service-migration",
    )
    add(
        "d17-dec4-migration-accept-forged-signer-refuse",
        ["SL-SERV-003"],
        "migration",
        {**_mk_d17_mig("rk-forg", std_item, accept_sk=_kp("d17-mig-forger")["sk"]), "mode": "activate"},
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "draft.17 (#4 / D17-B07): migration-accept signed by unauthorized key MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    mig_stage_fx = _mk_d17_mig("stage-0w", std_item)
    add(
        "d17-dec4-migration-stage-zero-journal-writes-admit",
        ["SL-SERV-003"],
        "multi_step_journal",
        {
            "journal": {"journal_id": _h32("d17-mig-stage-j")},
            "steps": [{
                **{k: v for k, v in mig_stage_fx.items() if k != "journal"},
                "expect_entries_delta": 0,
                "kind": "migration",
                "label": "stage-zero-writes",
                "mode": "stage",
                "want_refusal": None,
                "want_verdict": "ADMIT",
            }],
        },
        "ADMIT",
        None,
        "draft.17 (#3 / #4): verify_migration(mode='stage') performs zero journal writes while still validating manifest rollback.",
        module="service-migration",
    )
    add(
        "d17-l340-migration-export-nested-dotenv-refuse",
        ["SL-SERV-003"],
        "migration",
        {**_mk_d17_mig("env-sec", [{"media_type": "text/plain", "path": "app/.env.production", "sha256": _h32("d17-env-sec"), "size_bytes": "32"}]), "mode": "stage"},
        "REFUSE",
        "SERVICE_MIGRATION_INVALID",
        "draft.17 (L3-40/41): Export inventory containing nested app/.env.production MUST refuse SERVICE_MIGRATION_INVALID.",
        module="service-migration",
    )
    add(
        "d17-l340-migration-export-benign-keynotes-admit",
        ["SL-SERV-003"],
        "migration",
        {**_mk_d17_mig("benign", [{"media_type": "text/plain", "path": "data/keynotes/keys_summary.txt", "sha256": _h32("d17-benign"), "size_bytes": "64"}]), "mode": "stage"},
        "ADMIT",
        None,
        "draft.17 (L3-40/41): Export inventory with benign path data/keynotes/keys_summary.txt is NOT false-refused.",
        module="service-migration",
    )

    # ========================================================================
    # SECTION 4: Decision #5 (D17-B16, L4-01..05) — Tier-2 SPV Hardening
    # ========================================================================
    t2_k = _kp("d17-t2-own")
    t2_pol = {"kind": "key", "pk": t2_k["comp"]}
    pr_u_only, hdr_u_only = bd11._build_synthetic_spv_proof("d17-t2-uonly", t2_pol, [t2_k["sk"]], "id/d17-spv", "{}", op_kind="NAME_UPDATE", block_height=750010)
    pr_fu_ok, hdr_fu_ok = bd11._build_synthetic_spv_proof("d17-t2-fu", t2_pol, [t2_k["sk"]], "id/d17-spv-fu", "{}", op_kind="NAME_FIRSTUPDATE", block_height=750010, block_time=1795220000)
    # 4.1 Page 1 starting at NAME_UPDATE instead of NAME_FIRSTUPDATE -> TICKET_PROOF_INVALID (L4-02)
    add(
        "d17-dec5-tier2-page1-name-update-without-firstupdate-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": bd13._mk_t2_page("id/d17-spv", [pr_u_only], headers=[{"header_hex": hdr_u_only.hex(), "height": 750010}]),
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (#5 / L4-02): Page 1 (no expected_cursor) starting at OP_NAME_UPDATE instead of OP_NAME_FIRSTUPDATE MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # 4.2 Continuation page omitting verifier-carried expected_cursor -> TICKET_PROOF_INVALID (L4-01)
    u_prev_txid = sl.parse_raw_tx(bytes.fromhex(pr_u_only["prevout_tx_hex"]))["txid"]
    add(
        "d17-dec5-tier2-continuation-without-expected-cursor-refuse",
        ["SL-ARTF-005"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": bd13._mk_t2_page(
                "id/d17-spv", [pr_u_only], headers=[{"header_hex": hdr_u_only.hex(), "height": 750010}],
                cursor_height=750009, cursor_txid=u_prev_txid, cursor_vout=0, cursor_owner_policy=t2_pol,
            ),
            "pinned_network": "regtest",
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (#5 / L4-01): Continuation page presenting cursor_* without verifier-carried expected_cursor MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    # 4.3 Terminal page with non-empty updates reaching regtest expiry (+30 blocks) -> NAME_EXPIRED (L4-03)
    hdrs_term_exp = [{"header_hex": hdr_fu_ok.hex(), "height": 750010}]
    prev_le_e = sl.dsha256(hdr_fu_ok)
    for step_e in range(1, 31):
        h_e = bd13._mine_regtest_hdr((0x0001 << 16) | 4, prev_le_e, sl.sha256(f"d17-texp-{step_e}".encode()), 1795220000 + step_e * 60, 0x207FFFFF)
        hdrs_term_exp.append({"header_hex": h_e.hex(), "height": 750010 + step_e})
        prev_le_e = sl.dsha256(h_e)
    add(
        "d17-dec5-tier2-terminal-page-unconditional-expiry-refuse",
        ["SL-ARTF-005", "SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": bd13._mk_t2_page("id/d17-spv-fu", [pr_fu_ok], headers=hdrs_term_exp, has_more=False),
            "pinned_network": "regtest",
        },
        "REFUSE",
        "NAME_EXPIRED",
        "draft.17 (#5 / L4-03): Terminal page with non-empty updates[] whose verified tip reaches exact prev_h_u + name_expiry (750040 == 750010 + 30) MUST refuse NAME_EXPIRED.",
        module="artifact-notarization",
    )
    # 4.4 Short-chain nc28.0 MTP(min(h+1, 11)) at height=2 (recent_11_times len=3) + wrong len=2 -> TICKET_PROOF_INVALID (L4-05)
    h2_hdr0 = bd13._mine_regtest_hdr((0x0001 << 16) | 4, b"\x02" * 32, b"\x03" * 32, 1795220200, 0x207FFFFF)
    h2_hdr0_le = sl.dsha256(h2_hdr0)
    # recent_11_times = [100, 200, 200] -> sorted len 3, win[3//2] == 200 -> ntime=200 <= 200 REFUSE, ntime=201 > 200 ADMIT!
    h3_bad_mtp = bd13._mine_regtest_hdr((0x0001 << 16) | 4, h2_hdr0_le, b"\x04" * 32, 1795220200, 0x207FFFFF)
    h3_ok_mtp = bd13._mine_regtest_hdr((0x0001 << 16) | 4, h2_hdr0_le, b"\x05" * 32, 1795220201, 0x207FFFFF)
    tc_h2_ok = {
        "block_hash": h2_hdr0_le[::-1].hex(), "epoch_start_time": 1795220000, "height": 2,
        "nbits_hex": "207fffff", "recent_11_times": [1795220100, 1795220200, 1795220200],
    }
    tc_h2_badlen = {**tc_h2_ok, "recent_11_times": [1795220100, 1795220200]}
    nhc_h3_ok = {
        "block_hash": sl.dsha256(h3_ok_mtp)[::-1].hex(), "epoch_start_time": 1795220000, "height": 3,
        "nbits_hex": "207fffff", "recent_11_times": [1795220100, 1795220200, 1795220200, 1795220201],
    }
    nhc_h3_bad = {
        "block_hash": sl.dsha256(h3_bad_mtp)[::-1].hex(), "epoch_start_time": 1795220000, "height": 3,
        "nbits_hex": "207fffff", "recent_11_times": [1795220100, 1795220200, 1795220200, 1795220200],
    }
    add(
        "d17-dec5-tier2-short-mtp-nc28-eq-median-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": {**bd13._mk_t2_page("id/d17-mtp3", [], headers=[{"header_hex": h2_hdr0.hex(), "height": 2}, {"header_hex": h3_bad_mtp.hex(), "height": 3}], has_more=True), "next_header_checkpoint": nhc_h3_bad},
            "pinned_network": "regtest", "trusted_checkpoint": tc_h2_ok,
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (#5 / L4-05): Short-chain height=3 header with ntime == MTP(3) refuses TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )
    add(
        "d17-dec5-tier2-short-mtp-nc28-gt-median-admit",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": {**bd13._mk_t2_page("id/d17-mtp3", [], headers=[{"header_hex": h2_hdr0.hex(), "height": 2}, {"header_hex": h3_ok_mtp.hex(), "height": 3}], has_more=True), "next_header_checkpoint": nhc_h3_ok},
            "pinned_network": "regtest", "trusted_checkpoint": tc_h2_ok,
        },
        "ADMIT",
        None,
        "draft.17 (#5 / L4-05): Short-chain height=3 header with ntime == MTP(3) + 1 admits cleanly.",
        module="artifact-notarization",
    )
    add(
        "d17-dec5-tier2-recent-11-times-wrong-len-refuse",
        ["SL-ARTF-006"],
        "tier2_name_history",
        {
            "expected_owner_policy": t2_pol,
            "page": {**bd13._mk_t2_page("id/d17-mtp3", [], headers=[{"header_hex": h2_hdr0.hex(), "height": 2}, {"header_hex": h3_ok_mtp.hex(), "height": 3}], has_more=True), "next_header_checkpoint": nhc_h3_ok},
            "pinned_network": "regtest", "trusted_checkpoint": tc_h2_badlen,
        },
        "REFUSE",
        "TICKET_PROOF_INVALID",
        "draft.17 (#5 / L4-05): TrustedHeaderCheckpoint at height=2 with len(recent_11_times)==2 != min(2+1,11)=3 MUST refuse TICKET_PROOF_INVALID.",
        module="artifact-notarization",
    )

    # ========================================================================
    # SECTION 5: Decision #6b & #6d (Ward Historical Assent & Termination Seal)
    # ========================================================================
    of_6b = rm._base_origin_fixture()
    g2_6b_own = rm._kp("o-g2-own")
    g2_6b_gr = _kp("d17-6b-g2-gr")
    g2_6b_seal = _kp("d17-6b-g2-seal")
    g2_6b_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_6b_own["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    g2_6b_act = {"keys": sl.canonical_branch_pair(of_6b["_keys"]["disp"]["comp"], g2_6b_seal["comp"]), "kind": "branch", "template": "either_of_2"}
    g2_6b_rec_p = {
        "activation_mode": "initial", "active_policy": g2_6b_act, "active_vout": 0, "genesis": GENESIS_MAIN,
        "guardian": g2_6b_pin, "issuer": of_6b["origin_bundle"]["origin"]["payload"]["issuer"], "network": "main",
        "origin_id": of_6b["_origin_id"], "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 1, "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": of_6b["_maj_unix"]}, "type": "seallink-guardian/1",
    }
    g2_6b_rec = sl.sign_envelope(g2_6b_rec_p, [of_6b["_keys"]["reg_cred"]["sk"]])
    g2_6b_ass = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS_MAIN, "issued_at": 1795220000, "network": "main",
        "nonce": _h32("d17-6b-g2-a"), "party_id": "slot-2", "party_name": "id/parent-b", "party_role": "guardian",
        "target_id": sl.object_id(g2_6b_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }, [g2_6b_gr["sk"]])
    g2_6b_tx = _h32("d17-6b-g2-0x12")
    of_6b["chain"]["names"]["id/parent-b"] = sv.make_name_history("id/parent-b", g2_6b_pin["registration"], g2_6b_pin["owner_policy"], {"link": {"grant": g2_6b_gr["xonly"]}}, first_height=748000, update_height=748600)
    of_6b["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = g2_6b_tx
    of_6b["chain"]["txs"][g2_6b_tx] = {
        "confirmed_height": 749020,
        "inputs": [rm.make_policy_input(rm._h32("os2-vac"), 0, of_6b["origin_bundle"]["origin"]["payload"]["guardian_policy"]["roster_seal"]["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(g2_6b_rec)).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(g2_6b_act)}},
    }
    of_6b["origin_bundle"]["guardian_records"].append(g2_6b_rec)
    of_6b["origin_bundle"]["guardian_assents"].append(g2_6b_ass)
    of_6b["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_6b_pin, "salt_hex": rm._h32("salt-g2")}

    ao_6b_pol = {"kind": "key", "pk": _kp("d17-6b-ao")["comp"]}
    ao_6b_utxo = _h32("d17-6b-ao-utxo")
    ao_6b_0x07 = _h32("d17-6b-ao-0x07")
    c_6b_ao = {**copy.deepcopy(of_6b["contract"]), "assent_output": {"script_policy": ao_6b_pol, "txid": ao_6b_utxo, "vout": 0}}
    wa_6b = sl.sign_guardian_envelope(
        {
            "expires_at": 1795400000, "genesis": GENESIS_MAIN,
            "guardian_context": {"event_class": "contract_assent", "origin_id": of_6b["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
            "issued_at": 1795220000, "network": "main", "nonce": _h32("d17-6b-wa"),
            "party_id": "student-1", "party_name": "id/child-leo", "party_role": "student_ward",
            "target_id": sl.object_id(c_6b_ao), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [
            {"guardian_name": "id/parent-a", "revision": 1, "signers": [of_6b["_keys"]["g1_gr"]["sk"]], "slot": 1},
            {"guardian_name": "id/parent-b", "revision": 1, "signers": [g2_6b_gr["sk"]], "slot": 2},
        ],
    )
    of_6b["chain"]["txs"][ao_6b_utxo] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(ao_6b_pol), "spent_by_txid": ao_6b_0x07}}}
    of_6b["chain"]["txs"][ao_6b_0x07] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(ao_6b_utxo, 0, ao_6b_pol)], "opreturn_hex": sl.encode_opreturn(0x07, sl.content_addr(c_6b_ao)).hex(), "outputs": {}}
    # #6b negative: contract.assent_output is strictly forbidden on ward contracts at schema level -> WIRE_MEMBER!
    add(
        "d17-dec6b-ward-historical-assent-0x07-assent-output-refuse",
        ["SL-ORIG-006", "SL-CONT-004", "SL-ARCH-006"],
        "assent",
        {
            "anchor_height": 749999, "anchor_time": of_6b["chain"]["now"],
            "assent": wa_6b, "chain": of_6b["chain"], "contract": c_6b_ao, "contract_anchor_txid": ao_6b_0x07,
            "origin_bundle": of_6b["origin_bundle"], "trusted_origin_issuer_pins": of_6b["trusted_origin_issuer_pins"],
        },
        "REFUSE",
        "WIRE_MEMBER",
        "draft.17 (#6b): Ward contract carrying contract.assent_output MUST refuse WIRE_MEMBER at Step 8 schema validation (ward historical assent requires 0x01/0x02).",
    )
    # #6b positive: confirmed 0x02 batch Merkle proof anchors historical ward assent -> ADMIT!
    c_6b_clean = copy.deepcopy(of_6b["contract"])
    wa_6b_clean = sl.sign_guardian_envelope(
        {**wa_6b["payload"], "target_id": sl.object_id(c_6b_clean)},
        [
            {"guardian_name": "id/parent-a", "revision": 1, "signers": [of_6b["_keys"]["g1_gr"]["sk"]], "slot": 1},
            {"guardian_name": "id/parent-b", "revision": 1, "signers": [g2_6b_gr["sk"]], "slot": 2},
        ],
    )
    wa_6b_ca = sl.content_addr(wa_6b_clean)
    b02_root, b02_pfs = sl.build_merkle_tree([wa_6b_ca, _h32("d17-6b-other-leaf")])
    ao_6b_0x02 = _h32("d17-6b-0x02")
    ch_6b_02 = copy.deepcopy(of_6b["chain"])
    ch_6b_02["txs"][ao_6b_0x02] = {"confirmed_height": 749999, "opreturn_hex": sl.encode_opreturn(0x02, b02_root).hex(), "outputs": {}}
    add(
        "d17-dec6b-ward-historical-assent-0x02-batch-admit",
        ["SL-ORIG-006", "SL-CONT-004"],
        "assent",
        {
            "anchor_height": 749999, "anchor_time": of_6b["chain"]["now"],
            "assent": wa_6b_clean, "assent_anchor_txid": ao_6b_0x02, "assent_batch_proof": b02_pfs[wa_6b_ca],
            "chain": ch_6b_02, "contract": c_6b_clean,
            "origin_bundle": of_6b["origin_bundle"], "trusted_origin_issuer_pins": of_6b["trusted_origin_issuer_pins"],
        },
        "ADMIT",
        None,
        "draft.17 (#6b): Historical ward assent anchored via confirmed 0x02 batch Merkle proof admits cleanly.",
    )

    # #6d: verify_termination branch vs seal mismatch (CONTRACT_TERMS_MISMATCH), 0x08 spend not spending seal (CHAIN_FRAME_INVALID), bad Profile W (CHAIN_TX_CONSTRUCTION), and valid 0x08 spend ADMIT!
    fx_6d = rm._contract_fx()
    c_6d = copy.deepcopy(fx_6d["bundle"]["contract"])  # either_of_2 seal
    c_6d_id = sl.object_id(c_6d)
    t_6d_mismatch = sl.sign_envelope({
        "contract_id": c_6d_id, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main",
        "reason": "wrong branch", "termination_branch": "arbiter", "type": "seallink-termination/1",
    }, [fx_6d["_keys"]["alice_gr"]["sk"]])
    add(
        "d17-dec6d-termination-branch-vs-seal-mismatch-refuse",
        ["SL-CONT-007"],
        "termination",
        {"chain": fx_6d["chain"], "contract": c_6d, "termination": t_6d_mismatch},
        "REFUSE",
        "CONTRACT_TERMS_MISMATCH",
        "draft.17 (#6d / B1-28): termination_branch='arbiter' on an either_of_2 contract seal MUST refuse CONTRACT_TERMS_MISMATCH.",
    )
    t_6d_ok_p = {
        "contract_id": c_6d_id, "genesis": GENESIS_MAIN, "issued_at": now0, "network": "main",
        "reason": "mutual-done", "termination_branch": "either_party", "type": "seallink-termination/1",
    }
    t_6d_ok = sl.sign_envelope(t_6d_ok_p, [fx_6d["_keys"]["alice_gr"]["sk"]])
    ch_6d = copy.deepcopy(fx_6d["chain"])
    c_6d_seal = c_6d["seal"]
    c_6d_spend_ok = _h32("d17-6d-0x08-ok")
    c_6d_spend_unrelated = _h32("d17-6d-0x08-unrel")
    c_6d_spend_badw = _h32("d17-6d-0x08-badw")
    # D22-FIX-17: Build separate chains per 0x08 spend variant so c_6d_seal NEVER has competing confirmed spends!
    ch_6d_ok = copy.deepcopy(ch_6d)
    ch_6d_ok["txs"][c_6d_seal["txid"]]["outputs"][str(c_6d_seal["vout"])]["spent_by_txid"] = c_6d_spend_ok
    ch_6d_ok["txs"][c_6d_spend_ok] = {
        "confirmed_height": 750000,
        "inputs": [rm.make_policy_input(c_6d_seal["txid"], c_6d_seal["vout"], c_6d_seal["script_policy"])],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_6d_ok_p).hex()).hex(),
        "outputs": {},
    }
    ch_6d_unrel = copy.deepcopy(ch_6d)
    _unrel_6d_pol = {"kind": "key", "pk": _kp("d17-6d-unrel-k")["comp"]}
    _unrel_6d_ftx = _h32("d17-6d-unrel-ftx")
    ch_6d_unrel["txs"][_unrel_6d_ftx] = {"confirmed_height": 749500, "outputs": {"0": {"script_pubkey_hex": _spk_hex(_unrel_6d_pol), "spent_by_txid": c_6d_spend_unrelated}}}
    ch_6d_unrel["txs"][c_6d_spend_unrelated] = {
        "confirmed_height": 750000,
        "inputs": [rm.make_policy_input(_unrel_6d_ftx, 0, _unrel_6d_pol)],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_6d_ok_p).hex()).hex(),
        "outputs": {},
    }
    ch_6d_badw = copy.deepcopy(ch_6d)
    ch_6d_badw["txs"][c_6d_seal["txid"]]["outputs"][str(c_6d_seal["vout"])]["spent_by_txid"] = c_6d_spend_badw
    ch_6d_badw["txs"][c_6d_spend_badw] = {
        "confirmed_height": 750000,
        "inputs": [rm.make_policy_input(c_6d_seal["txid"], c_6d_seal["vout"], c_6d_seal["script_policy"], sighash=0x81)],
        "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(t_6d_ok_p).hex()).hex(),
        "outputs": {},
    }
    add(
        "d17-dec6d-termination-0x08-seal-spend-profile-w-admit",
        ["SL-CONT-007", "SL-LDGR-008"],
        "termination",
        {"chain": ch_6d_ok, "contract": c_6d, "spend_txid": c_6d_spend_ok, "termination": t_6d_ok},
        "ADMIT",
        None,
        "draft.17 (#6d): 0x08 termination tx spending contract.seal under Profile W admits cleanly.",
    )
    add(
        "d17-dec6d-termination-0x08-unrelated-spend-refuse",
        ["SL-CONT-007"],
        "termination",
        {"chain": ch_6d_unrel, "contract": c_6d, "spend_txid": c_6d_spend_unrelated, "termination": t_6d_ok},
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (#6d): 0x08 termination spend_txid NOT spending contract.seal MUST refuse CHAIN_FRAME_INVALID.",
    )
    add(
        "d17-dec6d-termination-0x08-bad-profile-w-refuse",
        ["SL-CONT-007", "SL-LDGR-008"],
        "termination",
        {"_preserve_bad_witness_txids": [c_6d_spend_badw], "chain": ch_6d_badw, "contract": c_6d, "spend_txid": c_6d_spend_badw, "termination": t_6d_ok},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "draft.17 (#6d): 0x08 termination spend_txid violating Profile W (non-SIGHASH_ALL 0x81) MUST refuse CHAIN_TX_CONSTRUCTION.",
    )

    # ========================================================================
    # SECTION 6: Blind Spots #1–#4, D17-B02/B03/B05/B11/B12/H07/H12 & Clean-Room B1-01/02/05
    # ========================================================================
    # 6.1 Blind Spot #1: prevout-bound Profile W witness key mismatch -> CHAIN_TX_CONSTRUCTION
    fx_bs1 = rm._base_invocation_fixture()
    itx_bs1 = fx_bs1["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    wrong_pk_bs1 = _kp("d17-bs1-wrong-pk")["comp"]
    fx_bs1["chain"]["txs"][itx_bs1]["inputs"][0]["witness"][-1] = wrong_pk_bs1
    add(
        "d17-bs1-prevout-witness-pk-mismatch-refuse",
        ["SL-LDGR-008"],
        "invocation",
        {**fx_bs1, "_preserve_bad_witness_txids": [itx_bs1]},
        "REFUSE",
        "CHAIN_TX_CONSTRUCTION",
        "draft.17 (Blind Spot #1): 0x01 issuance input whose witness pubkey does not hash to prevout P2WPKH scriptPubKey MUST refuse CHAIN_TX_CONSTRUCTION.",
    )

    # 6.2 Blind Spot #3 (D17-B13, D17-H17..H19, L5-M17) & D17-H12 (CBOR depth 16 vs 17 / canonical):
    p256_sk = sl.deterministic_p256_privkey("d17-fido2-sk")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    f2_seal_pol = {"kind": "key", "pk": _kp("d17-f2-seal")["comp"]}
    f2_seal_tx = _h32("d17-f2-seal-tx")
    ch_f2 = copy.deepcopy(fx0["chain"])
    ch_f2["txs"][f2_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f2_seal_pol)}}}
    ah_f2, aps_f2 = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "fido2-es256", "key": p256_pk, "label": "d17-yk", "presence": "uv", "rp_id": "sso.example.org", "seal": {"script_policy": f2_seal_pol, "txid": f2_seal_tx, "vout": 0}}],
        salt_prefix="d17-f2",
    )
    man_f2 = rm.bind_sets_manifest(ch_f2, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"], auth_head=ah_f2, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]})
    man_f2_h = sl.content_addr(man_f2)

    def _f2_j(nonce: str, svc: str, purpose: str = "auth-challenge") -> dict[str, Any]:
        return {"auth_nonces": {nonce: {"expires_at": now0 + 60, "issued_at": now0, "purpose": purpose, "service_id": svc, "used": False}}, "journal_id": _h32(f"d17-j-{nonce[:12]}")}

    # D17-H19: NamePin service_id="id/sso-host" + explicit expected_rp_id="sso.example.org" -> ADMIT!
    n_h19 = _h32("d17-h19-n")
    ac_h19_p = {
        "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": now0 + 60, "genesis": GENESIS_MAIN,
        "issued_at": now0, "name": "id/alice", "network": "main", "nonce": n_h19,
        "rp_id": "sso.example.org", "service_id": "id/sso-host", "type": "seallink-auth-challenge/1",
    }
    ac_h19 = sl.sign_envelope(ac_h19_p, [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org", fido2_flags=0x05)
    add(
        "d17-bs3-fido2-namepin-service-id-expected-rp-id-admit",
        ["SL-IDEN-010", "SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": ac_h19, "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
        "ADMIT",
        None,
        "draft.17 (D17-H19): FIDO2 AuthChallenge with NamePin service_id='id/sso-host' and explicit expected_rp_id='sso.example.org' admits.",
        module="webauthn-fido2",
    )
    # D17-H17: Subdomain origin phishing (`https://evil.sso.example.org`) refused WIRE_SIGNATURE!
    ac_phish = sl.sign_envelope(ac_h19_p, [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://evil.sso.example.org", fido2_flags=0x05)
    add(
        "d17-bs3-fido2-subdomain-origin-phish-refuse",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": ac_phish, "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
        "REFUSE",
        "WIRE_SIGNATURE",
        "draft.17 (D17-H17): FIDO2 origin 'https://evil.sso.example.org' does not exact-match expected_rp_id 'sso.example.org' -> WIRE_SIGNATURE.",
        module="webauthn-fido2",
    )
    # L5-M17: Cross-purpose nonce reuse (auth-upgrade nonce into auth_challenge) -> AUTH_CHALLENGE_INVALID!
    add(
        "d17-bs3-cross-purpose-nonce-reuse-refuse",
        ["SL-IDEN-010"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": ac_h19, "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host", purpose="auth-upgrade"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
        "REFUSE",
        "AUTH_CHALLENGE_INVALID",
        "draft.17 (L5-M17): Replaying an auth-upgrade nonce into verify_auth_challenge MUST refuse AUTH_CHALLENGE_INVALID.",
        module="webauthn-fido2",
    )
    # D17-H12 / B2-06: FIDO2 ED=1 CBOR map exact depth 16 ADMIT vs depth 17 REFUSE, non-canonical int REFUSE, dup key REFUSE!
    ch_f2_b64 = _b64u(sl.signing_digest(ac_h19_p))
    cd_h19 = json.dumps({"challenge": ch_f2_b64, "origin": "https://sso.example.org", "type": "webauthn.get"}, separators=(",", ":")).encode("utf-8")
    rph_f2 = sl.sha256(b"sso.example.org")
    ad_d16 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + _nested_cbor_map(16)
    ad_d17 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + _nested_cbor_map(17)
    ad_empty_d16 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + (b"\xa1\x01" * 15 + b"\xa0")
    ad_empty_d17 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + (b"\xa1\x01" * 16 + b"\xa0")
    ad_noncanon = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a11801f5")  # int 1 encoded as 2B 0x18 0x01
    ad_dupkey = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a201f501f4")  # duplicate key 1 in CBOR map
    ad_dup_zero_f16 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a200f5f90000f4")  # {0: true, 0.0(f16): false}
    ad_dup_neg1_f16 = rph_f2 + bytes([0x85]) + struct.pack(">I", 1) + bytes.fromhex("a220f5f9bc00f4")  # {-1: true, -1.0(f16): false}
    add(
        "d17-h12-fido2-cbor-depth-16-admit",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": _raw_fido2_env(ac_h19_p, p256_sk, rp_id="sso.example.org", auth_data=ad_d16, client_data_bytes=cd_h19), "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
        "ADMIT",
        None,
        "draft.17 (D17-H12 / B2-06): FIDO2 ED=1 canonical CBOR map at exact max nesting depth 16 admits.",
        module="webauthn-fido2",
    )
    add(
        "d17-h12-fido2-cbor-empty-depth-16-admit",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": _raw_fido2_env(ac_h19_p, p256_sk, rp_id="sso.example.org", auth_data=ad_empty_d16, client_data_bytes=cd_h19), "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
        "ADMIT",
        None,
        "draft.17 (SPEC-01 §4.1): FIDO2 ED=1 canonical CBOR map nested to depth 16 with empty innermost {} admits.",
        module="webauthn-fido2",
    )
    for lbl_cb, ad_cb, note_cb in [
        ("depth-17", ad_d17, "CBOR map nested to depth 17 (> 16)"),
        ("empty-depth-17", ad_empty_d17, "CBOR map nested to depth 17 with empty innermost {} (a101*16+a0)"),
        ("noncanonical-int", ad_noncanon, "non-canonical RFC 8949 integer encoding"),
        ("duplicate-map-key", ad_dupkey, "duplicate CBOR map key"),
        ("int-float-zero-dup", ad_dup_zero_f16, "numeric duplicate map keys across int 0 and float16 0.0"),
        ("negint-float-dup", ad_dup_neg1_f16, "numeric duplicate map keys across int -1 and float16 -1.0"),
    ]:
        add(
            f"d17-h12-fido2-cbor-{lbl_cb}-refuse",
            ["SL-WIRE-012"],
            "auth_challenge",
            {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": _raw_fido2_env(ac_h19_p, p256_sk, rp_id="sso.example.org", auth_data=ad_cb, client_data_bytes=cd_h19), "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"},
            "REFUSE",
            "WIRE_SIGNATURE",
            f"draft.17 (D17-H12 / B2-06): FIDO2 ED=1 {note_cb} MUST refuse WIRE_SIGNATURE.",
            module="webauthn-fido2",
        )

    # 6.3 Blind Spot #4 (D17-B14): Confirmed tx whose block_hash disagrees with blocks[block_hash] -> CRED_ANCHOR_MISSING!
    fx_bs4 = rm._base_invocation_fixture()
    itx_bs4 = fx_bs4["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_bs4["chain"]["txs"][itx_bs4]["block_hash"] = _h32("d17-orphan-block-hash")
    add(
        "d17-bs4-orphan-issuance-block-hash-refuse",
        ["SL-LDGR-015"],
        "invocation",
        {**fx_bs4, "_preserve_orphan_txids": [itx_bs4]},
        "REFUSE",
        "CHAIN_DEPTH_INSUFFICIENT",
        "draft.17 (Blind Spot #4 / D17-B14): Issuance tx with block_hash absent from chain.blocks MUST be treated as unconfirmed -> CHAIN_DEPTH_INSUFFICIENT.",
        allow_malformed_chain=True,
    )

    # 6.4 D17-B02 (non-self-funded FIRSTUPDATE on 0x0c burns recovery) & D17-B03 (concurrent 0x0c while pending_rec burns recovery; ambiguous 2 cont outputs incomplete)
    of_b03 = rm._base_origin_fixture()
    rec_s_b03 = of_b03["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    rec_pol_b03 = of_b03["_rec_pol"]
    b2_b03_pol = {"kind": "key", "pk": _kp("d17-b03-b2")["comp"]}
    b2_b03 = {
        "binding_mode": "recovery", "genesis": GENESIS_MAIN, "name": "id/d17-b03-b2", "network": "main",
        "next_recovery_policy": rec_pol_b03, "next_recovery_vout": 0, "origin_id": of_b03["_origin_id"],
        "owner_policy": b2_b03_pol, "registration": {"txid": _h32("d17-b03-b2-reg"), "vout": 0},
        "seq": 2, "supersedes_binding_id": sl.object_id(of_b03["origin_bundle"]["name_binding"]), "type": "seallink-name-binding/1",
    }
    rtx1_b03 = _h32("d17-b03-0x0c-1")
    rtx2_b03 = _h32("d17-b03-0x0c-2")
    ch_b03_conc = copy.deepcopy(of_b03["chain"])
    ch_b03_conc["txs"][rec_s_b03["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx1_b03
    ch_b03_conc["txs"][rtx1_b03] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(rec_s_b03["txid"], 0, rec_pol_b03)],
        "opreturn_hex": rm.encode_0c(b2_b03).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_b03), "spent_by_txid": rtx2_b03}},
    }
    ch_b03_conc["txs"][rtx2_b03] = {
        "confirmed_height": 749650,  # BEFORE 749600 + 144 = 749744!
        "inputs": [rm.make_policy_input(rtx1_b03, 0, rec_pol_b03)],
        "opreturn_hex": sl.encode_opreturn(0x0C, _h32("d17-b03-second-cand"), reg_txid_hex=_h32("d17-b03-second-cand-reg"), reg_vout=0).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_b03)}},
    }
    ch_b03_conc["names"]["id/d17-b03-b2"] = sv.make_name_history("id/d17-b03-b2", b2_b03["registration"], b2_b03_pol, {"link": {"origin": of_b03["_origin_id"]}}, first_height=749590, update_height=749595)
    ob_b03_conc = {**copy.deepcopy(of_b03["origin_bundle"]), "recovery_bindings": [b2_b03]}
    add(
        "d17-b03-concurrent-0x0c-while-pending-burns-recovery",
        ["SL-ORIG-011"],
        "origin_status",
        {"chain": ch_b03_conc, "expect_recovery_burned": True, "origin_bundle": ob_b03_conc, "trusted_origin_issuer_pins": of_b03["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "draft.17 (D17-B03 / L3-03): Spending continuation active_recovery_seal while another 0x0c is still pending burns recovery.",
    )
    # Unknown 0x0c with 2 matching continuation outputs -> ORIGIN_STATUS_INCOMPLETE!
    ch_b03_2out = copy.deepcopy(of_b03["chain"])
    rtx_2out = _h32("d17-b03-2out")
    ch_b03_2out["txs"][rec_s_b03["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_2out
    ch_b03_2out["txs"][rtx_2out] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(rec_s_b03["txid"], 0, rec_pol_b03)],
        "opreturn_hex": sl.encode_opreturn(0x0C, _h32("d17-b03-unk-2out"), reg_txid_hex=_h32("d17-b03-unk-2out-reg"), reg_vout=0).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_b03)}, "1": {"script_pubkey_hex": _spk_hex(rec_pol_b03)}},
    }
    add(
        "d17-b03-unknown-0x0c-two-continuation-outputs-incomplete",
        ["SL-ORIG-013"],
        "origin_status",
        {"chain": ch_b03_2out, "expect_recovery_burned": True, "origin_bundle": of_b03["origin_bundle"], "trusted_origin_issuer_pins": of_b03["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D19-DEC-2B: Confirmed 0x0c spend with 2 matching continuation outputs (!= 1) deterministically burns recovery on chain (preserving B_1) regardless of off-chain preimage availability.",
    )
    # D17-B02 / D19-DEC-2B: Non-self-funded OP_NAME_FIRSTUPDATE on recovery candidate promotes on-chain and refuses ORIGIN_BINDING_INVALID (zero split-brain rollback)!
    ch_b02_nsf = copy.deepcopy(of_b03["chain"])
    rtx_nsf = _h32("d17-b02-nsf-0x0c")
    ch_b02_nsf["txs"][rec_s_b03["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx_nsf
    ch_b02_nsf["txs"][rtx_nsf] = {
        "confirmed_height": 749600,
        "inputs": [rm.make_policy_input(rec_s_b03["txid"], 0, rec_pol_b03)],
        "opreturn_hex": rm.encode_0c(b2_b03).hex(),
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(rec_pol_b03)}},
    }
    ch_b02_nsf["names"]["id/d17-b03-b2"] = sv.make_name_history(
        "id/d17-b03-b2", b2_b03["registration"], b2_b03_pol, {"link": {"origin": of_b03["_origin_id"]}},
        first_height=749590, first_only=True, firstupdate_self_funded=False,
    )
    add(
        "d17-b02-recovery-firstupdate-non-self-funded-aborted-admit",
        ["SL-ORIG-011", "SL-LDGR-007"],
        "origin_status",
        {"chain": ch_b02_nsf, "expect_recovery_burned": False, "origin_bundle": ob_b03_conc, "trusted_origin_issuer_pins": of_b03["trusted_origin_issuer_pins"]},
        "ADMIT_WARD",
        None,
        "D20-DEC-8 / D17-B02: Purely on-chain 78B 0x0c detects non-self-funded candidate OP_NAME_FIRSTUPDATE on chain, cleanly aborts (aborted_rec_invalid), and preserves B_1 active without burning recovery_seal.",
    )

    # 6.5 D17-H07 (mailbox_bindings missing & registration mismatch -> GRANT_TARGET_UNAUTHORIZED)
    fx_mb_miss = rm._base_invocation_fixture()
    fx_mb_miss["executor_cfg"].pop("mailbox_bindings", None)
    add(
        "d17-h07-mailbox-bindings-missing-refuse",
        ["SL-GRNT-003"],
        "invocation",
        fx_mb_miss,
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (D17-H07): mail/read invocation without executor_cfg.mailbox_bindings MUST fail closed GRANT_TARGET_UNAUTHORIZED.",
    )
    fx_mb_bad = rm._base_invocation_fixture()
    fx_mb_bad["executor_cfg"]["mailbox_bindings"]["mailbox:id/alice:work"]["registration"] = {"txid": _h32("d17-hijacker-reg"), "vout": 0}
    add(
        "d17-h07-mailbox-bindings-wrong-registration-refuse",
        ["SL-GRNT-003"],
        "invocation",
        fx_mb_bad,
        "REFUSE",
        "GRANT_TARGET_UNAUTHORIZED",
        "draft.17 (D17-H07): mail/read whose mailbox_bindings registration mismatches issuer registration MUST refuse GRANT_TARGET_UNAUTHORIZED.",
    )

    # 6.6 D17-B11 (cross-chain journal scope) + L3-22 (mail/send size_bytes) + B1-02 (bearer empty open.quotas still enforces own)
    fx_jxc = rm._base_invocation_fixture()
    fx_jxc["journal"] = {"genesis": GENESIS_REG, "journal_id": _h32("d17-jxc"), "network": "regtest"}
    add(
        "d17-b11-journal-cross-chain-scope-refuse",
        ["SL-GRNT-007"],
        "invocation",
        fx_jxc,
        "REFUSE",
        "CHAIN_MISMATCH",
        "draft.17 (D17-B11): FencedJournal scoped to (regtest, GENESIS_REG) presented to mainnet verifier MUST refuse CHAIN_MISMATCH.",
    )
    fx_l322 = rm._base_invocation_fixture()
    gp_322 = copy.deepcopy(fx_l322["bundle"]["grants"][0]["payload"])
    gp_322["capabilities"] = [{
        "action": "mail/send",
        "quotas": [
            {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "messages", "window": "seconds:86400"},
            {"kind": "seallink/bytes", "max": "1000", "resource": "mailbox:id/alice:work", "unit": "bytes", "window": "seconds:86400"},
        ],
        "target": "mailbox:id/alice:work",
    }]
    g_322 = sl.sign_envelope(gp_322, [fx_l322["_keys"]["alice_gr"]["sk"]])
    gid_322 = sl.object_id(gp_322)
    itx_322 = fx_l322["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_l322["chain"]["txs"][itx_322]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_322)).hex()
    fx_l322["bundle"]["grants"] = [g_322]
    fx_l322["executor_cfg"]["actions"] = ["mail/send"]
    b_322_raw = b"x" * 50
    inv_322_under = sl.sign_envelope({
        **fx_l322["invocation"]["payload"],
        "action": "mail/send",
        "arguments": {"body_sha256": sl.sha256(b_322_raw).hex(), "size_bytes": "50", "subject": "hi", "to": "bob@example.org"},
        "proof_path": [{"grant_id": gid_322, "issuance_txid": itx_322}],
    }, [fx_l322["_keys"]["agent_req"]["sk"]])
    add(
        "d17-l322-mail-send-underdeclared-size-bytes-refuse",
        ["SL-GRNT-006"],
        "invocation",
        {**fx_l322, "actual_message_meta": {"size_bytes": 500}, "invocation": inv_322_under, "raw_body_hex": b_322_raw.hex()},
        "REFUSE",
        "QUOTA_EXCEEDED",
        "draft.17 (L3-22): mail/send declaring size_bytes=50 when actual_message_meta.size_bytes=500 MUST refuse QUOTA_EXCEEDED.",
    )

    # B1-02: Bearer session opened with quotas: [] STILL enforces grant's own quota ceiling!
    fx_b102 = rm._base_invocation_fixture()
    gp_b102 = copy.deepcopy(fx_b102["bundle"]["grants"][0]["payload"])
    gp_b102["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/alice:work", "unit": "calls", "window": "term"}]
    g_b102 = sl.sign_envelope(gp_b102, [fx_b102["_keys"]["alice_gr"]["sk"]])
    gid_b102 = sl.object_id(gp_b102)
    itx_b102 = fx_b102["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_b102["chain"]["txs"][itx_b102]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_b102)).hex()
    fx_b102["bundle"]["grants"] = [g_b102]
    so_b102 = sl.sign_envelope({
        "executor": fx_b102["invocation"]["payload"]["executor"], "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": _h32("d17-b102-so"), "op": "open", "proof_path": [{"grant_id": gid_b102, "issuance_txid": itx_b102}],
        "quotas": [], "slot_binding": "slot:b102", "type": "seallink-session-open/1",
    }, [fx_b102["_keys"]["agent_req"]["sk"]])
    add(
        "d17-b102-bearer-empty-open-quotas-still-enforces-own-cap",
        ["SL-GRNT-006", "SL-GRNT-012"],
        "session_lifecycle",
        {
            "executor_cfg": fx_b102["executor_cfg"],
            "journal": {"journal_id": _h32("d17-b102-j")},
            "steps": [
                {"bundle": fx_b102["bundle"], "chain": fx_b102["chain"], "kind": "session_open", "label": "open-empty-quotas", "session_open": so_b102, "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m1"}, "chain": fx_b102["chain"], "grant_env": g_b102, "kind": "bearer_session", "label": "use-1-admit", "manifests": fx_b102["bundle"]["manifests"], "slot_binding": "slot:b102", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_verdict": "ADMIT"},
                {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"}, "arguments": {"folder": "Invoices", "message_id": "m2"}, "chain": fx_b102["chain"], "grant_env": g_b102, "kind": "bearer_session", "label": "use-2-quota-exceeded", "manifests": fx_b102["bundle"]["manifests"], "slot_binding": "slot:b102", "target": "mailbox:id/alice:work", "token": "__FROM_OPEN__", "want_refusal": "QUOTA_EXCEEDED", "want_verdict": "REFUSE"},
            ],
        },
        "ADMIT",
        None,
        "draft.17 (B1-02): Bearer session opened with quotas: [] MUST still debit and enforce the backing grant's own/row quota cap.",
        module="bearer-sessions",
    )

    # 6.7 B1-01 (Mode 3 absent-slot non-adjacent honest revoke(1) -> reinstate(2) MUST refuse with 0 closures!)
    eco_b101 = bd11._build_log_ecosystem("d17-b101", role="notary", with_4_checkpoints=True)
    # In eco_b101: cp2 (seq=2) has denial_key ABSENT; cp3 (seq=3) has rev1 (state_seq=1); cp4 (seq=4) has honest reinst2 (state_seq=2)!
    # Presenting (cp_a=cp2, cp_b=cp4) as Mode 3 absent-slot (rec_a omitted!) MUST refuse CHAIN_FRAME_INVALID with 0 closures!
    add(
        "d17-b101-mode3-absent-slot-non-adjacent-honest-cycle-refuse",
        ["SL-CONT-013"],
        "log_fraud",
        {
            "chain": eco_b101["chain"],
            "expect_zero_closures": True,
            "expect_zero_writes": True,
            "fraud": {
                "checkpoints_proof": sl.rfc9162_inclusion_proof(eco_b101["leaves_3"], 1),
                "cp_a": eco_b101["cp2_env"], "cp_a_txid": eco_b101["cp2_tx"],
                "cp_b": eco_b101["cp4_env"], "cp_b_txid": eco_b101["cp4_tx"],
                "fraud_mode": "illegal_reversion", "genesis": GENESIS_MAIN,
                "genesis_seal_outpoint": eco_b101["gen_op"], "log_id": eco_b101["log_id"],
                "network": "main", "rec_b": eco_b101["reinst2_env"], "role": "notary",
                "smt_proof_a": sl.smt_prove({}, eco_b101["denial_key"]),
                "smt_proof_b": sl.smt_prove(eco_b101["kv4"], eco_b101["denial_key"]),
                "type": "seallink-log-fraud/1",
            },
            "journal": {"journal_id": _h32("d17-b101-j")},
        },
        "REFUSE",
        "CHAIN_FRAME_INVALID",
        "draft.17 (B1-01): Mode 3 absent-slot illegal_reversion across non-adjacent cp2->cp4 (honest revoke(1)->reinstate(2)) MUST refuse CHAIN_FRAME_INVALID with 0 closures.",
    )

    # 6.8 B1-05 (bad NIP-19 Bech32 checksum on nostr:npub1...) & WIRE-07 (malformed number vs null / duplicate precedence)
    card_bad_npub = {
        "contact": "alice@example.org", "display": "Alice", "kind": "person",
        "links": [{"label": "Nostr", "url": "nostr:npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4k"}],
        "name": "id/alice", "network": "main", "relays": [], "replaces": 0, "role": "Member",
        "seq": 1, "transports": [], "type": "seallink-card/1",
    }
    add(
        "d17-b105-card-nostr-bad-bech32-checksum-refuse",
        ["SL-WIRE-010"],
        "raw_wire",
        {"object": card_bad_npub},
        "REFUSE",
        "WIRE_STRING",
        "draft.17 (B1-05): nostr:npub1... locator with invalid BIP-173 Bech32 checksum MUST refuse WIRE_STRING.",
    )
    add(
        "d17-wire07-malformed-number-null-precedence-refuse",
        ["SL-WIRE-004", "SL-WIRE-007"],
        "raw_wire",
        {"raw_bytes_hex": b'{"a":01,"b":null}'.hex()},
        "REFUSE",
        "WIRE_VALUE",
        "draft.17 (WIRE-07): Step 4 null value MUST take precedence over Step 5 malformed number (01) -> WIRE_VALUE.",
    )
    add(
        "d17-wire07-malformed-number-duplicate-precedence-refuse",
        ["SL-WIRE-003", "SL-WIRE-007"],
        "raw_wire",
        {"raw_bytes_hex": b'{"a":01,"a":2}'.hex()},
        "REFUSE",
        "WIRE_DUPLICATE",
        "draft.17 (WIRE-07): Step 3 duplicate key MUST take precedence over Step 5 malformed number (01) -> WIRE_DUPLICATE.",
    )

    # 6.9 Blind Spot #2 (L3-31 / L5-M07): single_use + recipient.mode="name" retry returns cached receipt AFTER single-use spend!
    fx_bs2 = rm._base_invocation_fixture()
    ag_bs2_reg = fx_bs2["chain"]["names"]["id/alice-acct-agent"]["registration"]
    ag_bs2_pol = fx_bs2["chain"]["names"]["id/alice-acct-agent"]["updates"][-1]["owner_policy"]
    gp_bs2 = copy.deepcopy(fx_bs2["bundle"]["grants"][0]["payload"])
    su_pol_bs2 = {"keys": {"grantee": _kp("d17-bs2-s2")["comp"], "issuer": _kp("d17-bs2-s1")["comp"]}, "kind": "branch", "template": "single_use_1_of_2"}
    seal_bs2 = {"script_policy": su_pol_bs2, "txid": gp_bs2["revocation"]["seal"]["txid"], "vout": 0}
    fx_bs2["chain"]["txs"][seal_bs2["txid"]]["outputs"]["0"]["script_pubkey_hex"] = _spk_hex(su_pol_bs2)
    gp_bs2["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": seal_bs2}
    gp_bs2["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": ag_bs2_pol, "registration": ag_bs2_reg}
    g_bs2 = sl.sign_envelope(gp_bs2, [fx_bs2["_keys"]["alice_gr"]["sk"]])
    gid_bs2 = sl.object_id(gp_bs2)
    itx_bs2 = fx_bs2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_bs2["chain"]["txs"][itx_bs2]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_bs2)).hex()
    fx_bs2["bundle"]["grants"] = [g_bs2]
    inv_bs2_p = {**fx_bs2["invocation"]["payload"], "proof_path": [{"grant_id": gid_bs2, "issuance_txid": itx_bs2}]}
    inv_bs2 = sl.sign_envelope(inv_bs2_p, [fx_bs2["_keys"]["agent_req"]["sk"]])
    use_tx_bs2 = _h32("d17-bs2-use-0x11")
    _, su_ws_bs2 = sl.compile_script_policy(su_pol_bs2)
    sig_der_bs2 = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    fx_bs2["chain"]["txs"][seal_bs2["txid"]]["outputs"][str(seal_bs2["vout"])]["spent_by_txid"] = use_tx_bs2
    fx_bs2["chain"]["txs"][use_tx_bs2] = {
        "confirmed_height": 750000,
        "inputs": [{"prev_txid": seal_bs2["txid"], "prev_vout": seal_bs2["vout"], "script_sig_hex": "", "witness": [sig_der_bs2, "", su_ws_bs2.hex()]}],
        "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv_bs2)).hex(),
        "outputs": {},
    }
    fx_bs2["invocation"] = inv_bs2
    rcpt_bs2 = sl.sign_envelope(
        {
            "action": inv_bs2_p["action"],
            "executor_name": fx_bs2["executor_cfg"]["name"],
            "genesis": GENESIS_MAIN,
            "grant_id": gid_bs2,
            "invocation_id": sl.object_id(inv_bs2_p),
            "network": "main",
            "outcome": "executed",
            "recorded_at": fx_bs2["chain"]["now"],
            "result_sha256": _h32("d17-bs2-result"),
            "tip_hash": fx_bs2["chain"]["tip_hash"],
            "tip_height": fx_bs2["chain"]["tip_height"],
            "type": "seallink-receipt/1",
        },
        [fx_bs2["_keys"]["host_rcpt"]["sk"]],
    )
    add(
        "d17-bs2-single-use-named-recipient-retry-cached-receipt",
        ["SL-GRNT-001", "SL-GRNT-007"],
        "two_phase_commit",
        {
            "actual_message_meta": fx_bs2["actual_message_meta"],
            "bundle": fx_bs2["bundle"],
            "chain": fx_bs2["chain"],
            "executor_cfg": fx_bs2["executor_cfg"],
            "expect_cached_receipt_ca": sl.content_addr(rcpt_bs2),
            "invocation": inv_bs2,
            "journal_id": _h32("d17-bs2-j"),
            "receipt_env": rcpt_bs2,
            "use_txid": use_tx_bs2,
        },
        "ADMIT",
        None,
        "draft.17 (Blind Spot #2): single_use + recipient.mode='name' retry after settlement returns cached receipt cleanly before Steps 6-10.",
    )

    # ========================================================================
    # SECTION 7 (Cluster A): Step 9b LocatorUri / SSRF / Export Hygiene / RpId
    # ========================================================================
    def _mk_card(url: str) -> dict[str, Any]:
        return {
            "contact": "alice@example.org", "display": "Alice", "kind": "person",
            "links": [{"label": "Link", "url": url}],
            "name": "id/alice", "network": "main", "relays": [], "replaces": 0, "role": "Member",
            "seq": 1, "transports": [], "type": "seallink-card/1",
        }

    _cid_v1 = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
    _btih = "0123456789abcdef0123456789abcdef01234567"
    _h64 = "a" * 64
    for lbl_u, uri_u, want_v, want_c in [
        ("https-empty-host-port", "https://:80/x", "REFUSE", "WIRE_STRING"),
        ("https-bad-ipv6", "https://[zzzz]/x", "REFUSE", "WIRE_STRING"),
        ("https-ipv6-blocked", "https://[2001:db8::1]/x", "REFUSE", "WIRE_STRING"),
        ("https-ipv4-mapped-v6-loopback", "https://[::ffff:127.0.0.1]/x", "REFUSE", "WIRE_STRING"),
        ("https-stray-bracket", "https://foo]bar/x", "REFUSE", "WIRE_STRING"),
        ("https-localhost", "https://localhost/x", "REFUSE", "WIRE_STRING"),
        ("https-ipv4-loopback", "https://127.0.0.1/x", "REFUSE", "WIRE_STRING"),
        ("https-single-label", "https://intranet/x", "REFUSE", "WIRE_STRING"),
        ("https-no-slashes", "https:example.org/x", "REFUSE", "WIRE_STRING"),
        ("https-port-overflow", "https://example.org:99999/x", "REFUSE", "WIRE_STRING"),
        ("https-port-1-admit", "https://example.org:1/x", "ADMIT", None),
        ("https-port-65535-admit", "https://example.org:65535/x", "ADMIT", None),
        ("https-ascii-0x21-0x7e-admit", "https://example.org/a!~b", "ADMIT", None),
        ("seallink-no-slashes", "seallink:id/alice", "REFUSE", "WIRE_STRING"),
        ("seallink-query-forbidden", "seallink://id/alice?x=1", "REFUSE", "WIRE_STRING"),
        ("seallink-single-seg", "seallink://onlyone1", "REFUSE", "WIRE_STRING"),
        ("seallink-valid-2seg-admit", "seallink://id/alice", "ADMIT", None),
        ("blossom-bad-path", "blossom://example.org/nothex", "REFUSE", "WIRE_STRING"),
        ("blossom-port-1-admit", f"blossom://example.org:1/{_h64}", "ADMIT", None),
        ("blossom-port-65535-admit", f"blossom://example.org:65535/{_h64}", "ADMIT", None),
        ("ipfs-no-slashes", f"ipfs:{_cid_v1}", "REFUSE", "WIRE_STRING"),
        ("ipfs-query-forbidden", f"ipfs://{_cid_v1}/a?x=1", "REFUSE", "WIRE_STRING"),
        ("ipfs-cidv0-qm", "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "REFUSE", "WIRE_STRING"),
        ("ipfs-bad-path-char", f"ipfs://{_cid_v1}/bad[0]", "REFUSE", "WIRE_STRING"),
        ("ipfs-dotdot-subpath", f"ipfs://{_cid_v1}/a/../b", "REFUSE", "WIRE_STRING"),
        ("magnet-no-qmark", f"magnet:xt=urn:btih:{_btih}", "REFUSE", "WIRE_STRING"),
        ("magnet-semicolon", f"magnet:?xt=urn:btih:{_btih};dn=x", "REFUSE", "WIRE_STRING"),
        ("magnet-bare-param", f"magnet:?xt=urn:btih:{_btih}&bareparam", "REFUSE", "WIRE_STRING"),
        ("magnet-pct-key", f"magnet:?xt=urn:btih:{_btih}&%64n=x", "REFUSE", "WIRE_STRING"),
        ("nostr-bad-format", "nostr:notanpub1234", "REFUSE", "WIRE_STRING"),
    ]:
        add(
            f"d17-mut-uri-{lbl_u}",
            ["SL-WIRE-010"],
            "raw_wire",
            {"object": _mk_card(uri_u)},
            want_v,
            want_c,
            f"draft.17 (Step 9b LocatorUri): '{uri_u}' -> {want_v}/{want_c}.",
        )

    # Export path exact C0/C1 control boundaries (0x20 space allowed, 0x80 & 0x9F C1 forbidden!)
    fx_c1_ok = _mk_d17_mig("sp-ok", [{"media_type": "text/plain", "path": "notes/my file.txt", "sha256": _h32("sp-ok"), "size_bytes": "4"}])
    add(
        "d17-mut-mig-export-space-0x20-admit",
        ["SL-SERV-002"],
        "migration",
        {**fx_c1_ok, "mode": "activate"},
        "ADMIT",
        None,
        "draft.17 (L3-40): Benign export path containing ASCII space (0x20) MUST admit.",
        module="service-migration",
    )
    for lbl_c1, ch_c1 in [("c1-0x80", "\x80"), ("c1-0x9f", "\x9f")]:
        fx_c1_b = _mk_d17_mig(lbl_c1, [{"media_type": "text/plain", "path": "notes/ok.txt", "sha256": _h32(lbl_c1), "size_bytes": "4"}])
        fx_c1_b["export_bundle"]["inventory"]["items"][0]["path"] = f"notes/a{ch_c1}b.txt"
        add(
            f"d17-mut-mig-export-{lbl_c1}-refuse",
            ["SL-SERV-002"],
            "migration",
            {**fx_c1_b, "mode": "activate"},
            "REFUSE",
            "SERVICE_MIGRATION_INVALID",
            f"draft.17 (L3-40): Export path containing C1 control {lbl_c1} MUST refuse SERVICE_MIGRATION_INVALID.",
            module="service-migration",
        )

    # _parse_service_host port 1 & 65535 exact boundaries + _rp_id_matches_service invalid rp_id (IP literal)
    for lbl_p, svc_p in [("port-1", "https://sso.example.org:1"), ("port-65535", "https://sso.example.org:65535")]:
        n_p = _h32(f"d17-rp-{lbl_p}")
        ac_p = sl.sign_envelope({**ac_h19_p, "nonce": n_p, "service_id": svc_p}, [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin=svc_p, fido2_flags=0x05)
        add(
            f"d17-mut-fido2-service-host-{lbl_p}-admit",
            ["SL-IDEN-010", "SL-WIRE-012"],
            "auth_challenge",
            {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": ac_p, "journal": _f2_j(n_p, svc_p), "manifests": {man_f2_h: man_f2}, "service_id": svc_p},
            "ADMIT",
            None,
            f"draft.17 (D17-H19): FIDO2 service_id with exact boundary {lbl_p} admits.",
            module="webauthn-fido2",
        )
    n_ip_rp = _h32("d17-rp-ip")
    ac_ip_rp = copy.deepcopy(ac_p)
    ac_ip_rp["payload"]["nonce"] = n_ip_rp
    ac_ip_rp["payload"]["rp_id"] = "127.0.0.1"
    ac_ip_rp["payload"]["service_id"] = "https://127.0.0.1"
    add(
        "d17-mut-fido2-ip-rp-id-refuse",
        ["SL-WIRE-012"],
        "auth_challenge",
        {"auth_proof": aps_f2[0], "chain": ch_f2, "challenge": ac_ip_rp, "journal": _f2_j(n_ip_rp, "https://127.0.0.1"), "manifests": {man_f2_h: man_f2}, "service_id": "https://127.0.0.1"},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.17 (B1-05): IPv4 literal rp_id in FIDO2 AuthChallenge refused.",
        module="webauthn-fido2",
    )

    # ========================================================================
    # SECTION 8 (Cluster B): Wire-level journal & delegation validation
    # (Python-internal FencedJournal CAS helper tests moved to seallink_verifier.self_test() per D18-B12.)
    # ========================================================================

    # Step 8 wire-level uncertain settlement with non-zero released -> WIRE_MEMBER (L1892)
    j_bad_unc = {
        "body": {
            "grant_id": _h32("g-unc"), "invocation_id": _h32("i-unc"), "outcome": "uncertain", "recorded_at": now0,
            "settlements": [{"bucket_id": "term", "quota_key": "seallink/count|x|calls|term", "released": "1", "scope": "grant", "settled": "0"}],
        },
        "journal_id": _h32("j-unc"), "kind": "settlement", "pos": 1,
        "prev_commitment": sl.journal_commit_init(_h32("j-unc"), "main", GENESIS_MAIN), "type": "seallink-journal-entry/1",
    }
    add(
        "d17-mut-wire-uncertain-settlement-nonzero-released-refuse",
        ["SL-GRNT-014"],
        "raw_wire",
        {"object": j_bad_unc},
        "REFUSE",
        "WIRE_MEMBER",
        "draft.17 (L1892): Wire seallink-journal-entry/1 settlement with outcome='uncertain' and released!='0' MUST refuse WIRE_MEMBER.",
    )
    # Step 9a duplicate delegate.pools key -> WIRE_CONSTRAINT (L1987)
    g_dup_pool = copy.deepcopy(fx0["bundle"]["grants"][0])
    _p_item = {"kind": "seallink/count", "max": "10", "resource": "mailbox:id/alice:inbox", "unit": "calls", "window": "term"}
    _del_k = _kp("d17-del-k")
    _del_cs = _kp("d17-del-cs")
    g_dup_pool["payload"]["delegate"] = {
        "child_seal_key": _del_cs["comp"],
        "groups": [{
            "ranges": [{"count": 2, "first": 0, "script_policy": {"kind": "key", "pk": _del_cs["comp"]}, "txid": _h32("dp-rng")}],
            "template": {
                "capabilities": g_dup_pool["payload"]["capabilities"],
                "executor": g_dup_pool["payload"]["executor"],
                "notary_mode": "none",
                "recipient_rule": {"key": _del_k["xonly"], "mode": "exact_key"},
            },
        }],
        "key": _del_k["xonly"],
        "pools": [_p_item, copy.deepcopy(_p_item)],
    }
    g_dup_pool = sl.sign_envelope(g_dup_pool["payload"], [fx0["_keys"]["alice_gr"]["sk"]])
    add(
        "d17-mut-wire-duplicate-delegate-pool-key-refuse",
        ["SL-GRNT-006"],
        "raw_wire",
        {"object": g_dup_pool},
        "REFUSE",
        "WIRE_CONSTRAINT",
        "draft.17 (L1987): Grant delegate.pools with duplicate (kind,resource,unit,window) key MUST refuse WIRE_CONSTRAINT.",
    )

    # LedgerBindingProfile <= 0 exact boundary checks (L1522)
    for bp_k in ("name_expiry_blocks", "voluntary_rebind_max_delay_blocks", "recency_window_blocks"):
        bp_bad = {"is_regtest": True, "name_expiry_blocks": 30, "network": "regtest", "recency_window_blocks": 432, "supports_namecoin_tier2_spv": True, "voluntary_rebind_max_delay_blocks": 35000}
        bp_bad[bp_k] = 0
        add(
            f"d17-mut-binding-profile-zero-{bp_k}-refuse",
            ["SL-LDGR-001"],
            "init_verifier",
            {"binding_profile": bp_bad, "pinned_genesis": GENESIS_MAIN, "pinned_network": "main"},
            "REFUSE",
            "ORIGIN_UNVERIFIED",
            f"draft.17 (L1522): LedgerBindingProfile with {bp_k}=0 MUST raise ValueError.",
        )

    # compute_quota_debit exact boundary actual_sz==0 & reserve==actual_sz (L896) + commit_result actual_quota_usage errors (L11940-11950)
    fx_qb = rm._base_invocation_fixture()
    gp_qb = copy.deepcopy(fx_qb["bundle"]["grants"][0]["payload"])
    gp_qb["capabilities"][0]["quotas"] = [
        {"kind": "seallink/bytes", "max": "100", "resource": "mailbox:id/alice:inbox", "unit": "bytes", "window": "term"},
        {"kind": "seallink/bytes", "max": "200", "resource": "mailbox:id/alice:inbox", "unit": "bytes", "window": "blocks:100"},
    ]
    g_qb = sl.sign_envelope(gp_qb, [fx_qb["_keys"]["alice_gr"]["sk"]])
    gid_qb = sl.object_id(gp_qb)
    itx_qb = fx_qb["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_qb["chain"]["txs"][itx_qb]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_qb)).hex()
    fx_qb["bundle"]["grants"] = [g_qb]
    inv_qb_p = {**fx_qb["invocation"]["payload"], "arguments": {**fx_qb["invocation"]["payload"]["arguments"], "max_bytes": "0"}, "proof_path": [{"grant_id": gid_qb, "issuance_txid": itx_qb}]}
    inv_qb = sl.sign_envelope(inv_qb_p, [fx_qb["_keys"]["agent_req"]["sk"]])
    rcpt_qb = sl.sign_envelope({
        "action": "mail/read", "executor_name": fx_qb["executor_cfg"]["name"], "genesis": GENESIS_MAIN,
        "grant_id": gid_qb, "invocation_id": sl.object_id(inv_qb_p), "network": "main", "outcome": "executed",
        "recorded_at": now0, "result_sha256": _h32("d17-qb-r"),
        "settlements": [
            {"account": "own", "kind": "seallink/bytes", "released": "0", "reserved": "0", "resource": "mailbox:id/alice:inbox", "settled": "0", "unit": "bytes", "window": "term"},
            {"account": "own", "kind": "seallink/bytes", "released": "0", "reserved": "0", "resource": "mailbox:id/alice:inbox", "settled": "0", "unit": "bytes", "window": "blocks:100"},
        ],
        "tip_hash": fx_qb["chain"]["tip_hash"], "tip_height": fx_qb["chain"]["tip_height"], "type": "seallink-receipt/1",
    }, [fx_qb["_keys"]["host_rcpt"]["sk"]])
    add(
        "d17-mut-quota-debit-zero-bytes-eq-admit",
        ["SL-GRNT-005"],
        "two_phase_commit",
        {
            "actual_message_meta": {"folder": "Invoices", "size_bytes": 0},
            "bundle": fx_qb["bundle"], "chain": fx_qb["chain"], "executor_cfg": fx_qb["executor_cfg"],
            "invocation": inv_qb, "journal_id": _h32("d17-qb-j0"), "receipt_env": rcpt_qb,
        },
        "ADMIT",
        None,
        "draft.17 (L896): seallink/bytes with actual_sz==0 and reserve==actual_sz==0 admits cleanly.",
    )
    # commit_result pipe-delimited string collision (D17-B12, L11828/L11829) + bad-4tuple-key
    fx_pipe = rm._base_invocation_fixture()
    gp_pipe = copy.deepcopy(fx_pipe["bundle"]["grants"][0]["payload"])
    gp_pipe["capabilities"][0]["quotas"] = [
        {"kind": "seallink/count", "max": "10", "resource": "a|b", "unit": "c", "window": "term"},
        {"kind": "seallink/count", "max": "10", "resource": "a", "unit": "b|c", "window": "term"},
    ]
    g_pipe = sl.sign_envelope(gp_pipe, [fx_pipe["_keys"]["alice_gr"]["sk"]])
    gid_pipe = sl.object_id(gp_pipe)
    itx_pipe = fx_pipe["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx_pipe["chain"]["txs"][itx_pipe]["opreturn_hex"] = sl.encode_opreturn(0x01, _issuance_digest(g_pipe)).hex()
    fx_pipe["bundle"]["grants"] = [g_pipe]
    inv_pipe_p = {**fx_pipe["invocation"]["payload"], "proof_path": [{"grant_id": gid_pipe, "issuance_txid": itx_pipe}]}
    inv_pipe = sl.sign_envelope(inv_pipe_p, [fx_pipe["_keys"]["agent_req"]["sk"]])
    rcpt_pipe = sl.sign_envelope({
        **rcpt_qb["payload"], "grant_id": gid_pipe, "invocation_id": sl.object_id(inv_pipe_p),
        "settlements": [
            {"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "a|b", "settled": "1", "unit": "c", "window": "term"},
            {"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "a", "settled": "1", "unit": "b|c", "window": "term"},
        ],
    }, [fx_pipe["_keys"]["host_rcpt"]["sk"]])
    add(
        "d17-mut-commit-result-ambiguous-pipe-collision-refuse",
        ["SL-GRNT-005"],
        "two_phase_commit",
        {
            "actual_message_meta": {"folder": "Invoices"},
            "actual_quota_usage": {"seallink/count|a|b|c|term": 1},
            "bundle": fx_pipe["bundle"], "chain": fx_pipe["chain"], "executor_cfg": fx_pipe["executor_cfg"],
            "invocation": inv_pipe, "journal_id": _h32("d17-cr-pipe"), "receipt_env": rcpt_pipe,
        },
        "REFUSE",
        "WIRE_MEMBER",
        "draft.17 (D17-B12 L11828/11829): Ambiguous pipe-colliding string key in actual_quota_usage MUST refuse WIRE_MEMBER.",
    )
    add(
        "d17-mut-commit-result-bad-4tuple-key-refuse",
        ["SL-GRNT-005"],
        "two_phase_commit",
        {
            "actual_message_meta": {"folder": "Invoices", "size_bytes": 0}, "actual_quota_usage": {"bad|key": 0},
            "bundle": fx_qb["bundle"], "chain": fx_qb["chain"], "executor_cfg": fx_qb["executor_cfg"],
            "invocation": inv_qb, "journal_id": _h32("d17-cr-bad4"), "receipt_env": rcpt_qb,
        },
        "REFUSE",
        "WIRE_MEMBER",
        "draft.17 (commit_result): Malformed non-4-tuple string key in actual_quota_usage MUST refuse WIRE_MEMBER.",
    )

    # ========================================================================
    # SECTION 9 (Cluster C): Witness Profile W, Chain Obs, Name History, Role Disjointness, Auth & Owner Command
    # ========================================================================
    # 9.1 All schema-valid _tx_satisfies_witness_w failure paths (placed on seal_tx so linkage_op does NOT shadow _tx_satisfies_witness_w!)
    # (Malformed non-dict/odd-hex/nonhex ChainView ABI negatives moved to negative_chainview_schema_fixtures per D20-FIX-19)
    _p2wsh_ws_spk = "0020" + sl.sha256(b"\x51").hex()
    for lbl_ww, bad_inputs in [
        ("empty-inputs", []),
        ("short-witness", [{"prev_txid": _h32("ww-p"), "prev_vout": 0, "script_sig_hex": "", "witness": ["01"]}]),
        ("missing-prev-spk", [{"prev_txid": _h32("ww-missing"), "prev_vout": 0, "script_sig_hex": "", "witness": ["30", fx0["_alice_owner_pol"]["pk"]]}]),
        ("non-segwit-v0-spk", [{"prev_txid": _h32("ww-missing"), "prev_vout": 0, "prevout_script_pubkey_hex": "51024e73", "script_sig_hex": "", "witness": ["30", fx0["_alice_owner_pol"]["pk"]]}]),
        ("p2wsh-sha256-mismatch", [{"prev_txid": _h32("ww-missing"), "prev_vout": 0, "prevout_script_pubkey_hex": _p2wsh_ws_spk, "script_sig_hex": "", "witness": ["30", "52"]}]),
        ("bad-der-0x30", [{"prev_txid": _h32("ww-missing"), "prev_vout": 0, "prevout_script_pubkey_hex": _spk_hex(fx0["_alice_owner_pol"]), "script_sig_hex": "", "witness": ["30deadbeef", fx0["_alice_owner_pol"]["pk"]]}]),
        ("no-sig-in-wit", [{"prev_txid": _h32("ww-missing"), "prev_vout": 0, "prevout_script_pubkey_hex": _spk_hex(fx0["_alice_owner_pol"]), "script_sig_hex": "", "witness": ["", fx0["_alice_owner_pol"]["pk"]]}]),
    ]:
        fx_ww = rm._base_invocation_fixture()
        stx_ww = fx_ww["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["txid"]
        fx_ww["chain"]["txs"][stx_ww]["inputs"] = bad_inputs
        add(
            f"d17-mut-witness-w-{lbl_ww}-refuse",
            ["SL-LDGR-008"],
            "invocation",
            {**fx_ww, "_preserve_bad_witness_txids": [stx_ww]},
            "REFUSE",
            "CHAIN_TX_CONSTRUCTION",
            f"draft.17 (Blind Spot #1 Witness W): {lbl_ww} on seal_tx MUST refuse CHAIN_TX_CONSTRUCTION.",
        )

    # 9.2 Chain observation wrong network (L1710/_check_chain_binding), tip_hash height mismatch (L2140), watermark boundaries (L2237), _tx_confirmed_height h==0 (L1733)
    ch_net_mm = copy.deepcopy(fx0["chain"])
    ch_net_mm["network"] = "nmc-test:other"
    add("d17-mut-chain-obs-network-mismatch-refuse", ["SL-LDGR-001"], "chain_obs", {"chain": ch_net_mm}, "REFUSE", "CHAIN_MISMATCH", "draft.17 (_check_chain_binding): Foreign chain network MUST refuse CHAIN_MISMATCH.")
    ch_tip_mm = copy.deepcopy(fx0["chain"])
    ch_tip_mm["blocks"][ch_tip_mm["tip_hash"]] = ch_tip_mm["tip_height"] - 1
    add("d17-mut-chain-obs-tip-blocks-height-mismatch-refuse", ["SL-LDGR-015"], "chain_obs", {"chain": ch_tip_mm}, "REFUSE", "CHAIN_OBSERVATION_VOID", "draft.17 (D17-B14): blocks[tip_hash] != tip_height MUST refuse CHAIN_OBSERVATION_VOID.", allow_malformed_chain=True)
    ch_rb_wm = copy.deepcopy(fx0["chain"])
    ch_rb_wm["now"] = now0 - 100
    ch_rb_wm["clock_watermark"] = now0
    ch_rb_wm["rebracket_tip"] = {"first_sight": ch_rb_wm["tip_first_sight"], "hash": ch_rb_wm["tip_hash"], "header_time": ch_rb_wm["tip_header_time"], "height": ch_rb_wm["tip_height"], "now": now0 - 50}
    add("d17-mut-rebracket-now-lt-watermark-refuse", ["SL-LDGR-015"], "chain_obs", {"chain": ch_rb_wm, "rebracket": True}, "REFUSE", "CHAIN_CLOCK_ERROR", "draft.17 (L2239): rebracket_tip.now < clock_watermark (even when >= chain.now) MUST refuse CHAIN_CLOCK_ERROR.")
    ch_rb_eq = copy.deepcopy(fx0["chain"])
    ch_rb_eq["clock_watermark"] = now0
    ch_rb_eq["rebracket_tip"] = {"first_sight": ch_rb_eq["tip_first_sight"], "hash": ch_rb_eq["tip_hash"], "header_time": ch_rb_eq["tip_header_time"], "height": ch_rb_eq["tip_height"], "now": now0}
    add("d17-mut-rebracket-now-eq-watermark-admit", ["SL-LDGR-015"], "chain_obs", {"chain": ch_rb_eq, "rebracket": True}, "ADMIT", None, "draft.17 (L2237): rebracket_tip.now == clock_watermark admits cleanly.")
    # Physically valid regtest seal at height 1 funded by regtest genesis block (height 0) coinbase without mainnet genesis spend (R19-5 H3)
    ch_h0_s = copy.deepcopy(fx0["chain"])
    gen_h0_net = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    ch_h0_s["network"] = "regtest"
    ch_h0_s["genesis"] = gen_h0_net
    cb_h0_tx = _h32("d17-coinbase-h0")
    s_h0_tx = _h32("d17-seal-h0-tx")
    cb_h0_pol = {"kind": "key", "pk": _kp("d17-cb-h0")["comp"]}
    s_h0_pol = fx0["bundle"]["grants"][0]["payload"]["revocation"]["seal"]["script_policy"]
    s_h0_new = {"script_policy": s_h0_pol, "txid": s_h0_tx, "vout": 0}
    ch_h0_s["blocks"] = {gen_h0_net: 0, _h32("d17-blk-h1"): 1, ch_h0_s["tip_hash"]: ch_h0_s["tip_height"]}
    ch_h0_s["txs"] = {
        cb_h0_tx: {"block_hash": gen_h0_net, "confirmed_height": 0, "inputs": [], "outputs": {"0": {"script_pubkey_hex": _spk_hex(cb_h0_pol), "spent_by_txid": s_h0_tx}}},
        s_h0_tx: {"block_hash": _h32("d17-blk-h1"), "confirmed_height": 1, "inputs": [rm.make_policy_input(cb_h0_tx, 0, cb_h0_pol)], "outputs": {"0": {"script_pubkey_hex": _spk_hex(s_h0_pol)}}},
    }
    ch_h0_s["names"] = {}
    add("d17-mut-confirmed-height-zero-admit", ["SL-LDGR-015"], "seal", {"chain": ch_h0_s, "pinned_genesis": gen_h0_net, "pinned_network": "regtest", "seal": s_h0_new}, "ADMIT", None, "draft.17 / D20-FIX-19: Physically valid regtest seal at height 1 funded by genesis coinbase at exact confirmed_height == 0 admits cleanly.")

    # 9.3 Name history D17-B15 (unknown_unspent_spk at target/intermediate/at_height/mempool/custody), truncated empty reg, dormant pin disjointness, 0x0b h_c == reg_h boundary!
    ch_tr_empty = copy.deepcopy(fx0["chain"])
    del ch_tr_empty["names"]["id/alice"]
    ch_tr_empty["name_registrations"] = {"id/alice": [{"history_truncated": True, "registration": {"txid": _h32("tr-r"), "vout": 0}, "updates": []}]}
    add("d17-mut-name-truncated-empty-reg-refuse", ["SL-LDGR-005"], "name_resolve", {"chain": ch_tr_empty, "expected_registration": fx0["_alice_reg"], "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (L2592): Truncated empty registration lineage MUST refuse NAME_HISTORY_UNAVAILABLE.")

    ch_unk_t = copy.deepcopy(fx0["chain"])
    ch_unk_t["names"]["id/alice"]["updates"][-1]["owner_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}
    add("d17-mut-name-target-unknown-spk-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_unk_t, "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (D17-B15): Target update with unknown_unspent_spk MUST refuse NAME_HISTORY_UNAVAILABLE.")

    ch_unk_w = copy.deepcopy(fx0["chain"])
    ch_unk_w["names"]["id/alice"]["updates"][-1]["prev_input"]["witness_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}
    add("d17-mut-name-target-wit-unknown-spk-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_unk_w, "name": "id/alice", "require_writer": True}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (D17-B15): Target prev_input unknown_unspent_spk with require_writer=True MUST refuse NAME_HISTORY_UNAVAILABLE.")
    add("d17-mut-name-intermediate-wit-unknown-spk-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_unk_w, "name": "id/alice", "require_writer": False}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (D17-B15): History walk prev_input unknown_unspent_spk with require_writer=False MUST refuse NAME_HISTORY_UNAVAILABLE.")

    # at_height boundary for unknown_unspent_spk & post-at_height updates (L2694, L2754, L2755)
    ch_unk_ah = copy.deepcopy(fx0["chain"])
    al_us = ch_unk_ah["names"]["id/alice"]["updates"]
    u_last_ah = al_us[-1]
    u_extra_ah = copy.deepcopy(u_last_ah)
    u_extra_ah["txid"] = _h32("d17-ah-u3")
    u_extra_ah["confirmed_height"] = int(u_last_ah["confirmed_height"]) + 10
    u_extra_ah["prev_input"] = {"sighash_bytes": [0x01], "txid": u_last_ah["txid"], "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}}
    al_us.append(u_extra_ah)
    add("d17-mut-name-at-height-before-unknown-admit", ["SL-LDGR-007"], "name_resolve", {"at_height": int(u_last_ah["confirmed_height"]), "chain": ch_unk_ah, "name": "id/alice"}, "ADMIT", None, "draft.17 (L2694/2754): Update strictly after at_height with unknown_unspent_spk does NOT poison at_height resolution.")
    add("d17-mut-name-at-height-exact-unknown-refuse", ["SL-LDGR-007"], "name_resolve", {"at_height": int(u_extra_ah["confirmed_height"]), "chain": ch_unk_ah, "name": "id/alice", "require_writer": False}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (L2754/2755): Update at exact at_height with unknown_unspent_spk MUST refuse NAME_HISTORY_UNAVAILABLE.")
    # Exact at_height boundary for origin history scan (L2675: int(uh_o) > at_height vs >=)
    ch_orig_ah = copy.deepcopy(fx0["chain"])
    ch_orig_ah["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"origin": _h32("orig-ah-1")}}, first_height=748000, update_height=749000)
    u_o1 = ch_orig_ah["names"]["id/alice"]["updates"][-1]
    u_o2_spk_hex = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"origin": _h32("orig-ah-2")}}, first_height=748000, update_height=749010)["updates"][-1]["output_script_hex"]
    ch_orig_ah["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749010, "op": "NAME_UPDATE",
        "output_script_hex": u_o2_spk_hex,
        "owner_policy": fx0["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_o1["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]},
        "txid": _h32("d17-orig-ah-u2"), "vout": 0,
    })
    add("d17-mut-name-at-height-exact-origin-conflict-refuse", ["SL-ORIG-005"], "name_resolve", {"at_height": 749010, "chain": ch_orig_ah, "name": "id/alice"}, "REFUSE", "ORIGIN_UNVERIFIED", "draft.17 (L2675): Conflicting link.origin at exact at_height MUST be scanned and refuse ORIGIN_UNVERIFIED.")

    # resolve_role_policy mempool unparseable (L2868) & mempool unknown_unspent_spk (L2887)
    ch_mp_unp = copy.deepcopy(fx0["chain"])
    ch_mp_unp["names"]["id/alice"]["mempool_updates"] = [{"txid": _h32("mp-unp"), "unparseable": True}]
    add("d17-mut-role-mempool-unparseable-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_mp_unp, "check_role": "grant", "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (L2868): Unparseable mempool update MUST refuse NAME_HISTORY_UNAVAILABLE.")
    ch_mp_unk = copy.deepcopy(fx0["chain"])
    u_last_mp = ch_mp_unk["names"]["id/alice"]["updates"][-1]
    ch_mp_unk["names"]["id/alice"]["mempool_updates"] = [{
        "op": "NAME_UPDATE", "output_script_hex": u_last_mp["output_script_hex"], "owner_policy": fx0["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_last_mp["txid"], "vout": 0, "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}},
        "txid": _h32("mp-unk"), "vout": 0,
    }]
    add("d17-mut-role-mempool-unknown-spk-refuse", ["SL-LDGR-007"], "name_resolve", {"chain": ch_mp_unk, "check_role": "grant", "name": "id/alice"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (L2887): Mempool update with unknown_unspent_spk witness MUST refuse NAME_HISTORY_UNAVAILABLE.")

    # Dormant {"p": H} 1-of-1 disjointness collision in name value (L2558) and manifest (L3515)
    al_owner_x = fx0["_alice_owner_pol"]["pk"][2:]
    al_own_p1_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": [al_owner_x]})).hex()
    ch_disj = copy.deepcopy(fx0["chain"])
    ch_disj["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"grant": fx0["_keys"]["alice_gr"]["xonly"], "notary": {"p": al_own_p1_h}}}, first_height=748000, update_height=749000)
    add("d17-mut-name-dormant-p1-owner-collision-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": ch_disj, "name": "id/alice"}, "REFUSE", "NAME_VALUE_INVALID", "draft.17 (L2558): Dormant 1-of-1 link.notary.p colliding with owner_policy x-coord MUST refuse NAME_VALUE_INVALID.")

    # Manifest dormant pin collision with manifest.role_policies.grant (L3515) + manifest set re-addition seq > removed_seq boundary (L3558)
    man_dorm_k = _kp("d17-man-dorm-k")
    man_dorm_k2 = _kp("d17-man-dorm-k2")
    man_dorm_h_pin = sl.sha256(sl.jcs_encode({"m": 1, "pks": [man_dorm_k["xonly"]]})).hex()
    man_dorm_gr_pol = {"m": 1, "pks": sorted([man_dorm_k["xonly"], man_dorm_k2["xonly"]])}
    man_dorm_gr_h = sl.sha256(sl.jcs_encode(man_dorm_gr_pol)).hex()
    man_dorm_obj = {"network": "main", "owner": "id/alice", "role_policies": {"grant": man_dorm_gr_pol}, "seq": 1, "type": "seallink-manifest/1"}
    man_dorm_ca = sl.content_addr(man_dorm_obj)
    ch_mdorm = copy.deepcopy(fx0["chain"])
    ch_mdorm["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"link": {"grant": {"p": man_dorm_gr_h}, "notary": {"p": man_dorm_h_pin}}, "m": {"h": man_dorm_ca, "s": 1}}, first_height=748000, update_height=749000)
    add("d17-mut-manifest-dormant-p1-service-key-collision-refuse", ["SL-IDEN-003"], "name_resolve", {"chain": ch_mdorm, "check_manifest": True, "manifests": {man_dorm_ca: man_dorm_obj}, "name": "id/alice"}, "REFUSE", "NAME_VALUE_INVALID", "draft.17 (L3515): Manifest role_policies key colliding with dormant 1-of-1 link.notary.p MUST refuse NAME_VALUE_INVALID.")

    # Manifest set removed at seq=1, re-added at exact seq=1 (MUST refuse MANIFEST_ROLLBACK!) vs seq=2 (ADMIT!) (L3558)
    man_s1 = {"network": "main", "owner": "id/alice", "seq": 2, "sets": {"auth": {"seq": 1, "sha256": _h32("ms-a1")}}, "type": "seallink-manifest/1"}
    man_s2 = {"network": "main", "owner": "id/alice", "seq": 3, "sets": {"auth": {"seq": 2, "sha256": _h32("ms-a2")}}, "type": "seallink-manifest/1"}
    ch_mra1 = copy.deepcopy(fx0["chain"])
    ch_mra1["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s1), "s": 2}}, first_height=748000, update_height=749000)
    ch_mra2 = copy.deepcopy(fx0["chain"])
    ch_mra2["names"]["id/alice"] = sv.make_name_history("id/alice", fx0["_alice_reg"], fx0["_alice_owner_pol"], {"m": {"h": sl.content_addr(man_s2), "s": 3}}, first_height=748000, update_height=749000)
    j_mrem = {"journal_id": _h32("d17-j-mrem"), "manifest_heads": [{"anchoring_txid": ch_mra1["names"]["id/alice"]["updates"][-1]["txid"], "name": "id/alice", "reg_key": f"{fx0['_alice_reg']['txid']}:{fx0['_alice_reg']['vout']}", "removed_sets": {"auth": 1}, "seq": 1, "sets": {}, "sha256": _h32("mh0")}]}
    add("d17-mut-manifest-readd-removed-set-eq-seq-refuse", ["SL-IDEN-008"], "name_resolve", {"chain": ch_mra1, "check_manifest": True, "journal": j_mrem, "manifests": {sl.content_addr(man_s1): man_s1}, "name": "id/alice"}, "REFUSE", "MANIFEST_ROLLBACK", "draft.17 (L3558): Re-adding removed set 'auth' at exact removed seq=1 MUST refuse MANIFEST_ROLLBACK.")
    add("d17-mut-manifest-readd-removed-set-gt-seq-admit", ["SL-IDEN-008"], "name_resolve", {"chain": ch_mra2, "check_manifest": True, "journal": j_mrem, "manifests": {sl.content_addr(man_s2): man_s2}, "name": "id/alice"}, "ADMIT", None, "draft.17 (L3558): Re-adding removed set 'auth' at strictly higher seq=2 admits.")

    # 0x0b break at exact h_c == reg_h boundary (L2768 & L3035)
    ch_0b_eq = copy.deepcopy(fx0["chain"])
    al_reg_h = int(ch_0b_eq["names"]["id/alice"]["updates"][0]["confirmed_height"])
    u_0b_prev = ch_0b_eq["names"]["id/alice"]["updates"][-1]
    brk_eq_p = {"compromised_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]}, "genesis": GENESIS_MAIN, "h_c": al_reg_h, "issuer": {"name": "id/alice", "registration": fx0["_alice_reg"]}, "name_input": {"txid": u_0b_prev["txid"], "vout": 0}, "role": "grant", "type": "seallink-credential-break/1"}
    u_0b_tx = _h32("d17-0b-eq-reg")
    u_0b_opret = sl.encode_opreturn(0x0B, sl.signing_digest(brk_eq_p).hex(), h_c=al_reg_h).hex()
    ch_0b_eq["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749500, "op": "NAME_UPDATE", "opreturn_hex": u_0b_opret,
        "output_script_hex": u_0b_prev["output_script_hex"], "owner_policy": fx0["_alice_owner_pol"],
        "prev_input": {"sighash_bytes": [0x01], "txid": u_0b_prev["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]},
        "txid": u_0b_tx, "vout": 0,
    })
    ch_0b_eq["txs"][u_0b_tx] = {
        "confirmed_height": 749500,
        "inputs": [rm.make_policy_input(u_0b_prev["txid"], 0, fx0["_alice_owner_pol"])],
        "outputs": {
            "0": {"script_pubkey_hex": u_0b_prev["output_script_hex"], "value_sat": 1000000},
            "1": {"script_pubkey_hex": u_0b_opret, "value_sat": 0},
        },
        "version": 0x7100,
    }
    ir_pin_al = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"], "role_policy": {"m": 1, "pks": [fx0["_keys"]["alice_gr"]["xonly"]]}}
    ir_pin_al_np = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    ir_env_al = sl.sign_envelope({"body_sha256": _h32("ir-body"), "genesis": GENESIS_MAIN, "issuer": ir_pin_al_np, "network": "main", "not_after": now0 + 3600, "not_before": now0 - 60, "seq": 1, "statement_kind": "config-section", "subject": {"host_id": "h1", "section": "s1"}, "type": "seallink-statement/1"}, [fx0["_keys"]["alice_gr"]["sk"]])
    add("d17-mut-0x0b-hc-eq-reg-height-compromised-refuse", ["SL-CONT-009"], "issuer_role", {"anchor_height": al_reg_h, "chain": ch_0b_eq, "envelope": ir_env_al, "issuer_pin": ir_pin_al, "role": "grant"}, "REFUSE", "CRED_ISSUER_CLOSED", "draft.17 (L2768/3035): 0x0b with exact h_c == reg_h MUST take effect and refuse CRED_ISSUER_CLOSED.")

    # verify_issuer_role_at_height require_custody_chain=True with unknown_unspent_spk (L3167) and bad_sighash (L3169)
    ch_cc_unk = copy.deepcopy(fx0["chain"])
    ch_cc_unk["names"]["id/alice"]["updates"][-1]["prev_input"]["witness_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": _spk_hex(fx0["_alice_owner_pol"])}
    # Add a valid final update so resolve_name succeeds on target, while custody walk hits bad/unknown intermediate!
    u_cc_1 = ch_cc_unk["names"]["id/alice"]["updates"][-1]
    u_cc_2 = {**copy.deepcopy(u_cc_1), "confirmed_height": 749500, "prev_input": {"sighash_bytes": [0x01], "txid": u_cc_1["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]}, "txid": _h32("d17-cc-u2")}
    ch_cc_unk["names"]["id/alice"]["updates"].append(u_cc_2)
    ch_cc_bad = copy.deepcopy(ch_cc_unk)
    alt_cc_pol = {"kind": "key", "pk": _kp("d17-cc-alt-owner")["comp"]}
    alt_cc_spk, _ = sl.compile_script_policy(alt_cc_pol)
    val_cc_b = sl.jcs_encode({"link": {"grant": fx0["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(fx0["_alice_man"]), "s": 1}})
    alt_cc_out = sl.encode_name_output("NAME_UPDATE", alt_cc_spk, name=b"id/alice", value=val_cc_b).hex()
    ch_cc_bad["names"]["id/alice"]["updates"][1]["owner_policy"] = alt_cc_pol
    ch_cc_bad["names"]["id/alice"]["updates"][1]["output_script_hex"] = alt_cc_out
    ch_cc_bad["names"]["id/alice"]["updates"][1]["prev_input"] = {"sighash_bytes": [0x81], "txid": ch_cc_bad["names"]["id/alice"]["updates"][0]["txid"], "vout": 0, "witness_policy": fx0["_alice_owner_pol"]}
    ch_cc_bad["names"]["id/alice"]["updates"][2]["owner_policy"] = alt_cc_pol
    ch_cc_bad["names"]["id/alice"]["updates"][2]["output_script_hex"] = alt_cc_out
    ch_cc_bad["names"]["id/alice"]["updates"][2]["prev_input"] = {"sighash_bytes": [0x01], "txid": ch_cc_bad["names"]["id/alice"]["updates"][1]["txid"], "vout": 0, "witness_policy": alt_cc_pol}
    ir_pin_al_bad = {**ir_pin_al, "owner_policy": alt_cc_pol}
    add("d17-mut-issuer-role-custody-chain-unknown-spk-refuse", ["SL-LDGR-007"], "issuer_role", {"anchor_height": 749500, "chain": ch_cc_unk, "envelope": ir_env_al, "issuer_pin": ir_pin_al, "require_custody_chain": True, "role": "grant"}, "REFUSE", "NAME_HISTORY_UNAVAILABLE", "draft.17 (L3167): Custody chain with unknown_unspent_spk refuses NAME_HISTORY_UNAVAILABLE.")
    add("d17-mut-issuer-role-custody-chain-bad-sighash-refuse", ["SL-LDGR-007"], "issuer_role", {"anchor_height": 749500, "chain": ch_cc_bad, "envelope": ir_env_al, "issuer_pin": ir_pin_al_bad, "require_custody_chain": True, "role": "grant"}, "REFUSE", "NAME_WRITER_UNVERIFIED", "D19-DEC-3A: Custody chain broken by non-SIGHASH_ALL ownership transfer refuses NAME_WRITER_UNVERIFIED.")

    # _verify_rebound_pin hist_oid mismatch (L3116) via eternal credential with subject.mode="name"
    of_oid_mm2 = rm._base_origin_fixture()
    leo_reg_mm = of_oid_mm2["origin_bundle"]["name_binding"]["registration"]
    leo_pol_mm = of_oid_mm2["origin_bundle"]["name_binding"]["owner_policy"]
    of_oid_mm2["chain"]["names"]["id/child-leo"] = sv.make_name_history(
        "id/child-leo", leo_reg_mm, leo_pol_mm,
        {"link": {"origin": _h32("wrong-hist-oid")}},
        first_height=748000, update_height=749000,
    )
    cr_hist_mm = sl.sign_envelope({
        "claims": {"diploma": "BSc"}, "credential_kind": "education/degree-v1", "genesis": GENESIS_MAIN,
        "issued_at": 1795210000, "issuer": of_oid_mm2["origin_bundle"]["origin"]["payload"]["issuer"],
        "lifecycle": "eternal", "network": "main", "not_before_height": 749000,
        "subject": {"mode": "name", "name_pin": {"name": "id/child-leo", "owner_policy": leo_pol_mm, "registration": leo_reg_mm}},
        "type": "seallink-credential/1",
    }, [of_oid_mm2["_keys"]["reg_cred"]["sk"]])
    anc_hist_mm = _h32("d17-hist-mm-anc")
    of_oid_mm2["chain"]["txs"][anc_hist_mm] = {"confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cr_hist_mm)).hex(), "outputs": {}}
    add("d17-mut-rebound-pin-hist-oid-mismatch-refuse", ["SL-ORIG-005"], "credential", {
        "anchor_txid": anc_hist_mm, "chain": of_oid_mm2["chain"], "credential": cr_hist_mm,
        "origin_bundle": of_oid_mm2["origin_bundle"],
        "trusted_origin_issuer_pins": of_oid_mm2["trusted_origin_issuer_pins"],
    }, "REFUSE", "ORIGIN_BINDING_INVALID", "draft.18 (D18-H03): Eternal credential with subject.mode='name' verifies full 0x0c/0x13 binding at h_anchor and refuses ORIGIN_BINDING_INVALID on mismatched link.origin.")

    # verify_auth_challenge & verify_auth_upgrade clock regression (L3618 & L3793 — unshadowed!)
    ch_ac_clk = copy.deepcopy(ch_f2)
    ch_ac_clk["clock_watermark"] = ch_ac_clk["now"] + 10
    ac_noname_p = {k: v for k, v in ac_h19_p.items() if k != "name"}
    ac_noname = sl.sign_envelope(ac_noname_p, [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org", fido2_flags=0x05)
    add("d17-mut-auth-challenge-clock-regression-refuse", ["SL-LDGR-015"], "auth_challenge", {"chain": ch_ac_clk, "challenge": ac_noname, "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "service_id": "id/sso-host"}, "REFUSE", "CHAIN_CLOCK_ERROR", "draft.17 (L3618): Provisional nameless AuthChallenge with chain.now < clock_watermark MUST refuse CHAIN_CLOCK_ERROR.", module="webauthn-fido2")
    ch_ac_eq = copy.deepcopy(ch_f2)
    ch_ac_eq["clock_watermark"] = ch_ac_eq["now"]
    add("d17-mut-auth-challenge-clock-eq-watermark-admit", ["SL-LDGR-015"], "auth_challenge", {"auth_proof": aps_f2[0], "chain": ch_ac_eq, "challenge": ac_h19, "expected_rp_id": "sso.example.org", "journal": _f2_j(n_h19, "id/sso-host"), "manifests": {man_f2_h: man_f2}, "service_id": "id/sso-host"}, "ADMIT", None, "draft.17 (L3617): AuthChallenge with exact chain.now == clock_watermark admits.", module="webauthn-fido2")

    n_up_clk = _h32("d17-up-clk")
    up_clk_p = {
        "account_id": "acct-1", "auth_alg": "fido2-es256", "auth_pubkey": p256_pk, "expires_at": now0 + 60,
        "firstupdate_txid": fx0["_alice_reg"]["txid"], "genesis": GENESIS_MAIN, "issued_at": now0, "name": "id/alice",
        "network": "main", "nonce": n_up_clk, "rp_id": "sso.example.org", "service_id": "id/sso-host",
        "type": "seallink-auth-upgrade/1",
    }
    up_clk_env = sl.sign_envelope(up_clk_p, [p256_sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org", fido2_flags=0x05)
    j_up_used = {"journal_id": _h32("d17-up-used")}
    add("d17-mut-auth-upgrade-clock-regression-refuse", ["SL-LDGR-015"], "auth_upgrade", {"auth_proof": aps_f2[0], "chain": ch_ac_clk, "expected_account_id": "acct-1", "expected_provisional_auth_alg": "fido2-es256", "expected_provisional_auth_pubkey": p256_pk, "expected_provisional_rp_id": "sso.example.org", "expected_rp_id": "sso.example.org", "expected_service_id": "id/sso-host", "journal": j_up_used, "manifests": {man_f2_h: man_f2}, "upgrade": up_clk_env}, "REFUSE", "CHAIN_CLOCK_ERROR", "draft.17 (L3793): AuthUpgrade with chain.now < clock_watermark MUST refuse CHAIN_CLOCK_ERROR before challenge check.", module="webauthn-fido2")
    add("d17-mut-auth-upgrade-clock-eq-watermark-admit", ["SL-LDGR-015"], "auth_upgrade", {"auth_proof": aps_f2[0], "chain": ch_ac_eq, "expected_account_id": "acct-1", "expected_provisional_auth_alg": "fido2-es256", "expected_provisional_auth_pubkey": p256_pk, "expected_provisional_rp_id": "sso.example.org", "expected_rp_id": "sso.example.org", "expected_service_id": "id/sso-host", "journal": _f2_j(n_up_clk, "id/sso-host", purpose="auth-upgrade"), "manifests": {man_f2_h: man_f2}, "upgrade": up_clk_env}, "ADMIT", None, "draft.17 (L3792): AuthUpgrade with exact chain.now == clock_watermark admits.", module="webauthn-fido2")

    # verify_owner_command: journal=None (L3966), trust_root_pin mismatch (L3980/4000), FIDO2 rp_id missing/mismatch (L4043), FIDO2 presence UV unsatisfied
    dev_f2_seal_tx = _h32("d17-dev-f2-s")
    ch_oc_f2 = copy.deepcopy(ch_f2)
    ch_oc_f2["txs"][dev_f2_seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk_hex(f2_seal_pol)}}}
    dh_f2, dps_f2 = rm.make_salted_device_set(
        "id/alice",
        [{"alg": "fido2-es256", "ceiling": 2, "key": p256_pk, "label": "d17-dev-yk", "presence": "uv", "rp_id": "station.example.org", "seal": {"script_policy": f2_seal_pol, "txid": dev_f2_seal_tx, "vout": 0}}],
        salt_prefix="d17-df2",
    )
    man_df2 = rm.bind_sets_manifest(ch_oc_f2, "id/alice", fx0["_alice_owner_pol"], fx0["_alice_reg"], device_head=dh_f2, extra_link={"grant": fx0["_keys"]["alice_gr"]["xonly"]})
    man_df2_ca = sl.content_addr(man_df2)
    oc_f2_p = {"arguments": {"brief_sha256": _h32("oc-b"), "run_id": "r1"}, "command": "agent-dispatch", "exp": now0 + 300, "genesis": GENESIS_MAIN, "iat": now0, "level": 2, "network": "main", "nonce": _h32("oc-f2-n"), "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1"}
    oc_f2_uv = sl.sign_envelope(oc_f2_p, [p256_sk], alg="fido2-es256", rp_id="station.example.org", origin="https://station.example.org", fido2_flags=0x05)
    oc_f2_up = sl.sign_envelope(oc_f2_p, [p256_sk], alg="fido2-es256", rp_id="station.example.org", origin="https://station.example.org", fido2_flags=0x01)
    al_pin_oc = {"name": "id/alice", "owner_policy": fx0["_alice_owner_pol"], "registration": fx0["_alice_reg"]}
    add("d17-mut-owner-cmd-no-journal-refuse", ["SL-GRNT-014"], "owner_command", {"chain": ch_oc_f2, "command": oc_f2_uv, "device_proof": dps_f2[0], "expected_rp_id": "station.example.org", "expected_target_executor": "id/station-a", "is_foreign_service": False, "manifests": {man_df2_ca: man_df2}, "trust_root_pin": al_pin_oc}, "REFUSE", "JOURNAL_LOST", "draft.17 (L3966): verify_owner_command without FencedJournal MUST refuse JOURNAL_LOST.", module="webauthn-fido2")
    add("d17-mut-owner-cmd-wrong-trust-root-name-refuse", ["SL-IDEN-002"], "owner_command", {"chain": ch_oc_f2, "command": oc_f2_uv, "device_proof": dps_f2[0], "expected_rp_id": "station.example.org", "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("oc-j1")}, "manifests": {man_df2_ca: man_df2}, "trust_root_pin": {**al_pin_oc, "name": "id/bob"}}, "REFUSE", "NAME_OWNER_MISMATCH", "draft.17 (L3980): verify_owner_command with trust_root_pin.name != command.owner MUST refuse NAME_OWNER_MISMATCH.", module="webauthn-fido2")
    add("d17-mut-owner-cmd-fido2-no-expected-rp-refuse", ["SL-WIRE-012"], "owner_command", {"chain": ch_oc_f2, "command": oc_f2_uv, "device_proof": dps_f2[0], "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("oc-j2a")}, "manifests": {man_df2_ca: man_df2}, "trust_root_pin": al_pin_oc}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (L4043): verify_owner_command FIDO2 device without expected_rp_id MUST refuse WIRE_SIGNATURE.", module="webauthn-fido2")
    add("d17-mut-owner-cmd-fido2-rp-mismatch-refuse", ["SL-WIRE-012"], "owner_command", {"chain": ch_oc_f2, "command": oc_f2_uv, "device_proof": dps_f2[0], "expected_rp_id": "other.example.org", "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("oc-j2")}, "manifests": {man_df2_ca: man_df2}, "trust_root_pin": al_pin_oc}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (L4043): verify_owner_command FIDO2 device rp_id != expected_rp_id MUST refuse WIRE_SIGNATURE.", module="webauthn-fido2")
    add("d17-mut-owner-cmd-fido2-uv-missing-refuse", ["SL-WIRE-012"], "owner_command", {"chain": ch_oc_f2, "command": oc_f2_up, "device_proof": dps_f2[0], "expected_rp_id": "station.example.org", "expected_target_executor": "id/station-a", "is_foreign_service": False, "journal": {"journal_id": _h32("oc-j3")}, "manifests": {man_df2_ca: man_df2}, "trust_root_pin": al_pin_oc}, "REFUSE", "WIRE_SIGNATURE", "draft.17 (L4049): verify_owner_command FIDO2 device requiring presence='uv' with UP-only flag 0x01 MUST refuse WIRE_SIGNATURE.", module="webauthn-fido2")

    # Sections 10–12 (Clusters D, E, F): exhaustive verifier mutation-kill conformance cases
    import build_draft17_mut_suite as bd17m
    bd17m.add_draft17_mutation_kill_cases(add)
