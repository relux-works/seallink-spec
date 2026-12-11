#!/usr/bin/env python3
"""PoC for H-46 [MEDIUM-HIGH] — Class II (Confirmed Spec-Only Ambiguities & Clean-Room Divergence):
Demonstrates empirically against unmodified bff37882:
  1. Mode 4 cp_next_raw_hex on honest handover L_1 (terminal) -> L_2 (seq=1):
     - SPEC-05 §6 L238 omits scoping Mode 4a-4d to cp_prev.terminal == false.
     - tools/ L15274-15305 DOES branch on pp_c["terminal"], properly REFUSING CHAIN_FRAME_INVALID
       with 0 closures on honest L_2 seq=1, while convicting corrupted L_2 seq=1 (LOG_COMPROMISED).
  2. Pre-auth log-head mutation order in log_tracked verify_credential / verify_notary_act / verify_release
     & shadow absent_notary_proof:
     - SPEC-05 §4.2 L126 / §5 L148 call verify_log_checkpoint(..., journal=journal) BEFORE batch_proof and
       item signature verification (contradicting SPEC-06 §6 L203).
     - tools/ L15458 wraps _verify_log_tracked_item_impl in ReadOnlyJournalOverlay, producing 0 journal
       writes on forged item signatures / bad batch_proof / shadow absent_notary_proof!
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H46:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H46-h:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _w_input(
    ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, *, key_info: dict[str, Any] | None = None
) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"]
    )


def _add_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
    }


def _add_name(
    ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]
) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748100)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    k_own, k_cred, k_not, k_rel, k_seal, k_sub, k_bad = (
        _kp("own"), _kp("cred"), _kp("not"), _kp("rel"), _kp("seal"), _kp("sub"), _kp("bad")
    )
    i_reg = {"txid": _h32("iss-fu"), "vout": 0}
    _add_name(
        ch, "id/iss", i_reg, k_own["owner_pol"],
        {"link": {"cred": k_cred["xonly"], "notary": k_not["xonly"], "release": k_rel["xonly"]}},
    )
    pin_c = {"name": "id/iss", "owner_policy": k_own["owner_pol"], "registration": i_reg, "role_policy": {"m": 1, "pks": [k_cred["xonly"]]}}
    pin_n = {"name": "id/iss", "owner_policy": k_own["owner_pol"], "registration": i_reg, "role_policy": {"m": 1, "pks": [k_not["xonly"]]}}
    pin_r = {"name": "id/iss", "owner_policy": k_own["owner_pol"], "registration": i_reg, "role_policy": {"m": 1, "pks": [k_rel["xonly"]]}}

    # =========================================================================
    # PART 1: Mode 4 cp_next_raw_hex on honest handover L_1_term -> L_2 (seq=1, batch_count=1)
    # =========================================================================
    gen1_tx = _h32("l1-gen")
    _add_tx(ch, gen1_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    gen1_op = {"txid": gen1_tx, "vout": 0}
    lid1 = sl.compute_log_id("main", GENESIS, "notary", "id/iss", i_reg, gen1_op)

    l1_term_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen1_op, "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": pin_n, "log_id": lid1, "network": "main", "prev_log_outpoint": gen1_op,
        "role": "notary", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    l1_term = sl.sign_envelope(l1_term_p, [k_not["sk"]])
    l1_tx = _h32("l1-term-tx")
    ch["txs"][gen1_tx]["outputs"]["0"]["spent_by_txid"] = l1_tx

    gen2_op = {"txid": l1_tx, "vout": 1}
    lid2 = sl.compute_log_id(
        "main", GENESIS, "notary", "id/iss", i_reg, gen2_op,
        predecessor_log_id=lid1, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    broot2, _ = sl.build_log_batch_root([sl.log_entry_digest(0x01, _h32("item-1"))])
    l2_honest_p = {
        "batch_count": 1, "batch_root": broot2, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen2_op, "issuer": pin_n, "log_id": lid2, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "predecessor_log_id": lid1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen2_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_honest = sl.sign_envelope(l2_honest_p, [k_not["sk"]])
    l2_tx = _h32("l2-honest-tx")
    _add_tx(
        ch, l1_tx, 749000,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": l2_tx}},
        inputs=[_w_input(ch, gen1_tx, 0, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l1_term)).hex(),
    )
    _add_tx(
        ch, l2_tx, 749010,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch, l1_tx, 1, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l2_honest)).hex(),
    )

    j_m4 = sv.FencedJournal(_h32("j-m4"), chain_scope=("main", GENESIS))
    r_m4_honest = v.verify_log_fraud(
        {
            "cp_next_raw_hex": sl.jcs_encode(l2_honest).hex(),
            "cp_next_txid": l2_tx,
            "cp_prev": l1_term,
            "cp_prev_txid": l1_tx,
            "fraud_mode": "invalid_checkpoint_chain",
            "genesis": GENESIS,
            "genesis_seal_outpoint": gen2_op,
            "log_id": lid2,
            "network": "main",
            "predecessor_log_id": lid1,
            "role": "notary",
            "type": "seallink-log-fraud/1",
        },
        _clean_ch(ch),
        journal=j_m4,
    )
    assert (r_m4_honest.verdict, r_m4_honest.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_m4_honest
    assert len(j_m4.closures) == 0

    # Negative control: corrupt L_2 seq=1's denials_root (!= L_1_term.denials_root) -> CONVICTS L_2 (LOG_COMPROMISED)!
    ch_bad_l2 = copy.deepcopy(ch)
    l2_bad = sl.sign_envelope({**l2_honest_p, "denials_root": _h32("corrupted-dr")}, [k_not["sk"]])
    l2_bad_tx = _h32("l2-bad-tx")
    ch_bad_l2["txs"][l1_tx]["outputs"]["1"]["spent_by_txid"] = l2_bad_tx
    _add_tx(
        ch_bad_l2, l2_bad_tx, 749010,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch_bad_l2, l1_tx, 1, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(l2_bad)).hex(),
    )
    r_m4_bad = v.verify_log_fraud(
        {
            "cp_next_raw_hex": sl.jcs_encode(l2_bad).hex(),
            "cp_next_txid": l2_bad_tx,
            "cp_prev": l1_term,
            "cp_prev_txid": l1_tx,
            "fraud_mode": "invalid_checkpoint_chain",
            "genesis": GENESIS,
            "genesis_seal_outpoint": gen2_op,
            "log_id": lid2,
            "network": "main",
            "predecessor_log_id": lid1,
            "role": "notary",
            "type": "seallink-log-fraud/1",
        },
        _clean_ch(ch_bad_l2),
        journal=j_m4,
    )
    assert r_m4_bad.verdict == "ADMIT" and r_m4_bad.details.get("closure_cause") == "LOG_COMPROMISED", r_m4_bad
    print("[PASS] H-46 Part 1 (CLASS II SPEC AMBIGUITY): tools/ L15294 scopes Mode 4a-4d to !terminal (REFUSES honest L_1->L_2 with 0 closures; CONVICTS corrupted denials_root)!")

    # =========================================================================
    # PART 2: Zero pre-auth log-head mutation across log_tracked cred/notary/release
    # & shadow absent_notary_proof (SPEC-05 §4.2 L126 / §5 L148 vs. tools/ ReadOnlyJournalOverlay)
    # =========================================================================
    gen_c_tx, gen_r_tx, gen_sh_tx = _h32("g-c"), _h32("g-r"), _h32("g-sh")
    for gtx in (gen_c_tx, gen_r_tx, gen_sh_tx):
        _add_tx(ch, gtx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    lid_c = sl.compute_log_id("main", GENESIS, "cred", "id/iss", i_reg, {"txid": gen_c_tx, "vout": 0})
    lid_r = sl.compute_log_id("main", GENESIS, "release", "id/iss", i_reg, {"txid": gen_r_tx, "vout": 0})
    lid_sh = sl.compute_log_id("main", GENESIS, "notary", "id/iss", i_reg, {"txid": gen_sh_tx, "vout": 0})

    art_id = {"digest": _h32("art-46"), "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)

    # Forged cred (signed by wrong key k_bad, yet INCLUDED in valid head checkpoint's batch_root!)
    bad_cred = sl.sign_envelope(
        {
            "claims": {"ok": True}, "credential_kind": "subject-claim", "genesis": GENESIS,
            "issued_at": ch["block_times"]["749000"], "issuer": pin_c, "lifecycle": "log_tracked",
            "log_id": lid_c, "network": "main", "not_before_height": 749000,
            "subject": {"key": k_sub["xonly"], "mode": "key"}, "type": "seallink-credential/1",
        },
        [k_bad["sk"]],
    )
    bad_not = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization", "attested_at": ch["block_times"]["749000"],
            "details": {"artifact_identity": art_id, "claims": [{"claim_id": "seallink/ok", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GENESIS, "lifecycle": "log_tracked", "log_id": lid_sh, "network": "main",
            "notary": pin_n, "target_sha256": tid, "tip_hash": _bh(749000), "tip_height": 749000,
            "type": "seallink-notary/1",
        },
        [k_bad["sk"]],
    )
    bad_rel = sl.sign_envelope(
        {
            "artifact_identity": art_id, "genesis": GENESIS, "issuer": pin_r, "lifecycle": "log_tracked",
            "log_id": lid_r, "network": "main", "product_id": "acme/app", "release_seq": 1,
            "released_at": ch["block_times"]["749000"], "target_sha256": tid, "type": "seallink-release/1", "version_str": "1.0",
        },
        [k_bad["sk"]],
    )

    def _mk_head(role: str, lid_x: str, pin_x: dict[str, Any], sk_x: bytes, gtx: str, item_env: dict[str, Any], label: str) -> tuple[dict[str, Any], str, dict[str, Any]]:
        lf = sl.log_entry_digest(0x01, sl.content_addr(item_env))
        br, bpfs = sl.build_log_batch_root([lf])
        gop = {"txid": gtx, "vout": 0}
        cp_p = {
            "batch_count": 1, "batch_root": br, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
            "genesis_seal_outpoint": gop, "issuer": pin_x, "log_id": lid_x, "network": "main",
            "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gop,
            "role": role, "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
        }
        cp = sl.sign_envelope(cp_p, [sk_x])
        txid = _h32(f"tx-{label}")
        ch["txs"][gtx]["outputs"]["0"]["spent_by_txid"] = txid
        _add_tx(
            ch, txid, 749000,
            {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_input(ch, gtx, 0, key_info=k_seal)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp)).hex(),
        )
        return cp, txid, bpfs[lf]

    cp_c, tx_c, bp_c = _mk_head("cred", lid_c, pin_c, k_cred["sk"], gen_c_tx, bad_cred, "c")
    cp_n, tx_n, bp_n = _mk_head("notary", lid_sh, pin_n, k_not["sk"], gen_sh_tx, bad_not, "n")
    cp_r, tx_r, bp_r = _mk_head("release", lid_r, pin_r, k_rel["sk"], gen_r_tx, bad_rel, "r")

    j_zero = sv.FencedJournal(_h32("j-zero"), chain_scope=("main", GENESIS))
    rc = v.verify_credential(
        bad_cred, None, _clean_ch(ch), journal=j_zero,
        log_ctx={"batch_proof": bp_c, "checkpoint": cp_c, "checkpoint_txid": tx_c, "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(bad_cred['payload'])}|*")},
    )
    rn = v.verify_notary_act(
        bad_not, None, _clean_ch(ch), journal=j_zero,
        log_ctx={"batch_proof": bp_n, "checkpoint": cp_n, "checkpoint_txid": tx_n, "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(bad_not['payload'])}|*")},
    )
    rr = v.verify_release(
        bad_rel, _clean_ch(ch), journal=j_zero,
        log_ctx={"batch_proof": bp_r, "checkpoint": cp_r, "checkpoint_txid": tx_r, "smt_proof": sl.smt_prove({}, f"rel:{sl.object_id(bad_rel['payload'])}|*")},
    )
    assert (rc.verdict, rc.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), rc
    assert (rn.verdict, rn.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), rn
    assert (rr.verdict, rr.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), rr
    assert j_zero.pos == 0 and len(j_zero.log_heads) == 0, "Expected 0 pre-auth log-head writes!"

    # Also test shadow absent_notary_proof carrying valid L_shadow != pinned trusted_notary.log_id (lid1)
    good_rel = sl.sign_envelope(bad_rel["payload"], [k_rel["sk"]])
    tkt_shadow = {
        "absent_notary_proofs": [
            {
                "head_checkpoint": cp_n,  # lid_sh (shadow log!) != pinned lid1!
                "head_checkpoint_txid": tx_n,
                "log_id": lid_sh,
                "target_smt_proof": sl.smt_prove({}, f"target:{tid}|*"),
            }
        ],
        "artifact_identity": art_id,
        "genesis": GENESIS,
        "network": "main",
        "notarizations": [],
        "release": good_rel,
        "release_anchor_txid": _h32("unused"),
        "target_sha256": tid,
        "type": "seallink-ticket/1",
    }
    pol_shadow = {
        "allow_reinstatement": True,
        "mode": "hardened",
        "quorum_m": 0,
        "require_release": True,
        "required_claims": [],
        "trusted_notaries": [{"log_id": lid1, "notary_pin": {"name": "id/iss", "registration": i_reg}}],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["acme/"], "issuer_pin": {"name": "id/iss", "registration": i_reg}, "log_id": lid_r}],
    }
    r_sh = v.verify_artifact_ticket(tkt_shadow, pol_shadow, _clean_ch(ch), journal=j_zero)
    assert r_sh.verdict == "REFUSE" and j_zero.pos == 0 and len(j_zero.log_heads) == 0, (r_sh, j_zero.pos)
    print("[PASS] H-46 Part 2 (CLASS II SPEC CONTRADICTION): tools/ ReadOnlyJournalOverlay prevents all pre-auth log-head writes across cred/notary/release & shadow absent_notary_proof (pos==0), diverging from SPEC-05 §4.2 L126/§5 L148!")
    print("ALL H-46 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()
