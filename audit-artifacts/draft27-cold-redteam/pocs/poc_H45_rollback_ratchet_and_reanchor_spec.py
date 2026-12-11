#!/usr/bin/env python3
"""PoC for H-45 [MEDIUM-HIGH] — Class II (Confirmed Spec-Only Ambiguities & Clean-Room Divergence):
Demonstrates empirically against unmodified bff37882:
  1. 0x0b(log_seal) rollback ratchet vs. FencedJournal.replay_persisted_entries:
     - SPEC-05 §4.1 L117(a) only mandates persisting the log_seal closure when refusing CRED_ISSUER_CLOSED
       (h_cp >= h_c), NOT when ratcheting down to h_cp < h_c, and SPEC-06 §6 L219 leaves log-head max_seq
       monotonicity on replay unspecified.
     - tools/ proactively persists the log_seal closure inside _log_seal_freeze_for_issuer (L11791) even on
       h_cp < h_c AND allows non-monotonic log-head max_seq in FencedJournal.append (L2098), so replay succeeds
       and post-restart seq==2 equivocation detects LOG_COMPROMISED.
  2. Orphaned same-state re-anchor UTXO-walk skip ambiguity (SPEC-05 §6 L184 parenthetical):
     - checkpoint_state_id excludes prev_log_outpoint, so an attacker holding only hot link.notary (without log_seal)
       can craft cp_3_fake with IDENTICAL checkpoint_state_id == S_3 spending an arbitrary non-0x14 UTXO.
     - tools/ L13615-13622 requires exact (cp_txid, block_hash, confirmed_height) to short-circuit and therefore
       walks the UTXO spine and REFUSES CHAIN_FRAME_INVALID, whereas a clean-room impl honoring L184's parenthetical
       ("(or, for seq == prev_head.max_seq with identical checkpoint_state_id, re-anchors directly as below)")
       would skip the UTXO walk and re-anchor journal.log_heads onto the forged UTXO spine.
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H45:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H45-h:{label}".encode("utf-8")).hex()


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
    ch: dict[str, Any],
    name: str,
    reg: dict[str, Any],
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    extra_updates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rec = sv.make_name_history(
        name, reg, owner_pol, val_obj, first_height=748000, update_height=748100, extra_updates=extra_updates
    )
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

    k_own, k_not, k_seal, k_arb = _kp("own"), _kp("notary"), _kp("seal"), _kp("unrelated")
    n_reg = {"txid": _h32("not-fu"), "vout": 0}
    rec0 = _add_name(ch, "id/notary", n_reg, k_own["owner_pol"], {"link": {"notary": k_not["xonly"]}})
    iss_pin = {
        "name": "id/notary",
        "owner_policy": k_own["owner_pol"],
        "registration": n_reg,
        "role_policy": {"m": 1, "pks": [k_not["xonly"]]},
    }

    gen_tx = _h32("gen-seal")
    _add_tx(ch, gen_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GENESIS, "notary", "id/notary", n_reg, gen_op)

    def _anchor(p: dict[str, Any], txid: str, h: int, prev_tx: str, prev_vout: int) -> tuple[dict[str, Any], str]:
        env = sl.sign_envelope(p, [k_not["sk"]])
        ch["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = txid
        _add_tx(
            ch, txid, h,
            {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_input(ch, prev_tx, prev_vout, key_info=k_seal)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        return env, sl.checkpoint_state_id(p)

    cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    tx1 = _h32("tx1")
    cp1, s1 = _anchor(cp1_p, tx1, 749100, gen_tx, 0)
    c1 = sl.ckpt_leaf(1, s1)

    cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([c1]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": s1,
        "prev_log_outpoint": {"txid": tx1, "vout": 1}, "role": "notary", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    tx2 = _h32("tx2")
    cp2, s2 = _anchor(cp2_p, tx2, 749140, tx1, 1)
    c2 = sl.ckpt_leaf(2, s2)

    cp3_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([c1, c2]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": lid, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": s2,
        "prev_log_outpoint": {"txid": tx2, "vout": 1}, "role": "notary", "seq": 3, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    tx3 = _h32("tx3")
    cp3, s3 = _anchor(cp3_p, tx3, 749160, tx2, 1)

    # =========================================================================
    # PART 1: 0x0b(log_seal, h_c=749150) rollback ratchet (max_seq 3 -> 2) + replay
    # =========================================================================
    ew: dict[str, Any] = {}
    jid = _h32("j-ratchet")
    j = sv.FencedJournal(jid, external_witness=ew, write_token=1, chain_scope=("main", GENESIS))
    assert v.verify_log_checkpoint(cp3, tx3, _clean_ch(ch), journal=j).verdict == "ADMIT"
    assert j.log_heads[lid]["max_seq"] == 3 and j.log_heads[lid]["confirmed_height"] == 749160

    # Issuer confirms 0x0b(role="log_seal", h_c=749150)
    ch_brk = copy.deepcopy(ch)
    prev_in = {"txid": rec0["updates"][-1]["txid"], "vout": rec0["updates"][-1]["vout"]}
    ls_brk = {
        "genesis": GENESIS, "h_c": 749150, "issuer": {"name": "id/notary", "registration": n_reg},
        "name_input": prev_in, "role": "log_seal", "type": "seallink-credential-break/1",
    }
    _add_name(
        ch_brk, "id/notary", n_reg, k_own["owner_pol"], {"link": {"notary": k_not["xonly"]}},
        extra_updates=[{
            "txid": _h32("ls-0x0b"), "confirmed_height": 749170,
            "value": {"link": {"notary": k_not["xonly"]}},
            "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(ls_brk).hex(), h_c=749150).hex(),
        }],
    )
    # Trigger rollback ratchet directly from seq=3 (h=749160) down to cp2 (seq=2, h=749140 < 749150)
    r_ratchet = v.verify_log_checkpoint(cp2, tx2, _clean_ch(ch_brk), journal=j)
    assert r_ratchet.verdict == "ADMIT", r_ratchet
    assert j.log_heads[lid]["max_seq"] == 2
    # Verify tools/ ALSO persisted log_seal closure BEFORE ratcheting (diverging from SPEC-05 L117(a) which omits it on h_cp < h_c)
    assert any(e["kind"] == "closure" and e["body"]["subject"].get("subject_kind") == "log_seal" for e in j.entries)
    # Restart replay succeeds cleanly and preserves max_seq=2!
    j_re = sv.FencedJournal.replay_persisted_entries(jid, copy.deepcopy(j.entries), external_witness=copy.deepcopy(ew))
    assert j_re.check_continuity() is None and j_re.log_heads[lid]["max_seq"] == 2

    # Negative control: post-restart seq=2 equivocation on j_re STILL triggers LOG_COMPROMISED!
    cp2_eq_p = {**cp2_p, "batch_count": 1, "batch_root": _h32("eq-batch"), "cumulative_entries_count": 1}
    cp2_eq = sl.sign_envelope(cp2_eq_p, [k_not["sk"]])
    ch_eq = copy.deepcopy(ch_brk)
    tx2_eq = _h32("tx2-eq")
    ch_eq["txs"][tx1]["outputs"]["1"]["spent_by_txid"] = tx2_eq
    _add_tx(
        ch_eq, tx2_eq, 749140,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch_eq, tx1, 1, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp2_eq)).hex(),
    )
    r_eq = v.verify_log_checkpoint(cp2_eq, tx2_eq, _clean_ch(ch_eq), journal=j_re)
    assert (r_eq.verdict, r_eq.refusal_code) == ("REFUSE", "LOG_COMPROMISED"), r_eq
    print("[PASS] H-45 Part 1 (CLASS II SPEC GAP): tools/ persists log_seal closure during h_cp < h_c ratchet, replays max_seq 3->2 cleanly, and detects post-restart seq=2 equivocation (LOG_COMPROMISED)!")

    # =========================================================================
    # PART 2: Orphaned same-state re-anchor with disconnected prev_log_outpoint
    # (SPEC-05 §6 L184 parenthetical ambiguity vs. tools/ L13615-13622 defense)
    # =========================================================================
    j2 = sv.FencedJournal(_h32("j-reanchor"), chain_scope=("main", GENESIS))
    assert v.verify_log_checkpoint(cp3, tx3, _clean_ch(ch), journal=j2).verdict == "ADMIT"

    # Orphan tx3's block_hash and craft cp3_fake with IDENTICAL checkpoint_state_id == s3
    # (only prev_log_outpoint differs -> points to unrelated non-0x14 UTXO!)
    ch_orp = copy.deepcopy(ch)
    ch_orp["blocks"][_bh(749160)] = 749161  # orphan tx3's block_hash!
    del ch_orp["blocks"][_bh(749160)]
    ch_orp["blocks"][_h32("new-blk-749160")] = 749160

    arb_tx = _h32("arbitrary-non-0x14-utxo")
    _add_tx(ch_orp, arb_tx, 749155, {"1": {"script_pubkey_hex": k_arb["p2wpkh_spk"], "value_sat": 1000}})
    cp3_fake_p = {**cp3_p, "prev_log_outpoint": {"txid": arb_tx, "vout": 1}}
    assert sl.checkpoint_state_id(cp3_fake_p) == s3, "checkpoint_state_id MUST be identical (excludes prev_log_outpoint)!"
    cp3_fake = sl.sign_envelope(cp3_fake_p, [k_not["sk"]])
    tx3_fake = _h32("tx3-fake-reanchor")
    ch_orp["txs"][arb_tx]["outputs"]["1"]["spent_by_txid"] = tx3_fake
    _add_tx(
        ch_orp, tx3_fake, 749165,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch_orp, arb_tx, 1, key_info=k_arb)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3_fake)).hex(),
    )
    # tools/ DEFENDS (walks UTXO spine despite identical checkpoint_state_id -> REFUSE CHAIN_FRAME_INVALID),
    # confirming Part 2 is Class II (spec ambiguity in L184 parenthetical)!
    r_fake = v.verify_log_checkpoint(cp3_fake, tx3_fake, _clean_ch(ch_orp), journal=j2)
    assert (r_fake.verdict, r_fake.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_fake
    assert j2.log_heads[lid]["checkpoint_txid"] == tx3

    # Negative control: genuine active-chain re-anchor on the real UTXO spine (spending tx2:1) ADMITS and updates checkpoint_txid!
    tx3_real_re = _h32("tx3-real-reanchor")
    ch_orp["txs"][tx2]["outputs"]["1"]["spent_by_txid"] = tx3_real_re
    _add_tx(
        ch_orp, tx3_real_re, 749165,
        {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[_w_input(ch_orp, tx2, 1, key_info=k_seal)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp3)).hex(),
    )
    r_real_re = v.verify_log_checkpoint(cp3, tx3_real_re, _clean_ch(ch_orp), journal=j2)
    assert r_real_re.verdict == "ADMIT" and j2.log_heads[lid]["checkpoint_txid"] == tx3_real_re
    print("[PASS] H-45 Part 2 (CLASS II SPEC AMBIGUITY): Disconnected-spine cp3_fake has identical checkpoint_state_id==s3; tools/ walks UTXO spine and REFUSES CHAIN_FRAME_INVALID, while real-spine re-anchor ADMITS!")
    print("ALL H-45 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()
