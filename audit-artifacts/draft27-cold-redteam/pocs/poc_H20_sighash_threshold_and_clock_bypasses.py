#!/usr/bin/env python3
"""PoC H-20 [Class I — MEDIUM]: SIGHASH_ALL multisig under-threshold & updates[0] bypasses + unbounded tip_median_time_past & tx.block_time clock bypasses.

Citations:
  - Spec: conformance/schemas/chainview.schema.json (L77-91, L278, L329-332);
          spec/SPEC-02-ledger-and-names.md §2.2, §3.3(2)
  - Impl: tools/seallink_verifier.py:3894-3896 (_owner_authorship_status accepts len(sighash_bytes)==1 on 2-of-3 multisig),
          tools/seallink_verifier.py:4009-4018 (_classify_name_update_authorship ignores conflicting prev_input.sighash_bytes=[0x81] when firstupdate_self_funded=True),
          tools/seallink_verifier.py:3475-3505 (check_chain_observation never bounds tip_median_time_past or tx.block_time),
          tools/seallink_verifier.py:11753 (_height_block_time prefers unchecked tx.block_time over validated block_times[h])

Demonstrates:
  - Positive (Class I live exploits):
    1a. _owner_authorship_status returns "yes" for a 2-of-3 multisig prev_input carrying only a
        SINGLE sighash byte [0x01] (under-threshold len=1 < m=2!).
    1b. _classify_name_update_authorship returns owner_authored=True for updates[0] with
        firstupdate_self_funded=True even when prev_input explicitly states sighash_bytes=[0x81]
        (SIGHASH_ALL|ANYONECANPAY!).
    2a. check_chain_observation returns None (ADMIT) with tip_median_time_past = now + 86400
        (24 hours in the future, far past future_bound_s=7200!).
    2b. check_chain_observation returns None (ADMIT) with tx.block_time = now + 86400, AND
        _height_block_time returns now + 86400 (overriding the validated block_times["190"]!).
  - Negative controls:
    1. Empty sighash_bytes=[] returns "no"; witness_policy={"kind":"unknown_unspent_spk",...} returns "unavailable".
    2. Future block_times["190"] = now + 86400 returns "CHAIN_CLOCK_ERROR"; out-of-range
       block_times[str(tip_height + 10)] returns "CHAIN_OBSERVATION_VOID".
"""
from __future__ import annotations

import sys

import seallink_ref as sl
import seallink_verifier as sv


def _mk_chain(now: int, tip_h: int = 200, *, tip_mtp: int | None = None, block_times=None, txs=None) -> sv.ChainView:
    tip_hash = sl.sha256(b"h20-tip").hex()
    raw = {
        "network": "regtest",
        "genesis": "00" * 32,
        "node_reachable": True,
        "txindex": True,
        "in_ibd": False,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 60,
        "tip_median_time_past": (now - 120) if tip_mtp is None else tip_mtp,
        "best_header_height": tip_h,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "regtest_deterministic",
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
        },
        "rebracket_tip": {"height": tip_h, "hash": tip_hash, "header_time": now - 60, "now": now},
        "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h},
        "block_times": block_times if block_times is not None else {"190": now - 700, str(tip_h): now - 120},
        "txs": txs or {},
        "names": {},
        "mempool": [],
    }
    return sv.ChainView(raw)


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    v = sv.Tier1Verifier("regtest", "00" * 32)
    pks = sorted([sl.compressed_pubkey(sl.deterministic_privkey(f"h20-k{i}")) for i in range(3)])
    pol_2of3 = {"kind": "multisig", "m": 2, "pks": pks}
    pol_1 = {"kind": "key", "pk": pks[0]}
    tx0, tx1 = sl.sha256(b"h20-tx0").hex(), sl.sha256(b"h20-tx1").hex()

    # --- Positive 1a: Under-threshold sighash_bytes=[0x01] on 2-of-3 multisig -> "yes" AND public resolve_name ADMITS! ---
    prev_u = {"txid": tx0, "vout": 0, "op": "NAME_FIRSTUPDATE", "owner_policy": pol_2of3}
    upd_under = {
        "txid": tx1,
        "vout": 0,
        "op": "NAME_UPDATE",
        "owner_policy": pol_2of3,
        "prev_input": {"txid": tx0, "vout": 0, "witness_policy": pol_2of3, "sighash_bytes": [0x01]},
    }
    assert v._owner_authorship_status(upd_under, prev_u) == "yes"
    spk_2of3, _ = sl.compile_script_policy(pol_2of3)
    k_g = sl.xonly_pubkey(sl.deterministic_privkey("h20-kg"))
    bh190, bh195 = sl.sha256(b"h20-b190").hex(), sl.sha256(b"h20-b195").hex()
    cv_ms = _mk_chain(1770000000)
    cv_ms.raw["blocks"].update({bh190: 190, bh195: 195})
    cv_ms.raw["block_times"]["195"] = 1770000000 - 400
    n_entry = {
        "registration": {"txid": tx0, "vout": 0},
        "updates": [
            {"txid": tx0, "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 190, "block_hash": bh190, "owner_policy": pol_2of3, "firstupdate_self_funded": True, "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_2of3, name=b"id/h20ms", rand=b"\x01" * 8, value=b"{}").hex()},
            {"txid": tx1, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 195, "block_hash": bh195, "owner_policy": pol_2of3, "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_2of3, name=b"id/h20ms", value=sl.jcs_encode({"link": {"grant": k_g}})).hex(), "prev_input": {"txid": tx0, "vout": 0, "witness_policy": pol_2of3, "sighash_bytes": [0x01]}},
        ],
    }
    cv_ms.raw["names"]["id/h20ms"] = n_entry
    cv_ms.raw["name_registrations"] = {"id/h20ms": [n_entry]}
    nrec_ms, nerr_ms = v.resolve_name("id/h20ms", cv_ms, expected_owner_policy=pol_2of3, expected_registration={"txid": tx0, "vout": 0})
    assert nrec_ms is not None and nerr_ms is None and nrec_ms["_value_obj"] == {"link": {"grant": k_g}}, (nrec_ms, nerr_ms)

    # --- Positive 1b: updates[0] ignores conflicting prev_input.sighash_bytes=[0x81] when firstupdate_self_funded=True ---
    u0_conflict = {
        "txid": tx0,
        "vout": 0,
        "op": "NAME_FIRSTUPDATE",
        "owner_policy": pol_1,
        "firstupdate_self_funded": True,
        "prev_input": {"txid": sl.sha256(b"h20-nn").hex(), "vout": 0, "witness_policy": pol_1, "sighash_bytes": [0x81]},
    }
    cls0 = v._classify_name_update_authorship([u0_conflict], 0)
    assert cls0["owner_authored"] is True and cls0["prev_owner_sighash_all"] is True

    # --- Positive 2a: Unbounded tip_median_time_past = now + 86400 passes check_chain_observation ---
    now = 1770000000
    cv_future_mtp = _mk_chain(now, tip_mtp=now + 86400)
    assert v.check_chain_observation(cv_future_mtp) is None

    # --- Positive 2b: Unbounded tx.block_time = now + 86400 passes check_chain_observation & overrides block_times["190"] ---
    tx_bt_id = sl.sha256(b"h20-tx-future-bt").hex()
    tx_bt_rec = {"confirmed_height": 190, "block_time": now + 86400, "outputs": {}}
    cv_future_txbt = _mk_chain(now, txs={tx_bt_id: tx_bt_rec})
    assert v.check_chain_observation(cv_future_txbt) is None
    assert v._height_block_time(cv_future_txbt, 190, tx_bt_rec) == now + 86400

    # --- Negative Controls ---
    upd_empty_sh = {**upd_under, "prev_input": {**upd_under["prev_input"], "sighash_bytes": []}}
    assert v._owner_authorship_status(upd_empty_sh, prev_u) == "no"

    upd_unk_wit = {
        **upd_under,
        "prev_input": {
            "txid": tx0,
            "vout": 0,
            "witness_policy": {"kind": "unknown_unspent_spk", "spk_hex": "0014" + "11" * 20},
            "sighash_bytes": [0x01],
        },
    }
    assert v._owner_authorship_status(upd_unk_wit, prev_u) == "unavailable"

    cv_bad_bt_future = _mk_chain(now, block_times={"190": now + 86400})
    assert v.check_chain_observation(cv_bad_bt_future) == "CHAIN_CLOCK_ERROR"

    cv_bad_bt_height = _mk_chain(now, block_times={"210": now - 120})
    assert v.check_chain_observation(cv_bad_bt_height) == "CHAIN_OBSERVATION_VOID"

    print("PASS [positive/Class I]: confirmed H-20(1) 2-of-3 under-threshold sighash_bytes=[1] -> 'yes' & updates[0] ignores sighash_bytes=[0x81]; H-20(2) tip_median_time_past=now+86400 & tx.block_time=now+86400 pass check_chain_observation and override block_times['190']")
    print("PASS [negative control]: sighash_bytes=[] -> 'no', unknown_unspent_spk -> 'unavailable', block_times['190']=now+86400 -> CHAIN_CLOCK_ERROR, and block_times['210'] -> CHAIN_OBSERVATION_VOID")
    return 0


if __name__ == "__main__":
    sys.exit(main())
