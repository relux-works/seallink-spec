#!/usr/bin/env python3
"""PoC H-18 [Class I — MEDIUM-HIGH]: SLNK OP_RETURN value_sat deduplication bypass & schema-vs-spec precedence contradiction.

Citations:
  - Spec: spec/SPEC-02-ledger-and-names.md §2.2 (L68), §5.2 (L270);
          conformance/schemas/chainview.schema.json ChainViewOpReturn/ChainViewTx (L44-53, L225, L238)
  - Impl: tools/seallink_verifier.py:3253-3257 (_collect_rec_opreturns deduplicates by (vout, spk) / spk alone, IGNORING value_sat!),
          tools/seallink_verifier.py:3285-3325 (_extract_slnk_bytes_strict)

Demonstrates:
  - Positive (Class I live exploit): A ChainViewTx carrying opreturns=[{"vout": 0, "script_pubkey_hex": S, "value_sat": 0}]
    (or omitting vout) AND outputs={"0": {"script_pubkey_hex": S, "value_sat": 546}} (conflicting NON-ZERO
    546-sat SLNK output!) passes _extract_slnk_bytes_strict with (S_bytes, False) — silently dropping
    the 546-sat output because _collect_rec_opreturns omits value_sat from its dedup key (directly
    violating SPEC-02 §5.2 exact (vout, script_pubkey_hex, value_sat) 3-tuple deduplication)!
    Also demonstrates the Class II schema-vs-spec contradiction: chainview.schema.json L225/L238
    mandates precedence "opreturns[] > outputs{}" whereas tools/ & SPEC-02 merge both.
  - Negative controls:
    (a) A single 546-sat SLNK output without a conflicting 0-sat opreturns entry IS rejected (None, True -> CHAIN_FRAME_INVALID).
    (b) Two distinct SLNK outputs across opreturns[] + outputs{} (or two identical 0-sat SLNK outputs at vout 0 & vout 1) ARE rejected (None, True).
"""
from __future__ import annotations

import sys

import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema required"

    v = sv.Tier1Verifier("regtest", "00" * 32)
    slnk1 = sl.encode_opreturn(0x01, "11" * 32)
    slnk2 = sl.encode_opreturn(0x01, "22" * 32)

    # Positive exploit 1 (Class I): opreturns (vout=0, value_sat=0) + outputs["0"] (value_sat=546) -> silently drops 546-sat conflict!
    rec_conflict_vout = {
        "opreturns": [{"vout": 0, "script_pubkey_hex": slnk1.hex(), "value_sat": 0}],
        "outputs": {"0": {"script_pubkey_hex": slnk1.hex(), "value_sat": 546}},
    }
    b1, bad1 = v._extract_slnk_bytes_strict(rec_conflict_vout)
    assert b1 == slnk1 and bad1 is False, f"expected value_sat dedup bypass, got {(b1, bad1)}"

    # Positive exploit 2 (Class I): opreturns (no vout, value_sat=0) + outputs["0"] (value_sat=546) -> ALSO silently drops 546-sat conflict!
    rec_conflict_novout = {
        "opreturns": [{"script_pubkey_hex": slnk1.hex(), "value_sat": 0}],
        "outputs": {"0": {"script_pubkey_hex": slnk1.hex(), "value_sat": 546}},
    }
    b2, bad2 = v._extract_slnk_bytes_strict(rec_conflict_novout)
    assert b2 == slnk1 and bad2 is False, f"expected no-vout value_sat dedup bypass, got {(b2, bad2)}"

    # End-to-end public API check via resolve_name: conflicting 546-sat SLNK 0x0b output on a name update ADMITS instead of CHAIN_FRAME_INVALID!
    pk1 = sl.compressed_pubkey(sl.deterministic_privkey("h18-pk1"))
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)
    slnk_0b = sl.encode_opreturn(0x0B, "33" * 32, h_c=100)
    u0_tx = "a1" * 32
    now = 1770000000
    tip_h = 110
    _bh = lambda h: sl.sha256(f"h18-blk-{h}".encode()).hex()
    u0_conflict = {
        "txid": u0_tx,
        "vout": 0,
        "op": "NAME_FIRSTUPDATE",
        "confirmed_height": 100,
        "block_hash": _bh(100),
        "owner_policy": pol1,
        "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/h18", rand=b"\x01" * 8, value=b"{}").hex(),
        "opreturns": [{"vout": 1, "script_pubkey_hex": slnk_0b.hex(), "value_sat": 0}],
    }
    ch_pub = sv.ChainView(
        {
            "network": "regtest",
            "genesis": "00" * 32,
            "tip_height": tip_h,
            "tip_hash": _bh(tip_h),
            "best_header_height": tip_h,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": _bh(tip_h)}],
            "now": now,
            "clock_watermark": now - 10,
            "clock_source": "regtest_deterministic",
            "tip_header_time": now - 60,
            "tip_first_sight": now - 50,
            "tip_median_time_past": now - 120,
            "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h), "now": now}, "end": {"height": tip_h, "hash": _bh(tip_h), "now": now}},
            "rebracket_tip": {"height": tip_h, "hash": _bh(tip_h), "now": now, "header_time": now - 60, "first_sight": now - 50},
            "blocks": {_bh(h): h for h in range(0, tip_h + 1)},
            "block_times": {str(h): now - 120 - (tip_h - h) * 60 for h in range(0, tip_h + 1)},
            "txs": {u0_tx: {"confirmed_height": 100, "block_hash": _bh(100), "outputs": {"1": {"script_pubkey_hex": slnk_0b.hex(), "value_sat": 546}}}},
            "names": {"id/h18": {"registration": {"txid": u0_tx, "vout": 0}, "updates": [u0_conflict]}},
            "name_registrations": {"id/h18": [{"registration": {"txid": u0_tx, "vout": 0}, "updates": [u0_conflict]}]},
        }
    )
    nrec_pub, nerr_pub = v.resolve_name("id/h18", ch_pub, expected_owner_policy=pol1, expected_registration={"txid": u0_tx, "vout": 0})
    assert nrec_pub is not None and nerr_pub is None and len(nrec_pub["_compromised_breaks"]) == 1, (nrec_pub, nerr_pub)
    print("PASS [positive/Class I]: _collect_rec_opreturns & public resolve_name drop conflicting value_sat=546 SLNK output in outputs['1'] (both with and without vout) -> ADMITS instead of CHAIN_FRAME_INVALID")

    # Negative controls:
    # (a) Non-zero 546-sat SLNK output alone IS rejected (CHAIN_FRAME_INVALID)
    b_nz, bad_nz = v._extract_slnk_bytes_strict({"outputs": {"0": {"script_pubkey_hex": slnk1.hex(), "value_sat": 546}}})
    assert b_nz is None and bad_nz is True
    # (b) Two identical 0-sat SLNK outputs at vout 0 & vout 1 ARE rejected (CHAIN_FRAME_INVALID)
    b_dup, bad_dup = v._extract_slnk_bytes_strict(
        {"outputs": {"0": {"script_pubkey_hex": slnk1.hex(), "value_sat": 0}, "1": {"script_pubkey_hex": slnk1.hex(), "value_sat": 0}}}
    )
    assert b_dup is None and bad_dup is True
    # (c) Class II schema-vs-spec check: tools/ merges opreturns[] + outputs["1"] (rejecting second SLNK),
    # contradicting chainview.schema.json L225/L238 ("opreturns[] > 6a outputs{}")!
    b_mrg, bad_mrg = v._extract_slnk_bytes_strict(
        {
            "opreturns": [{"vout": 0, "script_pubkey_hex": slnk1.hex(), "value_sat": 0}],
            "outputs": {"0": {"script_pubkey_hex": slnk1.hex(), "value_sat": 0}, "1": {"script_pubkey_hex": slnk2.hex(), "value_sat": 0}},
        }
    )
    assert b_mrg is None and bad_mrg is True
    print("PASS [negative control]: lone 546-sat SLNK, duplicate vout 0/1 SLNK, and opreturns[]+outputs['1'] merge all return frame_invalid=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
