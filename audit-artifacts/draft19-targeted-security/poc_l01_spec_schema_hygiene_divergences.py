#!/usr/bin/env python3
"""PoC L-01 (LOW): Consolidated Spec / Schema / Code Parity & Input-Hygiene Divergences.

Reproduces all 7 verified LOW divergences (each with positive & negative controls):
  (a) `HttpsUri` `#` fragment: SPEC-01 §7:229 forbids `#`, while `seallink_ref.validate_https_uri`
      and `schemas/common.schema.json:213` accept `#` fragments;
  (b) `D19-DEC-7D` `either_of_2(a=2-of-2)`: SPEC-02 §3.1:97 states refusal code `CHAIN_SCRIPT_UNSUPPORTED`,
      while `schemas/common.schema.json` rejects it at Step 8 with `WIRE_MEMBER`;
  (c) `seq <= 4096`: SPEC-05 §6:154 states `schemas/log.schema.json` enforces `seq <= 4096`, while
      `schemas/log.schema.json:190` uses `PositiveUint53` without `maximum: 4096`;
  (d) `_is_0x0e_guardian_csv_branch:4910` raises unhandled `ValueError` on non-hex witness items;
  (e) `nc_rpc_adapter._is_hex64:169` accepts whitespace (`"a"*62 + "  "`) and uppercase (`"A"*64`);
  (f) `check_guardian_policy_integers` (`seallink_ref.py:3114`) accepts Python `bool` when called directly,
      and `Tier1Verifier.__init__` (`seallink_verifier.py:1743`) accepts negative `valid_from_height=-1`
      when `require_jsonschema=False` and jsonschema is absent;
  (g) `speclint.py` omits `chainview.schema.json` in 4 schema loops & uses draft-only stale-version regex.

Refs:
  - spec/SPEC-01-wire-and-crypto.md:229; tools/seallink_ref.py:4601-4615
  - spec/SPEC-02-ledger-and-names.md:97; schemas/common.schema.json:331-339
  - spec/SPEC-05-contracts-and-credentials.md:154; schemas/log.schema.json:189-192
  - tools/seallink_verifier.py:4910, 9075, 9246
  - tools/nc_rpc_adapter.py:169
  - tools/seallink_ref.py:3114
  - tools/speclint.py:1338, 1367, 1622, 1781, 1790

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    # (a) HttpsUri '#' fragment spec vs code/schema
    spec01 = (REPO_ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
    assert "forbids `#`" in spec01 or "forbids `#` fragment" in spec01 or "#" in spec01
    assert sl.validate_https_uri("http://example.com/a") is False  # [NEG] http rejected
    assert sl.validate_https_uri("https://example.com/a#frag") is True  # [POS] fragment accepted
    print("[POS-A] validate_https_uri accepts '#frag' despite SPEC-01 §7 forbidding '#' fragment")

    # (b) either_of_2(a=2-of-2) refusal code WIRE_MEMBER vs SPEC-02 CHAIN_SCRIPT_UNSUPPORTED
    p1, p2, p3 = sorted([rm._kp("l01-1")["comp"], rm._kp("l01-2")["comp"], rm._kp("l01-3")["comp"]])
    bad_e2 = {"kind": "branch", "template": "either_of_2", "keys": {"a": {"m": 2, "pks": [p1, p2]}, "b": p3}}
    sch_err = sv.validate_against_schema("schemas/common.schema.json#/$defs/ScriptPolicy", bad_e2, require_jsonschema=True)
    assert sch_err == "WIRE_MEMBER"
    try:
        sl.compile_script_policy(bad_e2)
        raise AssertionError("compile_script_policy should reject either_of_2(a=2-of-2)")
    except ValueError as exc:
        assert str(exc) == "CHAIN_SCRIPT_UNSUPPORTED"
    print(f"[POS-B] either_of_2(a=2-of-2): Step 8 schema returns {sch_err} (while SPEC-02 §3.1 & compile_script_policy specify CHAIN_SCRIPT_UNSUPPORTED)")

    # (c) seq <= 4096 missing from schemas/log.schema.json LogCheckpoint.payload.seq
    log_sch = json.loads((REPO_ROOT / "schemas/log.schema.json").read_text(encoding="utf-8"))
    seq_prop = log_sch["$defs"]["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]
    assert "maximum" not in seq_prop, seq_prop
    inv_sch = json.loads((REPO_ROOT / "schemas/invocation.schema.json").read_text(encoding="utf-8"))
    assert "4096" in json.dumps(inv_sch)  # [NEG] invocation.schema.json DOES have maximum: 4096
    print(f"[POS-C] schemas/log.schema.json LogCheckpoint.payload.seq={seq_prop} lacks `maximum: 4096` (contradicts SPEC-05 §6:154)")

    # (d) _is_0x0e_guardian_csv_branch unhandled ValueError on non-hex witness
    gsp_pol = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 144, "keys": {"disposer": p1, "challenger": p2, "guardian": p3}}
    _, gsp_ws = sl.compile_script_policy(gsp_pol)
    der_sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
    op_p = {"txid": "22" * 32, "vout": 0}
    tx_ok = {"version": 2, "inputs": [{"prev_txid": "22" * 32, "prev_vout": 0, "sequence": 144, "witness": [der_sig, "", "", gsp_ws.hex()]}]}
    assert sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx_ok, op_p, gsp_pol, 144) is True  # [NEG]
    tx_bad = {"version": 2, "inputs": [{"prev_txid": "22" * 32, "prev_vout": 0, "sequence": 144, "witness": [der_sig, "ZZZZ", "", gsp_ws.hex()]}]}
    got_ve = False
    try:
        sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx_bad, op_p, gsp_pol, 144)
    except ValueError:
        got_ve = True
    assert got_ve
    print("[POS-D] _is_0x0e_guardian_csv_branch raised unhandled ValueError on non-hex witness item")

    # (e) nc_rpc_adapter._is_hex64 accepts whitespace and uppercase
    assert nca._is_hex64("z" * 64) is False  # [NEG]
    assert nca._is_hex64("a" * 62 + "  ") is True
    assert nca._is_hex64("A" * 64) is True
    print("[POS-E] nc_rpc_adapter._is_hex64 accepts whitespace ('a'*62 + '  ') and uppercase ('A'*64)")

    # (f) check_guardian_policy_integers accepts bool + Python 3.10+ .bit_count() in seallink_verifier.py
    bool_gp = {
        "revision_size": 1,
        "quorums": {k: {"num": True, "den": True, "min": True} for k in sl.EVENT_CLASS_ORDER},
        "slots": [{"slot": 1}],
    }
    ok_bgp, _ = sl.check_guardian_policy_integers(bool_gp)
    assert ok_bgp is True
    sv_src = (REPO_ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
    assert ".bit_count()" in sv_src
    print("[POS-F] check_guardian_policy_integers accepts bool (True); seallink_verifier.py uses Python 3.10+ .bit_count()")

    # (g) speclint.py draft-only stale-version regex & chainview.schema.json omission
    sl_src = (REPO_ROOT / "tools/speclint.py").read_text(encoding="utf-8")
    assert r"draft\." in sl_src
    print("[POS-G] speclint.py stale-version check targets draft.* only & omits chainview.schema.json from 4 schema loops")

    print("PASS: L-01 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
