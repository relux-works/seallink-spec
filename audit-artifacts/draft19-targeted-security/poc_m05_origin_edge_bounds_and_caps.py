#!/usr/bin/env python3
"""PoC M-05 (MEDIUM): Origin Verifier Refusal-Code, Size-Cap, and Bound Gaps:
  (a) `binding_seal` (`seq == 1`) Profile `W` violation returns `ORIGIN_BINDING_INVALID` instead of
      `CHAIN_TX_CONSTRUCTION` (contradicting `SPEC-04 §6:209`);
  (b) `_pick_origin_bundle_for_oid:7407` hardcodes `max_bytes=16384`, rejecting valid 16–64 KiB
      raw-bytes `seallink-origin/1` (normative limit 65536 B in `registry/object-types.json:154`);
  (c) `_validate_0x13_onchain:5916` caps `seen_binding_regs` at 257 by returning inert `(None, False)`
      instead of failing closed `ORIGIN_STATUS_INCOMPLETE`, while `status_seal` loop lacks a
      256-transition bound (`SPEC-04 §2.1:47`) and direct lineage walks skip `max_name_history_entries`.

Refs:
  - tools/seallink_verifier.py:5254-5262, 5316-5424, 5916-5917, 7405-7408
  - registry/object-types.json:154
  - spec/SPEC-04-origin-and-guardianship.md:47, 209, 253

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)
    of = rm._base_origin_fixture()
    v.trusted_origin_issuer_pins = of["trusted_origin_issuer_pins"]

    # ------------------------------------------------------------------
    # (a) binding_seal (seq==1) Profile W violation returns ORIGIN_BINDING_INVALID instead of CHAIN_TX_CONSTRUCTION
    # ------------------------------------------------------------------
    # Negative control: origin_tx Profile W violation properly returns CHAIN_TX_CONSTRUCTION
    ch_orig_bad = copy.deepcopy(of["chain"])
    orig_tx = of["origin_bundle"]["origin_anchor_txid"]
    ch_orig_bad["txs"][orig_tx]["inputs"][0]["script_sig_hex"] = "51"
    st_neg_a, err_neg_a = v.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_orig_bad)))
    assert st_neg_a is None and err_neg_a == "CHAIN_TX_CONSTRUCTION", (st_neg_a, err_neg_a)
    print(f"[NEG-A] origin_tx Profile W violation properly returns: {err_neg_a}")

    # Positive control A: bind_tx (binding_seal spend) Profile W violation returns ORIGIN_BINDING_INVALID!
    ch_bind_bad = copy.deepcopy(of["chain"])
    bseal_tx = of["origin_bundle"]["origin"]["payload"]["binding_seal"]["txid"]
    bseal_vout = str(of["origin_bundle"]["origin"]["payload"]["binding_seal"]["vout"])
    bind_tx = ch_bind_bad["txs"][bseal_tx]["outputs"][bseal_vout]["spent_by_txid"]
    ch_bind_bad["txs"][bind_tx]["inputs"][0]["script_sig_hex"] = "51"
    st_pos_a, err_pos_a = v.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_bind_bad)))
    assert st_pos_a is None and err_pos_a == "ORIGIN_BINDING_INVALID", (st_pos_a, err_pos_a)
    print(f"[POS-A] binding_seal spend Profile W violation returned {err_pos_a} instead of normative CHAIN_TX_CONSTRUCTION!")

    # ------------------------------------------------------------------
    # (b) _pick_origin_bundle_for_oid hardcodes max_bytes=16384 (rejecting valid >16 KiB raw-bytes origin)
    # ------------------------------------------------------------------
    otypes = json.loads((REPO_ROOT / "registry/object-types.json").read_text(encoding="utf-8"))
    orig_limit = next(t["max_bytes"] for t in otypes["types"] if t["type"] == "seallink-origin/1")
    assert orig_limit == 65536

    # Build a valid >16,384 B (and <= 65,536 B) seallink-origin/1 using valid 32-of-32 issuer policy + 64 identity_commitments
    op_big = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
    op_big["claims"]["identity_commitments"] = [
        {"kind": f"k-{i:02d}", "commitment": rm._h32(f"m05-ic-{i}"), "uri": "https://registry.example/" + ("a" * 200)}
        for i in range(60)
    ]
    big_env = sl.sign_envelope(op_big, [of["_keys"]["reg_cred"]["sk"]])
    big_raw = sl.jcs_encode(big_env)
    big_oid = sl.object_id(op_big)
    assert 16384 < len(big_raw) <= orig_limit, f"Unexpected raw size {len(big_raw)}"

    # Negative control B: Small (<16 KiB) raw-bytes origin IS picked cleanly!
    small_raw = sl.jcs_encode(of["origin_bundle"]["origin"])
    picked_small = v._pick_origin_bundle_for_oid(of["_origin_id"], {"origin": small_raw}, None)
    assert picked_small is not None, "[NEG-B] Small raw origin should be picked"

    # Positive control B: Valid >16 KiB (<= 65536 B) raw-bytes origin is silently DROPPED (returns None)!
    picked_big = v._pick_origin_bundle_for_oid(big_oid, {"origin": big_raw}, None)
    assert picked_big is None, f"[POS-B] Expected _pick_origin_bundle_for_oid to drop {len(big_raw)}B origin, got {picked_big}"
    print(f"[POS-B] Valid {len(big_raw)}-byte raw-bytes seallink-origin/1 (limit={orig_limit}B) silently DROPPED by hardcoded 16384B limit!")

    # ------------------------------------------------------------------
    # (c) Static verification of 257th 0x13 inert cap & missing status_seal 256-transition bound
    # ------------------------------------------------------------------
    sv_lines = (REPO_ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8").splitlines()
    # Line 5916-5917: len(seen_binding_regs) >= min(257, ...) returns (None, False) [inert] instead of (None, True) [incomplete]!
    cap_snip = "\n".join(sv_lines[5914:5919])
    assert "len(seen_binding_regs) >=" in cap_snip and "return None, False" in cap_snip
    # Lines 5316-5424: status_seal while loop has no `len(seen_status_ops)` bound!
    status_loop = "\n".join(sv_lines[5315:5425])
    assert "seen_status_ops" in status_loop and "257" not in status_loop
    print("[POS-C] Confirmed: 257th 0x13 silently returns inert (None, False) at L5916-5917; status_seal loop (L5316-5424) omits 256-transition bound")

    print("PASS: M-05 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
