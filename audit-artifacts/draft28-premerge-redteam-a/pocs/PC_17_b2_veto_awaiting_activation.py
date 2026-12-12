#!/usr/bin/env python3
"""PC-17 (= S3-H04): may the matured `b2_reg` owner veto (`0x10`) a recovery while
`awaiting_activation == true`?  SPEC-04:259 "strictly denied" vs SPEC-04:264/256/219 "permitted".

Class: II (normative texts contradict; the reference implements "permitted", no vector pins it)
Severity: MEDIUM (clean-room divergence on the active binding; under the literal :259 reading the
          disposer+arbiter pair gets an unvetoable 0x0c window after every matured 0x13 until
          the subject's Step-3 update confirms)

Claim
-----
SPEC-04:259: "While `awaiting_activation == true`, live admission refuses ..., `0x10` cancellation
on `b2_reg` is **strictly denied** (`D20-FIX-05`), ... while emergency `0x0c` recovery remains
permitted".  SPEC-04:264 (Phase 3): "`0x10` on `b2_reg` is permitted while
`awaiting_activation == true`"; SPEC-04:256: "A matured `B_2` owner can veto a subsequent recovery
via `0x10` during `awaiting_activation`"; SPEC-04:219: "The mature `b2_reg` owner has this veto even
before Step 3".  Nothing says which 0x10 target :259 denies.

Input (built from pinned vector `d11-0x13-awaiting-activation-allows-emergency-0x0c-admit`):
0x13 matures at 749744 (B_2 = id/alice-v2 awaiting Step 3); disposer+arbiter confirm T_rec at
749760 towards id/alice-aw-rescue (window [749760, 749904)).  The B_2 owner confirms an
owner-authored SIGHASH_ALL update on b2_reg carrying `0x10(H_rec)` at 749800 and a Step-3
`link.origin` update at 749910.
  * reference: recovery `cancelled_restored`, active binding id/alice-v2 (reading of :264/:256/:219)
  * literal :259 reading: the veto is ignored -> id/alice-aw-rescue promoted at 749904
Controls on the same automaton path:
  * no veto                         -> recovery `promoted`, active id/alice-aw-rescue
  * 0x10(cand_id of the 0x13) on B_2 -> ignored (the D20-FIX-05 vector's target), rescue promoted
  * veto without Step 3             -> ORIGIN_BINDING_INVALID (veto never substitutes for Step 3)

Auditor note (needs a code mutation, so not executed here): forcing `_apply_0x10_cancel_rec` to
ignore vetoes while `awaiting_activation` (the literal :259 reading) changed zero verdicts across
all 258 corpus cases that carry 0x13 frames, so no vector pins either reading.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:259 ("0x10 cancellation on b2_reg is strictly denied")
  spec/SPEC-04-origin-and-guardianship.md:264, :256, :219, table row :229 ("including the matured owner")
Code anchors
  tools/seallink_verifier.py:9148-9187  (_apply_0x10_cancel_rec: "D28-FIX-08 ... B_2 owner already has veto authority")
  tools/seallink_verifier.py:9686-9696  (Phase 3 applies the 0x10 on the active (b2) registration)

Proposed minimal fix
  Reword SPEC-04:259 to "`0x10(cand_id)` cannot roll back the matured rebind" (the D20-FIX-05 case)
  and add one vector with `0x10(H_rec)` on b2_reg during awaiting_activation expecting
  `cancelled_restored`.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-17"
CASE_ID = "d11-0x13-awaiting-activation-allows-emergency-0x0c-admit"
B1, B2, B3 = "id/alice-v1", "id/alice-v2", "id/alice-aw-rescue"
DUMMY_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return sl.sha256(("audit-s3-pc17:" + label).encode()).hex()


def jcs_bytes(obj) -> bytes:
    b = sl.jcs_encode(obj)
    return b if isinstance(b, bytes) else b.encode()


def append_update(ch: dict, name: str, *, value_obj: dict, height: int, label: str, opreturn_hex: str | None = None) -> None:
    """Owner-authored SIGHASH_ALL non-transfer NAME_UPDATE on a single-key P2WPKH name."""
    rec = ch["names"][name]
    prev = rec["updates"][-1]
    pol = prev["owner_policy"]
    txid = h32("tx:" + label)
    bh = h32("blk:" + label)
    ch["blocks"][bh] = height
    script = sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(pol)[0], name=name.encode(),
                                   value=jcs_bytes(value_obj)).hex()
    upd = {"block_hash": bh, "confirmed_height": height, "op": "NAME_UPDATE", "output_script_hex": script,
           "owner_policy": pol, "txid": txid, "version": 0x7100, "vout": 0,
           "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol}}
    prev_out = ch["txs"][prev["txid"]]["outputs"][str(prev["vout"])]
    prev_out["spent_by_txid"] = txid
    tx = {"block_hash": bh, "confirmed_height": height, "version": 0x7100,
          "inputs": [{"prev_txid": prev["txid"], "prev_vout": prev["vout"],
                      "prevout_script_pubkey_hex": prev_out["script_pubkey_hex"], "script_sig_hex": "",
                      "witness": [DUMMY_SIG, pol["pk"]]}],
          "outputs": {"0": {"script_pubkey_hex": script, "value_sat": 1000000}}}
    if opreturn_hex:
        upd["opreturn_hex"] = opreturn_hex
        tx["outputs"]["1"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = tx
    rec["updates"].append(upd)


def frame_commitments(inp: dict) -> tuple[str, str]:
    ch = inp["chain"]
    rs = inp["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    trec = ch["txs"][ch["txs"][rs["txid"]]["outputs"][str(rs["vout"])]["spent_by_txid"]]
    h_rec = next(sl.decode_opreturn(bytes.fromhex(o["script_pubkey_hex"]))["commitment"]
                 for o in trec["outputs"].values() if o["script_pubkey_hex"].startswith("6a"))
    cand = None
    for u in ch["names"][B1]["updates"]:
        for o in ch["txs"][u["txid"]]["outputs"].values():
            if o["script_pubkey_hex"].startswith("6a"):
                d = sl.decode_opreturn(bytes.fromhex(o["script_pubkey_hex"]))
                if d["action"] == "0x13":
                    cand = d["commitment"]
    assert cand is not None and trec["confirmed_height"] == 749760
    return h_rec, cand


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    h_rec, cand_13 = frame_commitments(base["inputs"])
    oid = sl.object_id(base["inputs"]["origin_bundle"]["origin"]["payload"])

    def build(veto_target: str | None, step3: bool, **expect) -> dict:
        c = copy.deepcopy(base)
        inp = c["inputs"]
        inp.pop("expect_active_name", None)
        if veto_target is not None:
            append_update(inp["chain"], B2, value_obj={}, height=749800, label="veto",
                          opreturn_hex=sl.encode_opreturn(0x10, veto_target).hex())
        if step3:
            append_update(inp["chain"], B2, value_obj={"link": {"origin": oid}}, height=749910, label="step3")
        inp.update(expect)
        return c

    ok = True
    r = bss.execute_security_case(build(h_rec, True, expect_active_name=B2, expect_recovery_outcome="cancelled_restored"))
    print(f"[defect ] B_2 owner 0x10(H_rec) during awaiting_activation (+Step 3): {r}  -> veto honored, active {B2}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    r = bss.execute_security_case(build(None, True, expect_active_name=B3, expect_recovery_outcome="promoted"))
    print(f"[control] no veto (+Step 3): {r}  -> recovery promoted, active {B3} (= literal SPEC-04:259 outcome)")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    r = bss.execute_security_case(build(cand_13, True, expect_active_name=B3, expect_recovery_outcome="promoted"))
    print(f"[control] B_2 owner 0x10(cand_id) (the D20-FIX-05 target): {r}  -> ignored, active {B3}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    r = bss.execute_security_case(build(h_rec, False))
    print(f"[control] veto without Step 3: {r}  -> B_2 restored but still awaiting activation")
    ok &= r == ("REFUSE", "ORIGIN_BINDING_INVALID")

    if ok:
        print("The reference lets the matured b2_reg owner cancel the recovery; SPEC-04:259 says such a 0x10 is strictly denied.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
