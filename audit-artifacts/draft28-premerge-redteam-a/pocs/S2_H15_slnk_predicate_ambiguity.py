#!/usr/bin/env python3
"""S2-H15: the "is this an SLNK output?" predicate is under-specified, and the reference
matches neither consistent literal reading (the shipped corpus itself uses a third one).

Class: II (normative text / registry / vector corpus vs reference predicate)
Severity: LOW (only owner-authored updates are affected; the odd encodings are non-standard or
          need a deliberate wallet choice; result is a cross-implementation split, not a forgery)

Claim
-----
SPEC-02:274 and registry/opreturn-actions.json `header_format` describe an SLNK output as
"OP_RETURN(0x6a) PUSH5(0x05) magic(4B='SLNK') action(1B) ...", and additionally say that
non-minimal OP_PUSHDATA1/2/4 pushes of "the 5-byte SLNK<action> prefix" must be detected as
malformed SLNK frames.  Nothing defines whether other pushes that begin with "SLNK" count.
Two self-consistent clean-room predicates exist:
  R1 (header_format literal): SLNK iff the script starts 6a 05 'SLNK' <action> (or a non-minimal
     push of exactly that 5-byte prefix, action byte present);
  R2 (first push begins with 'SLNK'): any OP_RETURN whose first pushed item starts with 'SLNK'.
The reference (`seallink_ref.is_slnk_opreturn`) agrees with neither:
  * `6a07534c4e4b150000` (7-byte first push 'SLNK',0x15,00,00): reference -> NOT SLNK (ignored)
    = R1, but R2 -> a critical forward-only 0x15 frame;
  * `6a05534c4e4b` (6 bytes, PUSH5 truncated, no action byte): reference -> SLNK (malformed,
    CHAIN_FRAME_INVALID) = R2, but R1 -> not SLNK (no action byte).
The shipped vector `d25-fix12-b03-t2-at-height-ignores-post-at-height-0x15-admit` encodes its
"0x15 frame" as exactly `6a07534c4e4b150000`, i.e. the corpus authors used R2; under the
reference that output is not an SLNK frame at all, so the vector ADMITs for the wrong reason and
ADMITs in live mode too (no positive vector exercises the post-at_height 0x15 skip).

Controls on the same code path: a canonical 0x15 frame on the same owner-authored update gives
ORIGIN_STATUS_INCOMPLETE (Tier-1 live), and the unmodified update ADMITs.

Spec anchors
  spec/SPEC-02-ledger-and-names.md:273-274 (criticality, outer envelope, non-minimal 5-byte prefix)
  registry/opreturn-actions.json header_format
  vectors/security-conformance-02-logs-contracts-spv.json case d25-fix12-b03-t2-at-height-ignores-post-at-height-0x15-admit
Code anchors
  tools/seallink_ref.py:3071-3085      (is_slnk_opreturn: exact PUSH5/PUSHDATA1/2/4 length-5 checks; len >= 6 suffices)
  tools/seallink_verifier.py:3557-3566 (only is_slnk_opreturn() outputs are counted/decoded)

Proposed minimal fix
  Define the predicate normatively (e.g. "an OP_RETURN output whose first data push, of any
  push opcode and any length, begins with the 4 bytes 'SLNK' is an SLNK output; everything else
  in the envelope rules then applies"), implement it in is_slnk_opreturn, and re-encode the
  d25-fix12-b03 vector with a canonical 0x15 frame (plus a live-mode negative twin).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S2-H15"
T1_CASE = "bnd-name-history-exact-max-steps-admit"
T2_CASE = "d25-fix12-b03-t2-at-height-ignores-post-at-height-0x15-admit"


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    sec1 = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    sec2 = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text(encoding="utf-8"))
    base = next(c for c in sec1["cases"] if c["id"] == T1_CASE)
    name = base["inputs"]["name"]

    canonical_15 = bytes.fromhex("6a05534c4e4b15") + bytes([32]) + b"\x01" * 32
    corpus_15 = bytes.fromhex("6a07534c4e4b150000")   # exact script used by the T2_CASE vector
    truncated = bytes.fromhex("6a05534c4e4b")          # PUSH5 'SLNK' with no action byte

    def r1(s: bytes) -> bool:  # header_format literal
        return len(s) >= 7 and s[:6] == bytes.fromhex("6a05534c4e4b") or (
            len(s) >= 8 and s[:3] == bytes.fromhex("6a4c05") and s[3:7] == b"SLNK")

    def r2(s: bytes) -> bool:  # first push begins with 'SLNK' (any direct push length)
        return len(s) >= 6 and s[0] == 0x6A and 4 <= s[1] <= 0x4B and s[2:6] == b"SLNK"

    def resolve_with(script: bytes | None) -> tuple:
        case = copy.deepcopy(base)
        chain = case["inputs"]["chain"]
        upd = chain["names"][name]["updates"][-1]
        if script is not None:
            upd["opreturns"] = [{"script_pubkey_hex": script.hex(), "value_sat": 0, "vout": 1}]
            chain["txs"][upd["txid"]]["outputs"]["1"] = {"script_pubkey_hex": script.hex(), "value_sat": 0}
        assert sv.validate_against_schema(cv_schema, chain) is None
        return bss.execute_security_case(case)

    res = {
        "none": resolve_with(None),
        "canonical_15": resolve_with(canonical_15),
        "corpus_15": resolve_with(corpus_15),
        "truncated": resolve_with(truncated),
    }
    for lab, s in (("canonical_15", canonical_15), ("corpus_15", corpus_15), ("truncated", truncated)):
        print(f"{lab:13s} {s.hex()[:40]:40s} reference_is_slnk={sl.is_slnk_opreturn(s)!s:5s} R1={r1(s)!s:5s} R2={r2(s)!s:5s} -> name_resolve {res[lab]}")
    print(f"{'none':13s} {'':40s} -> name_resolve {res['none']}")

    # Tier-2 corpus vector: its "0x15 frame" is not an SLNK frame for the reference at all.
    t2 = next(c for c in sec2["cases"] if c["id"] == T2_CASE)
    t2_hist = bss.execute_security_case(t2)
    t2_live = copy.deepcopy(t2)
    t2_live["inputs"].pop("at_height", None)
    t2_live_res = bss.execute_security_case(t2_live)
    vec_scripts = []
    for u in t2["inputs"]["page"]["updates"]:
        tx = sl.parse_raw_tx(bytes.fromhex(u["tx_hex"]))
        for o in tx["vout"]:
            spk = o["script_pubkey"]
            spk = bytes(spk) if isinstance(spk, (bytes, bytearray)) else bytes.fromhex(spk)
            if spk[:1] == b"\x6a":
                vec_scripts.append(spk)
    print(f"{T2_CASE}: OP_RETURNs={[s.hex() for s in vec_scripts]} historical -> {t2_hist}, live (at_height removed) -> {t2_live_res}")

    control_ok = res["none"] == ("ADMIT", None) and res["canonical_15"] == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
    defect_ok = (
        not sl.is_slnk_opreturn(corpus_15) and r2(corpus_15) and res["corpus_15"] == ("ADMIT", None)
        and sl.is_slnk_opreturn(truncated) and not r1(truncated) and res["truncated"] == ("REFUSE", "CHAIN_FRAME_INVALID")
        and vec_scripts == [corpus_15] and t2_hist == ("ADMIT", None) and t2_live_res == ("ADMIT", None)
    )
    if control_ok and defect_ok:
        print("Reference predicate = R1 on the corpus' own 0x15 encoding but R2 on the truncated prefix; the vector assumes R2.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"control_ok={control_ok} defect_ok={defect_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
