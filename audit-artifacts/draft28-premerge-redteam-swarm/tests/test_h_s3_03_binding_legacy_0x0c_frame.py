"""H-S3-03 — Badge I, tier-3: a W-valid `binding_seal` spend carrying a legacy 42-byte `0x0c` frame has three normative codes.

Statement. The initial name binding is a Witness-Profile-W spend of the origin's
`binding_seal` carrying the 78-byte self-describing `OP_RETURN 0x0c`. Take the
published ADMIT_WARD vector and replace only that 78-byte frame with a legacy
42-byte `0x0c` frame (same commitment, `loc_type = 0x00`); the transaction stays
inside Profile W. The rulebook gives three different codes for this input:
SPEC-02 §5.2 Exception 2 "Legacy 42B/74B `0x0c` frames MUST be rejected as
`CHAIN_FRAME_INVALID`"; SPEC-04 §3.2(3) "A malformed binding transaction yields
`CHAIN_TX_CONSTRUCTION`"; SPEC-04 §2.2(2) "`ORIGIN_BINDING_INVALID` on any
mismatch or unspent/malformed `binding_seal`". SPEC-04 §6(2) splits only W
failures (`CHAIN_TX_CONSTRUCTION`) from target-lineage violations
(`ORIGIN_BINDING_INVALID`) and is silent on frame defects. No precedence
sentence or published `origin_status` vector pins this input class. The
reference returns `ORIGIN_BINDING_INVALID` (its frame decoder fails and the
binding path maps every decode failure to that code), a reading that two
explicit sentences forbid. No fail-open (all readings refuse); the defect is a
refusal-code split on an input class no published vector pins. The triage
agent proposed tier-2; the coordinator recalibrated to tier-3 because every
reading refuses, none writes a closure, and the published corpus's canonical
NDJSON is unaffected (see REPORT.md, tier calibration).

Rulebook citations:
- spec/SPEC-02-ledger-and-names.md:245 — "Legacy 42B/74B `0x0c` frames MUST be rejected as `CHAIN_FRAME_INVALID`."
- spec/SPEC-04-origin-and-guardianship.md:96 — "A malformed binding transaction yields `CHAIN_TX_CONSTRUCTION`."
- spec/SPEC-04-origin-and-guardianship.md:63 — "(`ORIGIN_BINDING_INVALID` on any mismatch or unspent/malformed `binding_seal`; ..."
- spec/SPEC-04-origin-and-guardianship.md:214 — "For `binding_seal` (`seq == 1`), a spend violating Witness Profile `W` refuses **`CHAIN_TX_CONSTRUCTION`** and target-lineage violations refuse `ORIGIN_BINDING_INVALID`."
Code citations:
- tools/seallink_verifier.py:7764-7767 (`_decode_opreturn_tx(bind_tx, expected_action="0x0c")` is None -> `ORIGIN_BINDING_INVALID`)
- tools/seallink_verifier.py:3633-3639 (decode failure collapses to None)
- tools/seallink_ref.py:3036-3038 (`decode_opreturn`: 0x0c payload length != 70 -> ValueError("CHAIN_FRAME_INVALID"))

Inputs: deep copy of the published ADMIT_WARD vector
`d7-bnd-binding-exact-min-depth-2-and-eq-h-fu-admit`; DEMONSTRATION swaps the
78-byte frame on the `name_binding_txid` transaction for the 42-byte legacy
frame; CONTROL runs the unmodified vector (78-byte frame) -> ADMIT_WARD.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy
import seallink_ref as sl

SPEC2 = "spec/SPEC-02-ledger-and-names.md"
SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC2, 245, "Legacy 42B/74B `0x0c` frames MUST be rejected as `CHAIN_FRAME_INVALID`.")
h.assert_text(SPEC4, 96, "A malformed binding transaction yields `CHAIN_TX_CONSTRUCTION`.")
h.assert_text(SPEC4, 63, "(`ORIGIN_BINDING_INVALID` on any mismatch or unspent/malformed `binding_seal`;")
h.assert_text(SPEC4, 214, "a spend violating Witness Profile `W` refuses **`CHAIN_TX_CONSTRUCTION`** and target-lineage violations refuse `ORIGIN_BINDING_INVALID`.")

base = h.find_case("d7-bnd-binding-exact-min-depth-2-and-eq-h-fu-admit")
h.check(base["expected_verdict"] == "ADMIT_WARD", "SETUP", "published vector admits the ward")

legacy_case = copy.deepcopy(base)
ob = legacy_case["inputs"]["origin_bundle"]
bind_tx = legacy_case["inputs"]["chain"]["txs"][ob["name_binding_txid"]]
frames = [k for k, o in bind_tx["outputs"].items() if o["script_pubkey_hex"].startswith("6a05534c4e4b0c")]
h.check(len(frames) == 1, "SETUP", "binding tx carries exactly one SLNK 0x0c output")
frame78 = bytes.fromhex(bind_tx["outputs"][frames[0]]["script_pubkey_hex"])
dec78 = sl.decode_opreturn(frame78)
h.check(len(frame78) == 78 and dec78["action"] == "0x0c", "SETUP", "original frame is the 78-byte self-describing 0x0c")
legacy = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x0C, 0x22, 0x01]) + bytes.fromhex(dec78["commitment"]) + bytes([0x00])
try:
    sl.decode_opreturn(legacy)
    legacy_code = None
except ValueError as exc:
    legacy_code = str(exc)
h.check(len(legacy) == 42 and legacy_code == "CHAIN_FRAME_INVALID", "SETUP",
        "the 42-byte legacy 0x0c frame is rejected by the public frame decoder as CHAIN_FRAME_INVALID")
bind_tx["outputs"][frames[0]]["script_pubkey_hex"] = legacy.hex()

got = h.run_case(legacy_case)
h.check(got == ("REFUSE", "ORIGIN_BINDING_INVALID"), "DEMONSTRATION",
        f"W-valid binding_seal spend with a legacy 42-byte 0x0c frame -> {got}; SPEC-02:245 requires CHAIN_FRAME_INVALID, "
        "SPEC-04:96 requires CHAIN_TX_CONSTRUCTION, SPEC-04:63 permits ORIGIN_BINDING_INVALID")

ctrl = h.run_case(base)
h.check(ctrl == ("ADMIT_WARD", None), "CONTROL", f"same binding spend with the 78-byte frame -> {ctrl}")

h.done("H-S3-03")
