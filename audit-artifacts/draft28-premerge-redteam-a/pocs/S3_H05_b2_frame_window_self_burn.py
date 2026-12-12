#!/usr/bin/env python3
"""S3-H05: the purely on-chain B_2 invariant ignores (a) owner-authored critical reserved frames
written before h_offer and (b) malformed SLNK frames anywhere on b2_reg, so a `0x13` promotes onto a
name that every verifier then refuses forever -- under `name_recovery.mode = "none"` the origin is lost.

Class: I (spec + reference; plus a Class-II tension between SPEC-04:250's explicit list and
          SPEC-04:251 "including any on-chain B_2 corruption prior to maturity -> abort")
Severity: MEDIUM (permanent loss of a mode-`none` origin's active binding; requires the subject to
          rebind onto a name whose earlier owner wrote a reserved frame -- a seller can plant it -- or
          its own B_2 key to emit a malformed frame; not remotely triggerable against arbitrary victims)

Claim
-----
SPEC-04:250 checks the candidate for "no owner-authored critical reserved 0x15..0x1f frame in
[h_offer, h_13 + delay_blocks]" and lists "malformed frame" only for the *proposer* history.
SPEC-04:252 then "immediately refresh[es] forward-only 0x15..0x1f heights for b2_reg" and "NEVER
roll[s] back to B_1"; SPEC-02:276 makes a reserved frame fail live evaluation closed
(ORIGIN_STATUS_INCOMPLETE) and SPEC-02:274 makes a malformed owner-authored frame CHAIN_FRAME_INVALID
from its height onward.  SPEC-04:251 says the invariant exists to abort on "any on-chain B_2
corruption prior to maturity ... (preventing accidental self-burn under name_recovery.mode = none)".
PoC (base: pinned vector d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit, mode `none`,
B_1 = id/alice-v1, B_2 = id/alice-v2 [FIRSTUPDATE 749400, T_offer 749500, Step 3 at maturity 749744]).
`assert_binding_id = id(B_1)` is used as a public oracle: it returns ORIGIN_BINDING_INVALID exactly
when B_2 was promoted.
  [defect ] 0x15 frame on B_2's FIRSTUPDATE (pre-offer): B_2 promoted, then REFUSE ORIGIN_STATUS_INCOMPLETE
  [defect ] malformed SLNK frame on B_2 at h_offer / at maturity: B_2 promoted, then REFUSE CHAIN_FRAME_INVALID
  [control] the pinned d28-b2-forward-offer shape (0x15 AT h_offer): aborted_b2_invalid, B_1 kept, ADMIT
  [control] no frame: B_2 promoted and admitted
With mode `none` there is no 0x0c to rescue the origin: B_1 is superseded (ORIGIN_BINDING_INVALID) and
B_2 is refused at every live evaluation.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:250 (candidate invariant: reserved frames only in [h_offer, H];
  malformed frames only for the proposer), :251 (abort on any B_2 corruption; self-burn under `none`),
  :252 (refresh b2_reg forward-only heights; never roll back)
  spec/SPEC-02-ledger-and-names.md:274 (malformed frame -> CHAIN_FRAME_INVALID from h_frame), :276 (0x15..0x1f -> INCOMPLETE)
Code anchors
  tools/seallink_verifier.py:7307-7375  (_check_b2_onchain_invariant: no SLNK frame checks at all)
  tools/seallink_verifier.py:9600-9602  (maturity: b2 fwd_hs only within [h_offer, H]; b2 bad_hs never checked)
  tools/seallink_verifier.py:9780-9784  (proposal: b2 fwd_hs only within [h_offer, H])
  tools/seallink_verifier.py:9900-9904  (final active-binding check: bad_hs -> CHAIN_FRAME_INVALID, fwd_hs -> INCOMPLETE)

Proposed minimal fix
  At 0x13 validation and at maturity, abort (aborted_b2_invalid) when b2_reg carries ANY
  owner-authored malformed SLNK frame or ANY owner-authored 0x15..0x1f frame at heights <= H
  (from its FIRSTUPDATE, not only from h_offer), i.e. exactly the conditions under which the
  promoted binding would be refused at H.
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

ID = "S3-H05"
CASE_ID = "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"
B1, B2 = "id/alice-v1", "id/alice-v2"
FWD = (b"\x6a\x05SLNK\x15\x20" + sl.sha256(b"audit-s3-h05:reserved")).hex()   # well-formed 0x15 (forward-only)
BAD = (b"\x6a\x05SLNK\x10\x21" + bytes(33)).hex()                             # 0x10 with a 33-byte payload: malformed


def with_frame(base: dict, idx: int | None, frame: str | None, **inputs) -> dict:
    c = copy.deepcopy(base)
    inp = c["inputs"]
    for k in ("expect_active_name", "expect_rebind_outcome"):
        inp.pop(k, None)
    if idx is not None:
        upd = inp["chain"]["names"][B2]["updates"][idx]
        upd["opreturn_hex"] = frame
        inp["chain"]["txs"][upd["txid"]]["outputs"]["1"] = {"script_pubkey_hex": frame, "value_sat": 0}
    inp.update(inputs)
    return c


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    inp0 = base["inputs"]
    assert inp0["origin_bundle"]["origin"]["payload"]["name_recovery"]["mode"] == "none"
    hs = [u["confirmed_height"] for u in inp0["chain"]["names"][B2]["updates"]]
    assert hs == [749400, 749500, 749744]   # FIRSTUPDATE, T_offer (consent at vout 2), Step 3 at maturity
    b1_id = sl.object_id(inp0["origin_bundle"]["name_binding"])
    ok = True

    def run(label: str, idx, frame, want, want_promoted: bool, **extra) -> None:
        nonlocal ok
        r = bss.execute_security_case(with_frame(base, idx, frame, **extra))
        promo = bss.execute_security_case(with_frame(base, idx, frame, assert_binding_id=b1_id))
        promoted = promo == ("REFUSE", "ORIGIN_BINDING_INVALID")
        print(f"{label}: verdict={r}  B_2 promoted={promoted}")
        ok &= r == want and promoted == want_promoted

    run("[control] no frame                               ", None, None, ("ADMIT_AUTONOMOUS", None), True,
        expect_active_name=B2)
    run("[control] 0x15 frame AT h_offer (d28-b2-forward-offer)", 1, FWD, ("ADMIT_AUTONOMOUS", None), False,
        expect_active_name=B1, expect_rebind_outcome="aborted_b2_invalid")
    run("[defect ] 0x15 frame on FIRSTUPDATE (pre-offer)  ", 0, FWD, ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"), True)
    run("[defect ] malformed frame at h_offer             ", 1, BAD, ("REFUSE", "CHAIN_FRAME_INVALID"), True)
    run("[defect ] malformed frame at maturity (Step 3)   ", 2, BAD, ("REFUSE", "CHAIN_FRAME_INVALID"), True)
    run("[defect ] malformed frame on FIRSTUPDATE         ", 0, BAD, ("REFUSE", "CHAIN_FRAME_INVALID"), True)

    if ok:
        print("Mode-`none` origin: the rebind promotes onto a b2_reg that is refused at every live evaluation; B_1 is superseded.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
