#!/usr/bin/env python3
"""S3-H12: a registrar-injected `link.origin` on b2_reg's registrar-funded FIRSTUPDATE -- the reference
treats it as inert and promotes, the literal B_2 invariant says abort; no vector decides.

Class: II (normative texts disagree; clean-room divergence on the active binding)
Severity: MEDIUM (a third party -- the registrar who sponsored b2_reg's FIRSTUPDATE -- makes two
          conforming implementations disagree on which registration is the origin's active binding;
          if the subject later releases B_1, a "literal" verifier still treats B_1's new owner as the
          origin's binding holder)

Claim
-----
SPEC-04:240: B_2 "MUST remain ... free of any `link.origin` across `[h_firstupdate, h_13 + D)`";
SPEC-04:250: the candidate "wrote **no `link.origin` at all** across `[h_firstupdate, h_13 + delay_blocks)`".
SPEC-04:64 / SPEC-02:156: a registrar-funded FIRSTUPDATE's bogus `link.origin` "takes **zero** effect".
The reference skips values of non-owner-authored updates in the B_2 invariant
(tools/seallink_verifier.py:7361-7363), so a registrar-funded FIRSTUPDATE carrying an alien
`link.origin` does not stop the rebind.
PoC (base: pinned vector d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit; b2_reg =
id/alice-v2, FIRSTUPDATE at 749400 rewritten):
  [defect ] registrar-funded FIRSTUPDATE with link.origin = alien id   -> rebind promoted, active id/alice-v2
            (a literal SPEC-04:240/250 implementation aborts or treats the 0x13 as inert -> active id/alice-v1)
  [control] self-funded FIRSTUPDATE with the same alien link.origin    -> 0x13 `rejected`, active id/alice-v1
  [control] registrar-funded FIRSTUPDATE without link.origin           -> rebind promoted
Auditor note (needs a code mutation, so not executed here): making non-owner-authored link.origin
values abort the candidate changed zero verdicts over all 258 corpus cases that carry 0x13 frames.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:240, :250 (no link.origin at all on b2_reg)
  spec/SPEC-04-origin-and-guardianship.md:64, spec/SPEC-02-ledger-and-names.md:156 (registrar values inert)
Code anchors
  tools/seallink_verifier.py:7350-7363  (_check_b2_onchain_invariant: `if not cls_u["owner_authored"]: continue`)
  tools/seallink_verifier.py:4295-4310  (updates[0] owner-authored only when firstupdate_self_funded is True)

Proposed minimal fix
  Amend SPEC-04:240/:250 to "no owner-authored `link.origin`" (matching SPEC-02:156) and pin the
  registrar-funded case above as `promoted`.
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

ID = "S3-H12"
CASE_ID = "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit"
B1, B2 = "id/alice-v1", "id/alice-v2"


def jcs_bytes(obj) -> bytes:
    b = sl.jcs_encode(obj)
    return b if isinstance(b, bytes) else b.encode()


def build(base: dict, registrar_funded: bool, origin_value: str | None, **expect) -> dict:
    c = copy.deepcopy(base)
    inp = c["inputs"]
    ch = inp["chain"]
    fu = ch["names"][B2]["updates"][0]
    assert fu["op"] == "NAME_FIRSTUPDATE" and fu["confirmed_height"] == 749400
    parsed = sl.parse_name_output_raw(bytes.fromhex(fu["output_script_hex"]))
    value = {"link": {"origin": origin_value}} if origin_value else {}
    script = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(parsed["trailing_script_pubkey"]),
                                   name=B2.encode(), rand=bytes(20), value=jcs_bytes(value)).hex()
    fu["output_script_hex"] = script
    ch["txs"][fu["txid"]]["outputs"][str(fu["vout"])]["script_pubkey_hex"] = script
    nxt = ch["names"][B2]["updates"][1]
    for i in ch["txs"][nxt["txid"]]["inputs"]:
        if i["prev_txid"] == fu["txid"]:
            i["prevout_script_pubkey_hex"] = script
    if registrar_funded:
        fu["firstupdate_self_funded"] = False
        fu.pop("prev_input", None)
    for k in ("expect_active_name", "expect_rebind_outcome"):
        inp.pop(k, None)
    inp.update(expect)
    return c


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    alien = sl.sha256(b"audit-s3-h12:alien-origin").hex()
    ok = True

    r = bss.execute_security_case(build(base, True, alien, expect_active_name=B2, expect_rebind_outcome="promoted"))
    print(f"[defect ] registrar-funded FIRSTUPDATE with alien link.origin: {r}  -> promoted to {B2}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    r = bss.execute_security_case(build(base, False, alien, expect_active_name=B1, expect_rebind_outcome="rejected"))
    print(f"[control] self-funded FIRSTUPDATE with the same alien link.origin: {r}  -> 0x13 rejected, {B1} kept")
    ok &= r == ("ADMIT_AUTONOMOUS", None)
    r = bss.execute_security_case(build(base, True, None, expect_active_name=B2, expect_rebind_outcome="promoted"))
    print(f"[control] registrar-funded FIRSTUPDATE without link.origin: {r}  -> promoted to {B2}")
    ok &= r == ("ADMIT_AUTONOMOUS", None)

    if ok:
        print("The literal 'no link.origin at all' invariant (SPEC-04:240/250) is violated on chain, yet the reference promotes.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
