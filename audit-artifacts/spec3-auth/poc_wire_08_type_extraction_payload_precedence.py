#!/usr/bin/env python3
"""WIRE-08: Step 6 `type` extraction - wrong refusal code and two different precedence rules in one pipeline.

SL-WIRE-010 (spec/SPEC-01-wire-and-crypto.md:46): "Unknown, missing, or unregistered `type` values
MUST refuse immediately (WIRE_TYPE)"; §3: the identifier lives in `type` "top-level for unsigned
pinned objects, or `payload.type` for signed envelopes". §7: Step 6 (WIRE_TYPE) precedes Step 8
(WIRE_MEMBER); Step 4d applies the LF allowlist "keyed by root `type` / `payload.type`".

tools/seallink_verifier.py:1384-1395 (`verify_wire_bytes`):
    if "payload" in obj:
        if not isinstance(obj["payload"], dict): return False, "WIRE_MEMBER"   # (a) Step-8 code at Step 6
        obj_type = obj["payload"].get("type")                                   # (b) payload wins over top-level type
tools/seallink_ref.py:191-200 (`_extract_root_type`, used for the Step 4d LF allowlist):
    t = obj.get("type");  if isinstance(t, str): return t                       # (c) top-level type wins

(a) a document with NO type at all is refused WIRE_MEMBER instead of WIRE_TYPE;
(b) an otherwise valid unsigned object (registered top-level `type`) with one unknown member that
    happens to be named `payload` is refused WIRE_TYPE instead of WIRE_MEMBER;
(c) Step 4d and Step 6 pick DIFFERENT types for the same bytes.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_08_type_extraction_payload_precedence.py
Exit status 0 iff the defect reproduces.
"""
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

V = sv.Tier1Verifier()


def wire_raw(raw: str) -> str:
    try:
        ok, res = V.verify_wire_bytes(raw.encode("utf-8"))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def wire(obj) -> str:
    return wire_raw(sl.jcs_encode(obj).decode("utf-8"))


def main() -> int:
    card = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}

    controls = [
        ("valid card", wire(card), "ADMIT"),
        ("{} (no type)", wire_raw("{}"), "WIRE_TYPE"),
        ('{"payload":{}} (no type)', wire_raw('{"payload":{}}'), "WIRE_TYPE"),
        ('{"type":"seallink-nope/1"}', wire_raw('{"type":"seallink-nope/1"}'), "WIRE_TYPE"),
        ("card + unknown member 'zz'", wire(dict(card, zz={})), "WIRE_MEMBER"),
        ("card with LF in role (allow-listed path)", wire(dict(card, role="a\nb")), "ADMIT"),
    ]
    ctl_ok = True
    for label, got, want in controls:
        ctl_ok = ctl_ok and got == want
        print(f"CONTROL  {label:44} -> {got} (want {want})")

    print()
    a = [('{"payload":1}', wire_raw('{"payload":1}')),
         ('{"payload":[]}', wire_raw('{"payload":[]}')),
         ('{"payload":"seallink-grant/1"}', wire_raw('{"payload":"seallink-grant/1"}')),
         ('{"payload":true}', wire_raw('{"payload":true}'))]
    hit_a = True
    for raw, got in a:
        hit_a = hit_a and got == "WIRE_MEMBER"
        print(f"[{'VULN' if got == 'WIRE_MEMBER' else ' ok '}] (a) {raw:34} -> {got:11} spec: WIRE_TYPE (no `type` anywhere; Step 6 < Step 8)")

    b = wire(dict(card, payload={}))
    hit_b = b == "WIRE_TYPE"
    print(f"[{'VULN' if hit_b else ' ok '}] (b) valid card + unknown member 'payload': {{}}   -> {b:11} spec: WIRE_MEMBER "
          "(type = seallink-card/1 is registered; control with member 'zz' -> WIRE_MEMBER)")

    doc_c = dict(card, role="a\nb", payload={"type": "seallink-invocation/1"})
    t_step4 = sl._extract_root_type(doc_c)
    t_step6 = doc_c["payload"].get("type")
    c = wire(doc_c)
    hit_c = t_step4 != t_step6
    print(f"[{'VULN' if hit_c else ' ok '}] (c) one document: Step 4d LF-allowlist type = {t_step4!r}, Step 6/8 schema type = {t_step6!r} -> {c}")
    print("        with the Step 6 rule applied consistently the LF in `role` is NOT allow-listed -> WIRE_STRING (Step 4d) would be first")

    print()
    if not ctl_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if hit_a and hit_b and hit_c:
        print("RESULT: VULNERABLE - Step 6 emits WIRE_MEMBER / WIRE_TYPE contrary to SL-WIRE-010 ordering and disagrees with Step 4d's type rule")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
