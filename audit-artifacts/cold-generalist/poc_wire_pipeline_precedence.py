#!/usr/bin/env python3
"""PoC: SPEC-01 §7 "exact library-independent order ... first failure" — five double-defect / classification cases
where the reference returns a different first refusal code than the prose pipeline.

(a) `null` + malformed ASCII numeric token.
    Prose spec/SPEC-01-wire-and-crypto.md:196 (Step 2): malformed tokens (`01`, `+1`, `1.` ...) map to WIRE_NUMBER
      "(while still scanning the whole tree in Step 4b so any `null` elsewhere takes precedence as `WIRE_VALUE`)";
      :200 (Step 4b) null is "strictly BEFORE `WIRE_NUMBER`".
    Code  tools/seallink_ref.py:461-464: json.loads raises -> returns WIRE_NUMBER immediately, tree never scanned.
(b) `payload` present but not an object.
    Prose :46 "Unknown, missing, or unregistered `type` values MUST refuse immediately (`WIRE_TYPE`)"; Step 6 precedes Step 8.
    Code  tools/seallink_verifier.py:1384-1386 returns WIRE_MEMBER before any type lookup.
(c) Root type used for the LF allowlist (Step 4d) vs root type used for Step 6.
    Prose :202 "keyed by root `type` / `payload.type`" (no precedence given).
    Code  tools/seallink_ref.py:191-200 prefers top-level `type`; tools/seallink_verifier.py:1384-1389 prefers `payload.type`
      -> the reference uses two different type-resolution rules inside one pipeline run.
(d) Which malformed numeric tokens are WIRE_NUMBER vs WIRE_JSON is decided by CPython json error offsets
    (tools/seallink_ref.py:367-397), e.g. `1.` -> WIRE_NUMBER but `1.e5` / `1.5.5` / `--1` -> WIRE_JSON.
(e) Guardian quorum bounds: schemas/common.schema.json:693-707 ("Step 9b enforces ... (WIRE_INTEGER)") and
    registry/refusal-codes.json:11 ("... guardian quorum/slot bounds ...") place them in the WIRE_INTEGER pass, which
    spec/SPEC-01-wire-and-crypto.md:216-217 orders FIRST in Step 9b (while :223 says guardian consistency lives in
    domain verifiers). Code tools/seallink_verifier.py:1653-1656 emits that WIRE_INTEGER only AFTER the WIRE_SIGNATURE pass.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    v = sv.Tier1Verifier()

    def raw(s: str) -> str:
        ok, res = v.verify_wire_bytes(s.encode("utf-8"))
        return "OK" if ok else res

    ok_all = True
    print("(a) null vs malformed numeric token      prose: WIRE_VALUE (spec/SPEC-01-wire-and-crypto.md:196,200)")
    a_rows = [
        ('{"a":null,"b":-1}', "WIRE_VALUE", "control (negative integer: reference scans whole tree)"),
        ('{"a":null,"b":12345678901234567}', "WIRE_VALUE", "control (>16 digits)"),
        ('{"a":null,"b":01}', "WIRE_VALUE", "leading zero"),
        ('{"a":null,"b":+1}', "WIRE_VALUE", "explicit plus"),
        ('{"a":null,"b":1.}', "WIRE_VALUE", "trailing dot"),
        ('{"b":1e,"z":null}', "WIRE_VALUE", "bare exponent, null after"),
    ]
    a_hits = 0
    for s, want, note in a_rows:
        got = raw(s)
        mark = "" if got == want else "   <-- contradiction"
        if note.startswith("control"):
            ok_all &= got == want
        elif got == "WIRE_NUMBER":
            a_hits += 1
        print(f"    {s:38s} prose={want:11s} reference={got:11s} [{note}]{mark}")
    ok_all &= a_hits == 4

    print("(b) non-object `payload`                 prose: WIRE_TYPE (spec/SPEC-01-wire-and-crypto.md:46, Step 6 before Step 8)")
    b_rows = [('{"a":1}', "WIRE_TYPE", True), ('{"payload":"x"}', "WIRE_TYPE", False), ('{"payload":[]}', "WIRE_TYPE", False)]
    for s, want, control in b_rows:
        got = raw(s)
        if control:
            ok_all &= got == want
        else:
            ok_all &= got == "WIRE_MEMBER"
        print(f"    {s:38s} prose={want:11s} reference={got:11s}{'' if got == want else '   <-- contradiction'}")

    print("(c) LF allowlist root type (Step 4d) vs Step 6 type      reference uses two different rules")
    c1 = raw('{"payload":{"terms_text":"a\\nb","type":"seallink-grant/1"}}')
    c2 = raw('{"payload":{"terms_text":"a\\nb","type":"seallink-grant/1"},"type":"seallink-card/1"}')
    c3 = raw('{"payload":{"type":"seallink-grant/1"},"role":"a\\nb"}')
    c4 = raw('{"payload":{"type":"seallink-grant/1"},"role":"a\\nb","type":"seallink-card/1"}')
    print(f"    grant payload.terms_text LF, no top-level type              -> {c1}  (LF allowed, later schema error)")
    print(f"    same + top-level type=seallink-card/1                       -> {c2}  (Step 4d keyed by TOP-LEVEL type)")
    print(f"    payload.type=grant, top-level role LF, no top-level type    -> {c3}")
    print(f"    same + top-level type=seallink-card/1                       -> {c4}  (LF allowed via card; Step 6 then keys by PAYLOAD type)")
    print("    an implementation using ONE rule (payload.type when payload is present, as Step 6 does) returns WIRE_MEMBER / WIRE_STRING for rows 2 / 4")
    ok_all &= (c1, c2, c3, c4) == ("WIRE_MEMBER", "WIRE_STRING", "WIRE_STRING", "WIRE_MEMBER")

    print("(d) malformed numeric token class        prose :196 'Malformed ASCII numeric tokens ... MUST map deterministically to WIRE_NUMBER'")
    d_rows = ['{"a":1.}', '{"a":.5}', '{"a":1e}', '{"a":1.e5}', '{"a":1.5.5}', '{"a":--1}', '{"a":1ee5}', '{"a":-}']
    d_res = {s: raw(s) for s in d_rows}
    for s in d_rows:
        print(f"    {s:38s} reference={d_res[s]}")
    ok_all &= d_res['{"a":1.}'] == "WIRE_NUMBER" and d_res['{"a":1.e5}'] == "WIRE_JSON" and d_res['{"a":1.5.5}'] == "WIRE_JSON"

    print("(e) guardian quorum num > den + invalid signature         schema/registry: Step 9b WIRE_INTEGER pass (ordered first)")
    of = copy.deepcopy(rm._base_origin_fixture())
    p = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
    p["guardian_policy"]["quorums"]["routine_read"] = {"den": 2, "min": 1, "num": 3}
    signed = sl.sign_envelope(p, [of["_keys"]["reg_cred"]["sk"]])
    ok1, e1 = v._verify_object_wire(signed, expected_type="seallink-origin/1")
    broken = copy.deepcopy(signed)
    broken["signatures"]["sigs"][0]["sig"] = "00" * 64
    ok2, e2 = v._verify_object_wire(broken, expected_type="seallink-origin/1")
    fx = copy.deepcopy(rm._base_invocation_fixture())
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["not_after_height"] = gp["not_before_height"]
    g = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    g["signatures"]["sigs"][0]["sig"] = "00" * 64
    ok3, e3 = v._verify_object_wire(g, expected_type="seallink-grant/1")
    print(f"    origin, num>den, valid signature                    -> {e1 if not ok1 else 'OK'}")
    print(f"    origin, num>den, invalid signature                  -> {e2 if not ok2 else 'OK'}   Step 9b order (WIRE_INTEGER first): WIRE_INTEGER")
    print(f"    control: grant inverted window + invalid signature  -> {e3 if not ok3 else 'OK'}")
    ok_all &= (e1, e2, e3) == ("WIRE_INTEGER", "WIRE_SIGNATURE", "WIRE_INTEGER")

    print()
    print("RESULT: CONFIRMED" if ok_all else "RESULT: NOT REPRODUCED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
