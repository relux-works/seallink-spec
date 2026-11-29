#!/usr/bin/env python3
"""WIRE-07: a lexically malformed numeric token masks a `null` elsewhere (WIRE_NUMBER instead of WIRE_VALUE).

SPEC-01 §7 Step 2 (spec/SPEC-01-wire-and-crypto.md:196): malformed ASCII numeric tokens
(`01`, `-01`, `+1`, `.5`, `-.5`, `1.`, `1e`, `1e+`, > 16 digits) "MUST map deterministically to
WIRE_NUMBER rather than WIRE_JSON (while still scanning the whole tree in Step 4b so any `null`
elsewhere takes precedence as WIRE_VALUE)".
Step 4b (line 200): `null` anywhere -> WIRE_VALUE "strictly BEFORE WIRE_NUMBER and WIRE_STRING".

`sl.jcs_validate` (tools/seallink_ref.py:451-464) delegates tokenisation to `json.loads`; for the
token forms json.loads cannot parse it catches JSONDecodeError and returns WIRE_NUMBER
immediately - the Step 4b whole-tree `null` scan never runs. Only the forms json.loads can parse
(floats, negative, > 2^53-1, > 16 digits) honour the WIRE_VALUE precedence.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_07_malformed_number_masks_null.py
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


def wire(raw: str) -> str:
    try:
        ok, res = V.verify_wire_bytes(raw.encode("utf-8"))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def main() -> int:
    card = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}
    card_raw = sl.jcs_encode(card).decode("utf-8")

    controls = [
        ("valid seallink-card/1", card_raw, "ADMIT"),
        ("spec example  tab + null", '{"a":"\\t","b":null}', "WIRE_VALUE"),
        ("float + null  (json-parsable bad number)", '{"a":1.5,"b":null}', "WIRE_VALUE"),
        ("20-digit int + null", '{"a":12345678901234567890,"b":null}', "WIRE_VALUE"),
        ("malformed token alone", '{"a":01}', "WIRE_NUMBER"),
        ("null alone", '{"b":null}', "WIRE_VALUE"),
    ]
    ctl_ok = True
    for label, raw, want in controls:
        got = wire(raw)
        ctl_ok = ctl_ok and got == want
        print(f"CONTROL  {label:42} {raw[:40]:40} -> {got} (want {want})")

    attacks = [
        '{"a":01,"b":null}',
        '{"a":null,"b":01}',
        '{"a":-01,"b":null}',
        '{"a":+1,"b":null}',
        '{"a":.5,"b":null}',
        '{"a":-.5,"b":null}',
        '{"a":1.,"b":null}',
        '{"a":1e,"b":null}',
        '{"a":1e+,"b":null}',
        # same defect pair inside an otherwise valid typed object ("seq":01 + "contact":null)
        card_raw.replace('"seq":1', '"seq":01').replace('"contact":"x@example.org"', '"contact":null'),
    ]
    hits = 0
    print()
    for raw in attacks:
        got = wire(raw)
        ok = got == "WIRE_NUMBER"
        hits += ok
        print(f"[{'VULN' if ok else ' ok '}] {raw[:60]:60} -> {got:12} spec: WIRE_VALUE (null takes precedence)")

    print()
    if not ctl_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if hits == len(attacks):
        print("RESULT: VULNERABLE - WIRE_NUMBER is emitted although the spec orders WIRE_VALUE first for these inputs")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
