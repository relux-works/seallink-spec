#!/usr/bin/env python3
"""PoC (domain: 0x14 head freshness): SPEC-05 §6.2 makes acceptance of a head whose vout 1 is
spent by a maturing 0x14 successor OPTIONAL ("MAY continue to be accepted"), but the conformance
vector d13-m4-maturing-0x14-successor-allows-prev-head-admit REQUIRES ADMIT. A clean-room verifier
taking the permitted stricter branch refuses CHAIN_FRAME_INVALID (TICKET_PROOF_INVALID in tickets)
for the same chain + documents -> verdict split between "conformant" implementations and a
prose<->vector contradiction (SL-ARCH-010)."""
from __future__ import annotations

import json
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402


def main() -> int:
    spec = open(os.path.join(REPO, "spec/SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    m = re.search(r"If `\(cp_txid, 1\)` is spent strictly by a live mempool or maturing .*? the previous confirmed head MAY continue to be accepted during the maturation window", spec)
    print(f"[spec] SPEC-05 §6.2 (line {spec[:m.start()].count(chr(10)) + 1 if m else -1}) optional acceptance ('MAY continue to be accepted'): {bool(m)}")
    vec = json.load(open(os.path.join(REPO, "vectors/security-conformance.json"), encoding="utf-8"))
    by_id = {c["id"]: c for c in vec["cases"]}
    ok = bool(m)
    for cid in ("d13-m4-maturing-0x14-successor-allows-prev-head-admit", "d13-m4-matured-0x14-successor-refuses-stale-head"):
        c = by_id[cid]
        got = bss.execute_security_case(c, require_jsonschema=False)
        print(f"[vector] {cid}: expected=({c['expected_verdict']}, {c['expected_refusal']}) reference={got}")
        ok &= got == (c["expected_verdict"], c["expected_refusal"])
    ok &= by_id["d13-m4-maturing-0x14-successor-allows-prev-head-admit"]["expected_verdict"] == "ADMIT"
    if ok:
        print("CONFIRMED: prose makes maturing-successor head acceptance a MAY while the normative vector mandates ADMIT; a verifier using the "
              "permitted refusal branch fails conformance and disagrees with the reference on the same inputs")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
