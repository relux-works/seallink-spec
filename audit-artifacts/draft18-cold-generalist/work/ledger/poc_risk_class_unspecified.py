#!/usr/bin/env python3
"""PoC L-07: chain-freshness risk class of the non-grant verification entry points is unspecified; the reference
silently uses Class 2 (5400 s) for credential / auth-challenge / artifact-ticket / verdict verification while SPEC-02
§4 says Class 1 (3600 s) is the "default if unstated" and no profile/vector assigns a class to those verbs.

We age the tip of shipped ADMIT vectors to tip_age = 4000 s (> 3600, <= 5400) and run the real reference.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))


def aged(case: dict, age: int) -> dict:
    c = copy.deepcopy(case)
    ch = c["inputs"]["chain"]
    ch["tip_header_time"] = ch["now"] - age
    ch["tip_first_sight"] = ch["now"] - age
    rb = ch.get("rebracket_tip")
    if isinstance(rb, dict):
        rb["header_time"] = rb.get("now", ch["now"]) - age
        rb["first_sight"] = rb.get("now", ch["now"]) - age
    return c


results = {}
for runner in ("credential", "auth_challenge", "notary_act", "release", "assent", "statement"):
    cases = [c for c in d["cases"] if c["runner"] == runner and c["expected_verdict"].startswith("ADMIT")
             and isinstance(c["inputs"].get("chain"), dict)]
    for c in cases:
        if bss.execute_security_case(copy.deepcopy(c))[0].startswith("ADMIT"):
            r = bss.execute_security_case(aged(c, 4000))
            results[runner] = (c["id"], r)
            break
for runner, (cid, r) in results.items():
    print(f"{runner:15s} {cid:60s} tip_age=4000s -> {r}")
src = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
print("SPEC-02 §4 says:", [ln.strip()[:120] for ln in src.splitlines() if "Class 1 (money" in ln][0])
ok = (results.get("credential", ("", ("",)))[1][0] == "ADMIT" and results.get("auth_challenge", ("", ("",)))[1][0] == "ADMIT"
      and results.get("notary_act", ("", ("", "")))[1] == ("REFUSE", "CHAIN_TIP_STALE"))
if ok:
    print("CONFIRMED: at tip_age 4000 s the reference admits credential/auth verification (Class 2) but refuses notary acts "
          "(Class 1); no normative text assigns these classes, prose default is Class 1")
    raise SystemExit(0)
print("NOT REPRODUCED")
raise SystemExit(1)
