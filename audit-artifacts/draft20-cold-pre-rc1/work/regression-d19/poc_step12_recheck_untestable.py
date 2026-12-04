#!/usr/bin/env python3
"""GRANTS-12 PoC (mechanical): SPEC-06 §4 Step 12 / SPEC-02 §4 item 5 require the pre-effect recheck to
RE-READ every relevant name output and every active seal (mempool included) and name SEAL_SPENT and
NAME_ROLE_CHANGED among the refusals it can emit.  In the reference, Step 12 consists of
`check_rebracket()` (tip + clock only) and the [iat, exp) re-test; no seal / name / role evaluation is
performed after Step 10, and the published ChainView ABI gives the recheck no data to do so
(`rebracket_tip` = {hash, height, now, header_time, first_sight}).  Hence no vector can distinguish an
executor that re-reads seals immediately before reserving from one that does not (TOCTOU between
Step 10c and the reservation), and the conformance floor is silent about a MUST that guards revocation.

Normative citations
-------------------
* spec/SPEC-02-ledger-and-names.md:182-187      pre_effect_recheck "re-verifies ... all relevant name outputs (including mempool OP_NAME_UPDATE), and all active seals (including mempool spends)"
* spec/SPEC-06-grants-and-delegation.md:170     Step 12 refusal list "... INVOKE_TIME_INVALID, GRANT_WINDOW_CLOSED ..., SEAL_SPENT, NAME_ROLE_CHANGED"
* conformance/schemas/chainview.schema.json     ChainViewSnapshot.rebracket_tip (additionalProperties: false)
* tools/seallink_verifier.py:12548-12554        Step 12 = check_rebracket + INVOKE_TIME_INVALID
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()


def main() -> int:
    spec06 = open(os.path.join(REPO, "spec", "SPEC-06-grants-and-delegation.md"), encoding="utf-8").read().split("\n")
    step12 = next((i + 1, ln) for i, ln in enumerate(spec06) if ln.startswith("12. **Pre-effect recheck"))
    prose_codes = [c for c in ("SEAL_SPENT", "NAME_ROLE_CHANGED", "GRANT_WINDOW_CLOSED", "INVOKE_TIME_INVALID") if c in step12[1]]
    print(f"SPEC-06 line {step12[0]} (Step 12) names these recheck refusals: {prose_codes}")

    src = open(os.path.join(REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    a = src.index("# Step 12: Pre-effect recheck")
    b = src.index("def _match_capability_where")
    seg = src[a:b]
    calls = {n: len(re.findall(r"\b" + re.escape(n) + r"\(", seg)) for n in
             ("check_rebracket", "evaluate_seal", "evaluate_single_use_seal", "resolve_name", "resolve_role_policy", "_verify_backing_grant_chain")}
    emitted = sorted(set(re.findall(r'VerifierResult\("REFUSE", "([A-Z_]+)"\)', seg)))
    print(f"reference admit_and_reserve, from '# Step 12' to the end of the function: calls = {calls}")
    print(f"  refusal codes it can emit as literals there: {emitted}")

    cv = json.load(open(os.path.join(REPO, "conformance", "schemas", "chainview.schema.json")))
    rb = cv["$defs"]["ChainViewSnapshot"]["properties"]["rebracket_tip"]
    print(f"ChainView ABI rebracket_tip: properties={sorted(rb['properties'])} additionalProperties={rb.get('additionalProperties')}")

    ok = (
        {"SEAL_SPENT", "NAME_ROLE_CHANGED"} <= set(prose_codes)
        and calls["check_rebracket"] == 1
        and all(v == 0 for k, v in calls.items() if k != "check_rebracket")
        and "SEAL_SPENT" not in emitted and "NAME_ROLE_CHANGED" not in emitted
        and rb.get("additionalProperties") is False
        and not ({"txs", "names", "mempool", "seals"} & set(rb["properties"]))
    )
    if ok:
        print("CONFIRMED: Step 12's seal / name re-verification is neither implemented by the reference nor expressible in the ChainView ABI, so no vector can require it")
        return 0
    print("NOT REPRODUCED: " + repr((prose_codes, calls, emitted, sorted(rb["properties"]))))
    return 1


if __name__ == "__main__":
    sys.exit(main())
