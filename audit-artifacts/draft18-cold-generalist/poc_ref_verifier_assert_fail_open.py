#!/usr/bin/env python3
"""PoC: the Reference Verifier Core's Step-8 closed-schema gate fails OPEN under `python -O`.

tools/seallink_verifier.py:147-151 (validate_against_schema):
    store = _init_schema_store()
    if not store["available"]:
        assert not require_jsonschema, "jsonschema package is required ..."
        return None            # <- "no schema error"
`assert` statements are removed by `python -O`, and Tier1Verifier.__init__ never re-checks availability
(tools/seallink_verifier.py:1531-1600).  So on a host where the `jsonschema` package is missing, running the
reference verifier optimised silently disables SPEC-01 §7 Step 8 (uniform WIRE_MEMBER for unknown members),
contradicting CONFORMANCE.md §2.2 "Fail-Closed Unknown Handling" even though require_jsonschema=True.

The PoC replays every published `raw_wire` vector whose expected refusal is WIRE_MEMBER, twice, in child
interpreters with `jsonschema` made unimportable: once normally (assert active) and once with -O.

Usage: python3 poc_ref_verifier_assert_fail_open.py --repo <checkout of 4522c4b>
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

CHILD = r"""
import sys, json
sys.modules['jsonschema'] = None          # simulate a host without the jsonschema package
sys.path.insert(0, sys.argv[1] + '/tools')
import build_security_suite as bss
doc = json.load(open(sys.argv[1] + '/vectors/security-conformance.json'))
cases = [c for c in doc['cases'] if c['runner'] == 'raw_wire' and c.get('expected_refusal') == 'WIRE_MEMBER']
out = {}
for c in cases:
    try:
        out[c['id']] = list(bss.execute_security_case(c, require_jsonschema=True))
    except AssertionError as e:
        out[c['id']] = ['EXCEPTION', 'AssertionError: ' + str(e)[:60]]
    except Exception as e:
        out[c['id']] = ['EXCEPTION', type(e).__name__]
print(json.dumps(out))
"""


def run(repo: str, optimise: bool) -> dict:
    cmd = [sys.executable] + (["-O"] if optimise else []) + ["-c", CHILD, repo]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        raise SystemExit(p.stderr[-2000:])
    return json.loads(p.stdout.strip().splitlines()[-1])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
    repo = ap.parse_args().repo
    normal = run(repo, optimise=False)
    opt = run(repo, optimise=True)
    n = len(opt)
    admitted = sorted(cid for cid, (v, _c) in opt.items() if v.startswith("ADMIT"))
    print(f"published raw_wire WIRE_MEMBER vectors: {n}")
    print(f"without -O (assert active), jsonschema missing: {sorted({tuple(v) for v in normal.values()})}")
    print(f"with    -O (assert stripped), jsonschema missing: ADMIT for {len(admitted)}/{n}; e.g. {admitted[:5]}")
    print("RESULT: " + (f"CONFIRMED {len(admitted)}/{n} unknown-member objects that MUST refuse WIRE_MEMBER are admitted "
                        "by the reference verifier under python -O when jsonschema is absent (fail-open)" if admitted else "NOT CONFIRMED"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
