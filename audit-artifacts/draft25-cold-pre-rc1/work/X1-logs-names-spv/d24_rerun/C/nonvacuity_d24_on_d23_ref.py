#!/usr/bin/env python3
"""Non-vacuity check: run every NEW draft.24 log/TEA/handover/fraud vector through the DRAFT.23 reference
(tools/schemas/registry materialized read-only via `git show 945e99c:<path>` into the scratch dir given as argv[1]).
A draft.24 vector that the unfixed draft.23 reference already reproduces does not discriminate its D24-FIX.
Usage (repo root): venv python -P -s <this> /tmp/.../d23tree [/tmp/.../log_cases.json]"""
from __future__ import annotations

import copy
import json
import os
import sys

d23 = os.path.abspath(sys.argv[1])
cases_path = sys.argv[2] if len(sys.argv) > 2 else "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/log_cases.json"
cases = [c for c in json.load(open(cases_path)) if c["id"].startswith("d24-")]
os.environ["SEALLINK_ROOT"] = d23
sys.path.insert(0, os.path.join(d23, "tools"))
os.chdir(d23)
import build_security_suite as bss  # noqa: E402  (draft.23 copy)
import build_refusal_matrix  # noqa: F401,E402
import speclint  # noqa: F401,E402

assert os.path.dirname(bss.__file__) == os.path.join(d23, "tools"), bss.__file__
NEW_TEA = ("checkpoints_root", "log_root_height")


def strip_new(o):
    """Remove draft.24-only fields (TEA.checkpoints_root/log_root_height, log-head log_root_height) so the draft.23
    schemas do not reject the input for a reason unrelated to the D24 semantic fix under test."""
    if isinstance(o, dict):
        if {"checkpoint_txid", "root_log_id", "seq", "terminal"} <= set(o) and "issuer_name" in o:
            for k in NEW_TEA:
                o.pop(k, None)
        if "max_seq" in o and "checkpoint_state_id" in o:
            o.pop("log_root_height", None)
        for v in o.values():
            strip_new(v)
    elif isinstance(o, list):
        for v in o:
            strip_new(v)
    return o


n_same = n_same_s = 0
for c in cases:
    exp = (c["expected_verdict"], c["expected_refusal"])
    outs = []
    for mode in ("as-is", "stripped"):
        cc = copy.deepcopy(c)
        if mode == "stripped":
            strip_new(cc["inputs"])
        try:
            got = bss.execute_security_case(cc)
        except Exception as e:  # noqa: BLE001
            got = ("EXCEPTION", type(e).__name__)
        outs.append(got)
    same, same_s = outs[0] == exp, outs[1] == exp
    n_same += same
    n_same_s += same_s
    print(f"{'SAME' if same else 'DIFF'}/{'SAME' if same_s else 'DIFF'} {c['id']:66s} d24-expected={exp} d23-ref={outs[0]} d23-ref(stripped)={outs[1]}")
print(f"draft.24 log vectors: {len(cases)}; reproduced by the draft.23 reference as-is: {n_same}; with draft.24-only fields stripped: {n_same_s}")
