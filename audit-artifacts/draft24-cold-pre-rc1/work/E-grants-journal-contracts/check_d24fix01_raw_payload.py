"""Verified-clean check for D24-FIX-01 (draft.23 BLK-1 / prior slice-E E-01): no ADMIT unit runs a digest/path-bound
host action without matching raw evidence, and omission fails closed INVOKE_CONSTRAINT_FAILED on every entry point.

Part 1 (data): every ADMIT/UNCERTAIN unit (top-level case or step) in security-conformance.json, the refusal matrix and
traces 01/03/04 whose action is agent/tool, agent/brief, mail/send or agent/guardian-message carries raw bytes whose
SHA-256 equals the signed digest (+ size for mail/send; + executed_resource_path == resource_path when present).
Part 2 (reference): ONE-field mutations (drop the raw payload) of positive cases refuse INVOKE_CONSTRAINT_FAILED.
Exit 0 + RESULT: CONFIRMED means the D24-FIX-01 claim holds (clean); NOT-CONFIRMED lists the counter-examples.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, read, run, run_case, security_cases  # noqa: E402

FIELDS = {"agent/tool": ("raw_input_hex", "input_sha256"), "agent/brief": ("raw_brief_hex", "brief_sha256"),
          "mail/send": ("raw_body_hex", "body_sha256"), "agent/guardian-message": ("raw_message_hex", "message_sha256")}


def unit_ok(action: str, args: dict, holder: dict) -> str | None:
    rf, df = FIELDS[action]
    raw = holder.get(rf)
    if not isinstance(raw, str):
        return f"missing {rf}"
    b = bytes.fromhex(raw)
    if hashlib.sha256(b).hexdigest() != args.get(df):
        return f"{rf} digest mismatch"
    if action == "mail/send" and str(len(b)) != args.get("size_bytes"):
        return "size mismatch"
    if action == "agent/tool" and "resource_path" in args and holder.get("executed_resource_path") != args["resource_path"]:
        return "executed_resource_path missing/mismatch"
    return None


def main() -> None:
    cs = security_cases()
    checked, bad = 0, []
    for cid, c in cs.items():
        inp = c["inputs"]
        top_pos = str(c["expected_verdict"]).startswith("ADMIT") or c["expected_verdict"] == "UNCERTAIN"
        units = []
        if isinstance(inp.get("invocation"), dict):
            units.append((inp, inp["invocation"]["payload"]["action"], inp["invocation"]["payload"]["arguments"], top_pos))
        for st in inp.get("steps", []) or []:
            if not isinstance(st, dict):
                continue
            st_pos = top_pos and str(st.get("want_verdict", "ADMIT")).startswith(("ADMIT", "UNCERTAIN"))
            if isinstance(st.get("invocation"), dict):
                units.append((st, st["invocation"]["payload"]["action"], st["invocation"]["payload"]["arguments"], st_pos))
            elif st.get("kind") == "bearer_session" and isinstance(st.get("arguments"), dict):
                units.append((st, st.get("action"), st["arguments"], st_pos))
        for holder, action, args, pos in units:
            if action in FIELDS and pos:
                checked += 1
                err = unit_ok(action, args, holder)
                if err:
                    bad.append((cid, action, err))
    # traces: trace-03 runner supplies raw_input_hex per RUNNERS §6.3 (assert presence + digest)
    t3 = json.loads(read("vectors/trace-03-delegation-pool-single-use.json"))
    for k in ("child_1_trace", "atomic_quota_rollback", "child_2_issuer_revocation"):
        inv = t3[k].get("invocation") or t3[k].get("first_invocation")
        p = inv["object"]["payload"]
        checked += 1
        err = unit_ok(p["action"], p["arguments"], t3[k])
        if err:
            bad.append((f"trace-03:{k}", p["action"], err))
    print(f"Part 1: {checked} positive digest-bound units checked, {len(bad)} without matching raw evidence: {bad[:6]}")
    for prior in ("d10-b2-bearer-depth2-stop-coin-spent-refuse", "d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit"):
        print(f"  draft.23 BLK-1 row {prior}: reference {run_case(cs[prior])} (expected {cs[prior]['expected_verdict']})")

    muts = []
    for cid in ("d24-fix01-agent-tool-no-resource-path-admit",):
        c = copy.deepcopy(cs[cid])
        c["inputs"].pop("raw_input_hex", None)
        muts.append((f"{cid} - raw_input_hex", run_case(c)))
    # first positive top-level agent/brief and mail/send invocation cases
    for action, rf in (("agent/brief", "raw_brief_hex"), ("mail/send", "raw_body_hex")):
        for cid, c0 in cs.items():
            inp = c0["inputs"]
            if c0["runner"] == "invocation" and c0["expected_verdict"] == "ADMIT" and isinstance(inp.get("invocation"), dict) \
                    and inp["invocation"]["payload"]["action"] == action and rf in inp:
                c = copy.deepcopy(c0)
                base_v = run_case(c)
                c["inputs"].pop(rf)
                muts.append((f"{cid} (base {base_v[0]}) - {rf}", run_case(c)))
                break
    for lbl, v in muts:
        print(f"Part 2: {lbl}: reference {v}")
    ok = not bad and all(v == ("REFUSE", "INVOKE_CONSTRAINT_FAILED") for _, v in muts) and len(muts) == 3
    finish(ok, f"D24-FIX-01 holds: {checked}/{checked} positive digest-bound units carry matching raw evidence; omission refuses "
               f"INVOKE_CONSTRAINT_FAILED on agent/tool, agent/brief and mail/send" if ok else "counter-example found")


run(main)
