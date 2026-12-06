#!/usr/bin/env python3
"""PoC B-10: residual coverage / contract-surface gaps (prior B-03, B-08, B-10).
(1) policy-apply check (3b) object_id(paired_statement.payload) == arguments.statement_id has no discriminating negative;
(2) ExecutorCfg.trusted_epoch_anchor (D23-FIX-11) is exercised by exactly 1 row, an ADMIT, which an implementation that
    ignores the member also passes;
(3) no trace chain_patch contains a nested null (RFC 7396 deletion rule untested);
(4) never-used members: LogCtx, JournalSeed, ExecutorCfg, Bundle (from b_def_usage.json);
(5) step-definition schemas carry 0 member descriptions; `expect_*_delta` semantics are named but not defined.
Run from repo root with the venv python (after b_def_usage.py). Exit 0 = CONFIRMED.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def has_null(o):
    if isinstance(o, dict):
        return any(v is None or has_null(v) for v in o.values())
    if isinstance(o, list):
        return any(has_null(v) for v in o)
    return False


def main():
    sec = B.load(B.SEC)["cases"]
    rc = B.load(B.RC_SCHEMA)
    u = json.load(open(os.path.join(HERE, "b_def_usage.json"), encoding="utf-8"))
    pa = []
    for c in sec:
        inp = c["inputs"]
        cmd = (inp.get("command") or {}).get("payload", {})
        if cmd.get("command") != "policy-apply" and "policy-apply" not in json.dumps(cmd)[:400]:
            continue
        ps = (inp.get("paired_statement") or {}).get("payload")
        if not ps:
            continue
        args = cmd.get("arguments", {})
        pa.append((c["id"], c["expected_verdict"], c["expected_refusal"], B.object_id(ps) == args.get("statement_id"),
                   ps.get("statement_kind"), ps.get("body_sha256") == args.get("config_sha256")))
    only3b = [r for r in pa if not r[3] and r[4] == "config-section" and r[5]]
    print("(1) policy-apply rows with paired_statement: %d; rows whose ONLY defect is statement_id != object_id(payload): %d" % (len(pa), len(only3b)))
    tea = [(c["id"], c["expected_verdict"]) for c in sec if "trusted_epoch_anchor" in json.dumps((c["inputs"].get("executor_cfg") or {}))[:100000]
           and isinstance(c["inputs"].get("executor_cfg"), dict) and "trusted_epoch_anchor" in c["inputs"]["executor_cfg"]]
    print("(2) rows with executor_cfg.trusted_epoch_anchor: %s" % tea)
    nul = 0
    for t in B.TRACES:
        d = B.load(t)
        for st in d.get("steps", []) or []:
            if isinstance(st, dict) and has_null(st.get("chain_patch")):
                nul += 1
        if has_null(d.get("confirm_use_tx_patch")):
            nul += 1
    print("(3) chain patches with a nested null: %d" % nul)
    unused = {}
    for k in ("LogCtx", "JournalSeed", "ExecutorCfg", "Bundle"):
        S = set(rc["$defs"][k]["properties"])
        used = set(u.get("runner-contract.schema.json#" + k, {}).get("keys", {}))
        unused[k] = (len(S - used), len(S), sorted(S - used))
    print("(4) never-used members: %s" % {k: "%d/%d %s" % (v[0], v[1], v[2]) for k, v in unused.items()})
    desc = {d: (len(rc["$defs"][d]["properties"]), sum(1 for v in rc["$defs"][d]["properties"].values() if isinstance(v, dict) and "description" in v))
            for d in ("MultiStepJournalStep", "SessionLifecycleStep", "RestartStep", "SiblingRowStep", "ExtraCommitSpec")}
    print("(5) step defs (members, described): %s" % desc)
    if not only3b and len(tea) == 1 and tea[0][1] == "ADMIT" and nul == 0:
        print("RESULT: CONFIRMED (3b) unvectored; executor TEA only in 1 ADMIT row; RFC 7396 nested-null untested; %d/%d step members undescribed"
              % (sum(v[0] - v[1] for v in desc.values()), sum(v[0] for v in desc.values())))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
