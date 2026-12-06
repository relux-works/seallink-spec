#!/usr/bin/env python3
"""Schema-guided usage census: for every `$defs` entry (any of the 17 schemas) that some vector `inputs`
location is validated against, collect the member keys actually used (dict instances), value types,
and counts; plus the occurrences' JSON paths. Covers refusal-coverage-matrix.json, security-conformance.json
and the trace chain/journal states. Writes b_def_usage.json. Run from repo root with the venv python.
"""
import collections
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TRACK_INSTANCES = {"runner-contract.schema.json#JournalSeed", "runner-contract.schema.json#LogCtx",
                   "runner-contract.schema.json#ExecutorCfg", "runner-contract.schema.json#ExternalWitness",
                   "runner-contract.schema.json#ClosureSeed", "runner-contract.schema.json#SessionSeed",
                   "runner-contract.schema.json#AuthNonceSeed", "runner-contract.schema.json#ManifestHeadSeed",
                   "runner-contract.schema.json#StatementHeadSeed", "runner-contract.schema.json#MigrationAppliedSeed",
                   "runner-contract.schema.json#QuotaUsedEntry", "runner-contract.schema.json#QuotaWatermarkEntry",
                   "runner-contract.schema.json#LogHeadSeed", "runner-contract.schema.json#CorruptLogHeadFaultSeed",
                   "runner-contract.schema.json#JournalEntryShorthand", "invocation.schema.json#JournalEntry"}


def main():
    t0 = time.time()
    w = B.Walker()
    rc = B.load(B.RC_SCHEMA)
    usage = collections.defaultdict(lambda: {"occurrences": 0, "keys": collections.Counter(), "types": collections.Counter(),
                                             "paths": collections.Counter(), "runners": collections.Counter()})
    instances = collections.defaultdict(list)  # def -> [(suite, case_id, runner, path, inst)]
    for suite, path in (("matrix", B.MAT), ("security", B.SEC)):
        d = B.load(path)
        for c in d["cases"]:
            cid = c.get("id") or c.get("code")
            for dk, p, inst in B.case_def_walk(w, rc, c, suite):
                u = usage[dk]
                u["occurrences"] += 1
                u["types"][B.Walker._tname(inst)] += 1
                u["paths"][".".join(str(x) for x in p)] += 1
                u["runners"][suite[0] + ":" + c["runner"]] += 1
                if isinstance(inst, dict):
                    for k in inst:
                        u["keys"][k] += 1
                if dk in TRACK_INSTANCES:
                    instances[dk].append((suite, cid, c["runner"], list(p), inst))
        del d
    # traces: chain states + journal states
    cv = B.schemas_by_id()
    cv_id = B.load(B.CV_SCHEMA)["$id"]
    snap = {"$ref": cv_id + "#/$defs/ChainViewSnapshot"}
    js = {"$ref": rc["$id"] + "#/$defs/JournalSeed"}

    def tw(o, path, tname):
        if isinstance(o, dict):
            for k, v in o.items():
                p = path + [k]
                if k in ("initial_chain_state", "chain_state") and isinstance(v, dict):
                    out = []
                    w.walk(snap, cv_id, v, p, out)
                    for dk, pp, inst in out:
                        u = usage[dk]
                        u["occurrences"] += 1
                        u["types"][B.Walker._tname(inst)] += 1
                        u["paths"][".".join(str(x) for x in pp)] += 1
                        u["runners"]["t:" + tname] += 1
                        if isinstance(inst, dict):
                            for kk in inst:
                                u["keys"][kk] += 1
                if k == "initial_journal_state" and isinstance(v, dict):
                    out = []
                    w.walk(js, rc["$id"], v, p, out)
                    for dk, pp, inst in out:
                        u = usage[dk]
                        u["occurrences"] += 1
                        u["runners"]["t:" + tname] += 1
                        if isinstance(inst, dict):
                            for kk in inst:
                                u["keys"][kk] += 1
                        if dk in TRACK_INSTANCES:
                            instances[dk].append(("trace", tname, "trace", list(pp), inst))
                tw(v, p, tname)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                tw(v, path + [i], tname)

    for t in B.TRACES:
        tn = os.path.basename(t)
        tw(B.load(t), [tn], tn)
    res = {k: {"occurrences": v["occurrences"], "keys": dict(v["keys"]), "types": dict(v["types"]),
               "paths": dict(v["paths"].most_common(40)), "n_paths": len(v["paths"]), "runners": dict(v["runners"])}
           for k, v in sorted(usage.items())}
    with open(os.path.join(HERE, "b_def_usage.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, sort_keys=True)
    if os.environ.get("B_DUMP_INSTANCES"):  # optional 1.7 MB dump used only during exploration
        with open(os.path.join(HERE, "b_def_instances.json"), "w", encoding="utf-8") as f:
            json.dump(instances, f, sort_keys=True)
    print("defs used:", len(res), "elapsed %.1fs" % (time.time() - t0))
    for k, v in res.items():
        print("%-62s occ=%6d keys=%d types=%s" % (k, v["occurrences"], len(v["keys"]), v["types"]))


if __name__ == "__main__":
    main()
