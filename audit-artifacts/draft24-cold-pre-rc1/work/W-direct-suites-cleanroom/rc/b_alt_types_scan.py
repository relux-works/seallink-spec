#!/usr/bin/env python3
"""H-10 regression scan (clean-room): enumerate every runner-input location whose closed schema admits an
alternate JSON type (null / string / unconstrained) besides its natural type, find every vector instance that
actually uses the alternate type, and record the expected outcome. Uses the schema-guided walker from bcommon
(no reference code). Writes b_alt_types_scan.json. Run from repo root with the venv python.
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def tname(x):
    return B.Walker._tname(x)


def main():
    rc = B.load(B.RC_SCHEMA)
    out = collections.defaultdict(list)
    # top-level per-runner inputs: check each input value's JSON type against the alternates admitted
    for suite, path in (("matrix", B.MAT), ("security", B.SEC)):
        doc = B.load(path)
        br = B.schema_runner_branches(rc, "MatrixCase" if suite == "matrix" else "SecurityCase")
        for c in doc["cases"]:
            cid = c.get("id") or c.get("code")
            inp = c["inputs"]
            props = br[c["runner"]].get("properties", {})

            def rec(loc, val):
                out[loc].append({"suite": suite, "id": cid, "runner": c["runner"],
                                 "type": tname(val), "value": (val if not isinstance(val, (dict, list)) else
                                                              ("<%s:%d>" % (tname(val), len(val)))),
                                 "verdict": c.get("expected_verdict", "REFUSE"), "refusal": c["expected_refusal"]})
            for k, v in inp.items():
                # null where allowed
                if v is None:
                    rec("%s.%s=null" % (c["runner"], k), v)
                elif k == "mode" and v not in ("stage", "activate"):
                    rec("%s.mode=non-enum" % c["runner"], v)
                elif k in ("policy",) and c["runner"] == "federation" and not isinstance(v, dict):
                    rec("federation.policy=%s" % tname(v), v)
                elif k == "trusted_checkpoint" and not isinstance(v, dict):
                    rec("%s.trusted_checkpoint=%s" % (c["runner"], tname(v)), v)
                elif k in ("enabled_modules", "trusted_origin_issuer_pins") and c["runner"] == "init_verifier":
                    rec("init_verifier.%s(any)" % k, v)
            # nested: bundle / origin_bundle / peer_ctx / executor_cfg alternates
            def nested(prefix, obj):
                if not isinstance(obj, dict):
                    return
                for k in ("manifests", "notary_act", "card", "roster_records", "recovery_bindings", "name_binding",
                          "actions", "args_schema", "result_schema"):
                    if k in obj:
                        v = obj[k]
                        natural = {"manifests": "object", "notary_act": "object", "card": "object",
                                   "roster_records": "array", "recovery_bindings": "array", "name_binding": "object",
                                   "actions": "array", "args_schema": "object", "result_schema": "object"}[k]
                        if tname(v) != natural:
                            rec("%s.%s=%s" % (prefix, k, tname(v)), v)
            for top in ("bundle", "origin_bundle", "peer_ctx", "executor_cfg", "issuer_origin_bundle"):
                if top in inp:
                    nested(c["runner"] + "." + top, inp[top])
                    if isinstance(inp[top], dict):
                        for sub in ("origin_bundle", "issuer_origin_bundle", "recipient_origin_bundle"):
                            nested(c["runner"] + "." + top + "." + sub, inp[top].get(sub))
                        if isinstance(inp[top].get("origin_bundles_by_oid"), dict):
                            for ob in inp[top]["origin_bundles_by_oid"].values():
                                nested(c["runner"] + "." + top + ".origin_bundles_by_oid.*", ob)
                        if isinstance(inp[top].get("action_profiles"), dict):
                            for ap in inp[top]["action_profiles"].values():
                                nested(c["runner"] + "." + top + ".action_profiles.*", ap)
            if isinstance(inp.get("origin_bundles_by_oid"), dict):
                for ob in inp["origin_bundles_by_oid"].values():
                    nested(c["runner"] + ".origin_bundles_by_oid.*", ob)
            for steps in ("steps", "pre_restart_steps", "post_restart_steps"):
                for s in inp.get(steps) or []:
                    if isinstance(s, dict):
                        for top in ("bundle", "origin_bundle", "executor_cfg", "peer_ctx"):
                            if top in s:
                                nested(c["runner"] + "." + steps + "[]." + top, s[top])
                        for k, v in s.items():
                            if v is None:
                                rec("%s.%s[].%s=null" % (c["runner"], steps, k), v)
        del doc
    res = {k: v for k, v in sorted(out.items())}
    with open(os.path.join(HERE, "b_alt_types_scan.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, sort_keys=True, default=str)
    for k, v in res.items():
        outcomes = collections.Counter("%s/%s" % (x["verdict"], x["refusal"]) for x in v)
        print("%-70s n=%-4d %s  e.g. %s" % (k, len(v), dict(outcomes), [x["id"] for x in v[:3]]))


if __name__ == "__main__":
    main()
