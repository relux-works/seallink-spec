#!/usr/bin/env python3
"""Recount release-note inventory claims directly from vectors/registries (no tools/ imports)."""
import json, os, sys, collections, re, glob
repo = sys.argv[1]
J = lambda p: json.load(open(os.path.join(repo, p)))
out = {}
mods = collections.Counter(); refuse = 0; total = 0; runners = set(); verdicts = collections.Counter()
amc = collections.Counter()
for s in sorted(glob.glob(os.path.join(repo, "vectors/security-conformance-0*.json"))):
    d = json.load(open(s)); cs = d["cases"]
    out[os.path.basename(s)] = {"cases": len(cs), "total_cases_field": d.get("total_cases"), "bytes": os.path.getsize(s), "MiB": round(os.path.getsize(s) / 1048576, 2)}
    for c in cs:
        total += 1
        mods[c.get("module", "core")] += 1
        runners.add(c.get("runner"))
        verdicts[c.get("expected_verdict")] += 1
        if c.get("expected_verdict") == "REFUSE": refuse += 1
        if c.get("allow_malformed_chain") is True: amc[c.get("expected_verdict")] += 1
    del d, cs
out["security_cases_total"] = total
out["security_module_split"] = dict(mods)
out["security_direct_REFUSE"] = refuse
out["security_runner_names"] = len(runners)
out["security_expected_verdicts"] = dict(verdicts)
out["allow_malformed_chain_by_expected_verdict"] = dict(amc)
m = J("vectors/refusal-coverage-matrix.json")
out["matrix_cases"] = len(m["cases"])
out["matrix_runners"] = len({c.get("runner") for c in m["cases"]})
out["matrix_modules"] = dict(collections.Counter(c.get("module", "core") for c in m["cases"]))
codes = J("registry/refusal-codes.json")["codes"]
out["registered_refusal_codes"] = len(codes)
out["matrix_codes_cover_all"] = sorted({c["code"] for c in codes}) == sorted({c["code"] for c in m["cases"]})
ot = J("registry/object-types.json")
types = ot.get("types") or ot.get("object_types") or ot
out["object_types_registered"] = len(types) if isinstance(types, (list, dict)) else None
rules = set()
for p in glob.glob(os.path.join(repo, "spec/*.md")) + glob.glob(os.path.join(repo, "profiles/PROFILE-*.md")):
    rules |= set(re.findall(r"`(SL-[A-Z]+-\d{3})`", open(p).read()))
out["unique_SL_rule_ids_spec_profiles"] = len(rules)
out["registries"] = len(glob.glob(os.path.join(repo, "registry/*.json")))
out["schemas"] = len(glob.glob(os.path.join(repo, "schemas/*.schema.json")))
out["conformance_schemas"] = len(glob.glob(os.path.join(repo, "conformance/schemas/*.schema.json")))
out["md_files_tracked_like"] = len([p for p in glob.glob(os.path.join(repo, "**/*.md"), recursive=True) if "/audit-artifacts/" not in p and "/.git/" not in p])
print(json.dumps(out, indent=1))
