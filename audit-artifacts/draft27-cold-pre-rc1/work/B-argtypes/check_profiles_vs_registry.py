#!/usr/bin/env python3
"""Cross-check PROFILE-{mail,agent}-v1 §4.1 'Schema Type' / 'Supported where Predicates' tables against
registry/actions.json arg_types + allowed_where_predicates and the args_schema JSON types.
Prints every disagreement; RESULT: CONFIRMED means 0 disagreements (clean)."""
import json, os, re
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
REG = {a["action"]: a for a in json.load(open(os.path.join(WT, "registry/actions.json")))["actions"]}
TYPEMAP = {"string": "string", "hex64": "string", "uint64_str": "string", "NameStr": "string", "PositiveUint53": "uint53", "uint53": "uint53"}
rows = {}
for f in ("profiles/PROFILE-mail-v1.md", "profiles/PROFILE-agent-v1.md"):
    for line in open(os.path.join(WT, f), encoding="utf-8"):
        line = line.replace("\\|", "/")  # escaped pipes inside enum descriptions
        m = re.match(r"^\| (`[a-z]+/[a-z-]+`(?:, `[a-z]+/[a-z-]+`)*) \| `([a-z_0-9]+)`[^|]*\| ([^|]+)\| ([^|]+)\|\s*$", line)
        if not m:
            continue
        acts = re.findall(r"`([^`]+)`", m.group(1))
        ptype = re.match(r"\s*`([A-Za-z0-9_]+)`", m.group(3)).group(1)
        preds = sorted(re.findall(r"`([a-z_]+)`", m.group(4).split("*(")[0]))
        for a in acts:
            rows[(a, m.group(2))] = (ptype, preds, f)
dis = []
for (a, k), (ptype, preds, f) in sorted(rows.items()):
    reg = REG.get(a)
    if reg is None:
        dis.append(("profile action not in registry", a, k)); continue
    if TYPEMAP.get(ptype) != reg.get("arg_types", {}).get(k):
        dis.append(("type", a, k, ptype, reg.get("arg_types", {}).get(k)))
    if preds != sorted(reg.get("allowed_where_predicates", {}).get(k, [])):
        dis.append(("preds", a, k, preds, reg.get("allowed_where_predicates", {}).get(k)))
for a, reg in REG.items():
    for k in reg.get("allowed_where_predicates", {}):
        if (a, k) not in rows:
            dis.append(("registry where-key missing from profile table", a, k))
print("profile rows parsed:", len(rows), "| disagreements:", len(dis))
for d in dis: print("  ", d)
print("RESULT: CONFIRMED" if not dis else "RESULT: REFUTED")
