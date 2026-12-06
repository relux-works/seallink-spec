#!/usr/bin/env python3
"""Check (slice H, task 2): SPEC-01 §1 note "All regular expressions in schemas/*.schema.json and registry/*.json use
lookaround-free syntax compatible with Draft 2020-12 ECMA-262, Python re, and Go regexp (RE2)", extended to the two
conformance schemas.  Every regex is compiled by Python re, Go regexp (regex_engines/re2check, built from main.go)
and ECMA-262 with the 'u' flag (node regex_engines/run.js); each is evaluated (search semantics, as JSON Schema
`pattern`) on probes harvested from the small vector suites (strings the Python regex accepts), the same strings
with a trailing LF, and fixed Unicode probes (NBSP, Arabic-Indic digit, fullwidth letters, U+2028, VT).
Divergences are listed; those reachable on the wire are separated from conformance-only schemas.
RESULT: CONFIRMED iff any engine fails to compile a pattern, or a non-LF probe gives different results across engines
on a pattern from schemas/ or registry/ (the scope of the SPEC-01 claim). Trailing-LF divergences (Python `$`) are
reported informationally: the schemas neutralise them with `not: {pattern: "\n"}` and the wire forbids LF (Step 4d).
"""
import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import REPO, rp, write_json, LOGDIR, result

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(HERE, "regex_engines")
pats = []
for f in sorted(glob.glob(os.path.join(REPO, "schemas/*.json")) + glob.glob(os.path.join(REPO, "conformance/schemas/*.json"))
                + glob.glob(os.path.join(REPO, "registry/*.json"))):
    rel = os.path.relpath(f, REPO)
    d = json.load(open(f, encoding="utf-8"))

    def walk(n, path):
        if isinstance(n, dict):
            for k, v in n.items():
                if isinstance(v, str) and (k == "pattern" or (rel.startswith("registry/") and (k.endswith("regex") or k.endswith("pattern")))):
                    pats.append((rel, "/".join(path + [k]), v))
                if k == "patternProperties" and isinstance(v, dict):
                    for pk in v:
                        pats.append((rel, "/".join(path + [k, pk]), pk))
                walk(v, path + [str(k)])
        elif isinstance(n, list):
            for i, v in enumerate(n):
                walk(v, path + [str(i)])
    walk(d, [])
# harvest strings from the small suites
strings = set()
for vf in sorted(glob.glob(os.path.join(REPO, "vectors/*.json"))):
    if "security-conformance" in vf or "refusal-coverage" in vf:
        continue
    def sw(n):
        if isinstance(n, str):
            if len(n) <= 600:
                strings.add(n)
        elif isinstance(n, dict):
            for k, v in n.items():
                strings.add(k) if len(k) <= 600 else None
                sw(v)
        elif isinstance(n, list):
            for v in n:
                sw(v)
    sw(json.load(open(vf, encoding="utf-8")))
strings = sorted(strings)
FIXED = ["", "a", "0", "a b", " ", "١", "1١", "Ａ", "a b", "a\x0bb", "a\tb", "id/aé", "İ"]
items = []
for i, (rel, path, rx) in enumerate(pats):
    try:
        c = re.compile(rx)
    except re.error:
        items.append({"id": str(i), "re": rx, "probes": []})
        continue
    pos = [s for s in strings if c.search(s)][:6]
    probes = pos + [s + "\n" for s in pos[:3]] + FIXED
    items.append({"id": str(i), "re": rx, "probes": probes})
pj = os.path.join(D, "patterns.json")
with open(pj, "w", encoding="utf-8") as f:
    json.dump(items, f, ensure_ascii=False)
gb = os.path.join(D, "re2check")
if not os.path.exists(gb):
    subprocess.run(["go", "build", "-o", "re2check", "."], cwd=D, check=True, env=dict(os.environ, GOFLAGS="-mod=mod"))
subprocess.run([gb, pj, os.path.join(D, "go_out.json")], check=True)
subprocess.run(["node", os.path.join(D, "run.js"), pj, os.path.join(D, "js_out.json")], check=True)
go = {r["id"]: r for r in json.load(open(os.path.join(D, "go_out.json")))}
js = {r["id"]: r for r in json.load(open(os.path.join(D, "js_out.json")))}
compile_fail, diverge = [], []
for i, it in enumerate(items):
    rel, path, rx = pats[i]
    try:
        c = re.compile(rx)
        py = [bool(c.search(s)) for s in it["probes"]]
    except re.error as e:
        compile_fail.append((rel, path, rx, "python", str(e)))
        continue
    g, j = go[it["id"]], js[it["id"]]
    if g["err"]:
        compile_fail.append((rel, path, rx, "go", g["err"]))
    if j["err"]:
        compile_fail.append((rel, path, rx, "ecma", j["err"]))
    for k, s in enumerate(it["probes"]):
        trio = (py[k], None if g["err"] else g["matches"][k], None if j["err"] else j["matches"][k])
        if len({x for x in trio if x is not None}) > 1:
            diverge.append({"file": rel, "path": path, "re": rx, "probe": s, "python": trio[0], "go": trio[1], "ecma": trio[2]})
print(f"{len(pats)} regexes; probes evaluated: {sum(len(i['probes']) for i in items)}")
for c in compile_fail:
    print("COMPILE-FAIL", c)
seen = set()
for d in diverge:
    key = (d["file"], d["path"])
    if key in seen:
        continue
    seen.add(key)
    print(f"DIVERGE {d['file']}:{d['path']} re={d['re'][:60]!r} probe={d['probe']!r} python={d['python']} go={d['go']} ecma={d['ecma']}")
write_json(os.path.join(LOGDIR, "regex_engines.json"), {"compile_fail": compile_fail, "diverge": diverge})
in_claim = [d for d in diverge if d["file"].startswith(("schemas/", "registry/"))]
lf = [d for d in diverge if d["probe"].endswith("\n")]
non_lf_claim = [d for d in in_claim if not d["probe"].endswith("\n")]
non_lf_conf = [d for d in diverge if not d["probe"].endswith("\n") and not d["file"].startswith(("schemas/", "registry/"))]
print(f"trailing-LF divergences (Python `$` matches before a final LF; neutralised by `not: {{pattern: \"\\n\"}}` guards and "
      f"by SL-WIRE-005/Step 4d on the wire): {len(lf)} probes on {len({(d['file'], d['path']) for d in lf})} patterns")
print(f"non-LF divergences: schemas/registry={len(non_lf_claim)}; conformance/schemas={len(non_lf_conf)} "
      f"{sorted({d['path'] for d in non_lf_conf})}")
result(bool(compile_fail) or bool(non_lf_claim),
       f"{len(compile_fail)} compile failures in Python/Go RE2/ECMA-262(u); {len(non_lf_claim)} non-LF divergences in "
       f"schemas/registry (SPEC-01 claim scope); conformance-only non-LF divergences: {len(non_lf_conf)} (PrincipalStr \\s)")
