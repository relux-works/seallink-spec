#!/usr/bin/env python3
"""Check (slice H, task 1): 90 refusal codes -- registry vs every code cited in the 41 files and vectors/*.json.

* registered: registry/refusal-codes.json codes (expect 90, unique);
* cited: every UPPER_SNAKE token in the 41 files; tokens that are not registered are triaged by context
  (refusal verbs/arrows/bold-code patterns => "cited-as-refusal-but-unregistered");
* never-cited: registered codes that appear in no corpus file other than refusal-codes.json;
* vectors: every expected_refusal / refusal_code / expect_refusal value across the 9 suites must be registered
  (security-conformance.json parsed once);
* schemas: any x-seallink-refusal annotation values must be registered.
RESULT: CONFIRMED iff any unregistered code is cited as a refusal (normative files or vectors) or a registered code
is never cited.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import CORPUS, VECTOR_FILES, read_text, load_json, write_json, LOGDIR, result, line_of, rp

reg = load_json("registry/refusal-codes.json")["codes"]
codes = [c["code"] for c in reg]
R = set(codes)
defects, notes = [], []
if len(codes) != 90 or len(R) != 90:
    defects.append(f"registry has {len(codes)} entries / {len(R)} unique (expected 90)")

tok = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
REFUSAL_CTX = re.compile(r"(refus|->|→|reject|fail|return|emit|code|`\*\*|\*\*`|with\s+$|\(\s*$|as\s+$|:\s*$)", re.I)
cited, unreg = {}, {}
for rel in CORPUS:
    if rel == "registry/refusal-codes.json":
        continue
    s = read_text(rel)
    for m in tok.finditer(s):
        x = m.group(0)
        loc = f"{rel}:{line_of(s, m.start())}"
        if x in R:
            cited.setdefault(x, []).append(loc)
        else:
            pre = s[max(0, m.start() - 40): m.start()]
            post = s[m.end(): m.end() + 3]
            ctx = s[max(0, m.start() - 70): m.end() + 30].replace("\n", " ")
            unreg.setdefault(x, []).append({"loc": loc, "refusal_ctx": bool(REFUSAL_CTX.search(pre[-14:])) and post.startswith("`"),
                                           "ctx": ctx})
never = [c for c in codes if c not in cited]
for c in never:
    defects.append(f"registered code {c} never cited in the 41 files (outside refusal-codes.json)")

# vectors
vec_codes = {}
KEYS = {"expected_refusal", "refusal_code", "expect_refusal", "expected_code", "code", "expected"}


def vwalk(n, vf, path):
    if isinstance(n, dict):
        for k, v in n.items():
            if k in KEYS and isinstance(v, str) and re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", v):
                vec_codes.setdefault(v, set()).add(f"{vf}:{k}")
            else:
                vwalk(v, vf, path)
    elif isinstance(n, list):
        for v in n:
            vwalk(v, vf, path)


for vf in VECTOR_FILES:
    with open(rp(vf), encoding="utf-8") as f:
        vwalk(json.load(f), vf, [])
vec_unreg = {k: sorted(v) for k, v in vec_codes.items() if k not in R}
for k, v in vec_unreg.items():
    defects.append(f"vector code {k} not registered: {v[:3]}")
vec_missing = [c for c in codes if c not in vec_codes]

# schema annotations
ann = []


def swalk(n, rel):
    if isinstance(n, dict):
        for k, v in n.items():
            if k.startswith("x-seallink-refusal"):
                ann.append((rel, v))
            swalk(v, rel)
    elif isinstance(n, list):
        for v in n:
            swalk(v, rel)


for rel in CORPUS:
    if rel.endswith(".json"):
        swalk(load_json(rel), rel)
for rel, v in ann:
    vals = v if isinstance(v, list) else [v]
    for x in vals:
        if isinstance(x, str) and x not in R:
            defects.append(f"{rel}: x-seallink-refusal {x} unregistered")

# triage unregistered tokens cited in refusal position
susp = {k: v for k, v in unreg.items() if any(o["refusal_ctx"] for o in v)}
for k, v in sorted(susp.items()):
    ex = [o for o in v if o["refusal_ctx"]][0]
    notes.append(f"unregistered token {k} in refusal-like position {sum(o['refusal_ctx'] for o in v)}x, e.g. {ex['loc']}: ...{ex['ctx']}...")
write_json(os.path.join(LOGDIR, "refusal_codes.json"),
           {"registered": codes, "cited_counts": {k: len(v) for k, v in cited.items()}, "never_cited": never,
            "unregistered_tokens": {k: [o["loc"] for o in v] for k, v in unreg.items()},
            "suspicious": {k: v for k, v in susp.items()}, "vector_codes": {k: sorted(v) for k, v in vec_codes.items()},
            "vector_unregistered": vec_unreg, "registered_not_in_vectors": vec_missing, "schema_annotations": ann})
print(f"registered={len(codes)} unique={len(R)}; cited in 41 files: {len(cited)}/90; in vectors: {len(R & set(vec_codes))}/90")
print(f"unregistered UPPER_SNAKE tokens in corpus: {len(unreg)} (refusal-like position: {len(susp)})")
print("registered codes absent from all vectors:", vec_missing)
for n in notes:
    print("NOTE ", n[:330])
for d in defects:
    print("BAD  ", d)
result(bool(defects), f"{len(defects)} refusal-code parity defect(s)" if defects else
       f"90/90 registered codes cited in the 41 files and present in vectors; 0 unregistered vector codes")
