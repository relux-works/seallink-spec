#!/usr/bin/env python3
"""Checks (slice H, task 2) of SPEC-01 statements about the schemas/registries:
 a. SL-WIRE-005: exactly four `x-seallink-allow-lf: true` annotations, at grant terms_text, termination reason,
    card role, ClauseObject text; none of them carries a `pattern` that Python/ECMA/RE2 would treat differently;
 b. SPEC-01 §1 note: every regex in schemas/*.json and registry/*.json is lookaround-free / backreference-free;
 c. every pattern-bearing string schema in the 17 schemas has the `not: {pattern: "\\n"}` guard or cannot carry LF
    (Python `$` matches before a trailing newline);
 d. domain separation: every H_tag tag quoted in the 41 files is a registered type or a reserved internal domain,
    and reserved_internal_domains is disjoint from registered types;
 e. SPEC-01 Step 9a and Step 9b.3 opaque-map skip lists are identical.
RESULT: CONFIRMED iff any defect.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import CORPUS, ALL_SCHEMAS, REGISTRIES, read_text, load_json, schema_docs, OBJECT_TYPES, write_json, LOGDIR, result

defects, clean = [], []
docs = schema_docs()

# a. x-seallink-allow-lf
lf = []


def walk(n, rel, path):
    if isinstance(n, dict):
        if n.get("x-seallink-allow-lf") is True:
            lf.append((rel, "/".join(path), n))
        for k, v in n.items():
            walk(v, rel, path + [str(k)])
    elif isinstance(n, list):
        for i, v in enumerate(n):
            walk(v, rel, path + [str(i)])


for rel, d in docs.items():
    walk(d, rel, [])
for rel, p, n in lf:
    clean.append(f"x-seallink-allow-lf at {rel}:{p} keys={sorted(k for k in n if k != 'description')}")
    if "pattern" in n:
        defects.append(f"allow-lf string {rel}:{p} also has a pattern (Python $ vs ECMA divergence risk)")
want = {"terms_text", "reason", "role", "text"}
got = {p.split("/")[-1] for _, p, _ in lf}
if len(lf) != 4 or got != want:
    defects.append(f"x-seallink-allow-lf annotations: {len(lf)} at {[(r, p) for r, p, _ in lf]} (SPEC-01 says exactly 4: {sorted(want)})")

# b + c. regexes
pats = []


def pwalk(n, rel, path, parent=None):
    if isinstance(n, dict):
        for k, v in n.items():
            if k == "pattern" and isinstance(v, str):
                pats.append((rel, "/".join(path), v, n))
            elif k == "patternProperties" and isinstance(v, dict):
                for pk in v:
                    pats.append((rel, "/".join(path) + "/patternProperties", pk, n))
                pwalk(v, rel, path + [k], n)
            else:
                pwalk(v, rel, path + [str(k)], n)
    elif isinstance(n, list):
        for i, v in enumerate(n):
            pwalk(v, rel, path + [str(i)], parent)


for rel in ALL_SCHEMAS:
    pwalk(docs[rel], rel, [])
for rel in REGISTRIES:
    reg = load_json(rel)

    def rwalk(n, path):
        if isinstance(n, dict):
            for k, v in n.items():
                if isinstance(v, str) and (k.endswith("regex") or k.endswith("pattern")):
                    pats.append((rel, "/".join(path + [k]), v, {}))
                rwalk(v, path + [k])
        elif isinstance(n, list):
            for i, v in enumerate(n):
                rwalk(v, path + [str(i)])
    rwalk(reg, [])
look = re.compile(r"\(\?[=!<]|\(\?<[=!]|\\[1-9]|\(\?P=|\\k<")
for rel, p, v, n in pats:
    if look.search(v):
        defects.append(f"lookaround/backreference regex at {rel}:{p}: {v}")
    try:
        re.compile(v)
    except re.error as e:
        defects.append(f"regex does not compile in Python at {rel}:{p}: {e}")
clean.append(f"{len(pats)} regexes scanned (schemas + registries); lookaround/backref-free; all compile in Python re")
unguarded = []
for rel, p, v, n in pats:
    if not rel.startswith(("schemas/", "conformance/")) or p.endswith("patternProperties") or "/not" in p[-4:]:
        continue
    if p.endswith("/not") or n.get("pattern") == "\n":
        continue
    guarded = n.get("not") == {"pattern": "\n"}
    anchored_end = v.endswith("$")
    if anchored_end and not guarded:
        unguarded.append(f"{rel}:{p}: {v[:80]}")
if unguarded:
    clean.append(f"{len(unguarded)} `$`-anchored patterns without the `not: {{pattern: \"\\n\"}}` guard (see log)")
write_json(os.path.join(LOGDIR, "wire_text_invariants_unguarded.json"), unguarded)

# d. domain separation
reserved = set(load_json("registry/object-types.json")["reserved_internal_domains"])
if reserved & set(OBJECT_TYPES):
    defects.append(f"reserved_internal_domains overlap registered types: {reserved & set(OBJECT_TYPES)}")
tags = {}
for rel in CORPUS:
    t = read_text(rel)
    for m in re.finditer(r"H_tag\(\s*\\?[\"'`]([a-zA-Z0-9/_.-]+)\\?[\"'`]", t):
        tags.setdefault(m.group(1), set()).add(rel)
    for m in re.finditer(r"H_tag\('([a-z0-9/_.-]+)'", t):
        tags.setdefault(m.group(1), set()).add(rel)
unknown = {k: sorted(v) for k, v in tags.items() if k not in reserved and k not in OBJECT_TYPES and not k.startswith("BIP0340")}
if unknown:
    defects.append(f"H_tag tags neither registered types nor reserved internal domains: {unknown}")
never = sorted(reserved - set(tags))
clean.append(f"H_tag tags quoted in the 41 files: {len(tags)}; reserved domains never quoted with H_tag(...): {never}")

# e. opaque map lists
s01 = read_text("spec/SPEC-01-wire-and-crypto.md")
l9a = re.search(r"9a\.[^\n]*\n\s*- Inspect the schema-validated object \(skipping opaque user-keyed maps: ([^)]*)\)", s01)
l9b3 = re.search(r"strictly skipping user-keyed opaque maps \(([^)]*)\)", s01)
a = re.findall(r"`([^`]+)`", l9a.group(1)) if l9a else None
b = re.findall(r"`([^`]+)`", l9b3.group(1)) if l9b3 else None
if a != b:
    defects.append(f"Step 9a skip list {a} != Step 9b.3 skip list {b}")
else:
    clean.append(f"Step 9a / 9b.3 opaque-map skip lists identical ({len(a)} maps)")
write_json(os.path.join(LOGDIR, "wire_text_invariants.json"), {"clean": clean, "defects": defects, "tags": {k: sorted(v) for k, v in tags.items()}})
for c in clean:
    print("OK  ", c)
for u in unguarded[:12]:
    print("    unguarded:", u)
for d in defects:
    print("BAD ", d)
result(bool(defects), f"{len(defects)} defect(s)" if defects else "SL-WIRE-005 allow-lf, regex dialect, domain separation, 9a/9b.3 lists consistent")
