#!/usr/bin/env python3
"""Check (slice H, task 1): 39 object types -- registry/object-types.json vs schema type consts vs SPEC prose.

For every registered type:
  * the registry `schema` target's `type` (unsigned) / `payload.type` (signed) const set == {type};
  * `signed` flag <-> envelope shape (payload + signatures|guardian_approvals vs root type);
  * envelope signature-set kind (SignatureSet vs DeviceSignatureSet) vs SPEC-01 §4.2 rule 2 allow-list;
  * guardian_approvals availability vs SPEC-01 §4.2 rule 5 allow-list;
  * module tag vs SPEC-01 §7 Step 7b / CONFORMANCE §1.1;
  * signer_roles exist in registry/key-roles.json and key-roles allowed_operations agree;
  * max_bytes >= 16384 for signed types (SPEC-01 §4.2 rule 1), 131072 for ward-signable types (rule 5).
Corpus-wide:
  * every schema `type` const of the form seallink-*/N is registered;
  * every `seallink-<x>/<n>` token in the 41 files is a registered type, a reserved internal domain, or listed.
RESULT: CONFIRMED iff any defect is found.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import (OBJECT_TYPES, CORPUS, schema_docs, load_json, read_text, write_json, LOGDIR, result, line_of)

docs = schema_docs()
by_id = {d["$id"]: rel for rel, d in docs.items()}
defects, notes, clean = [], [], []


def resolve(ref, cur_rel):
    from urllib.parse import urljoin, urldefrag
    base = docs[cur_rel]["$id"]
    u, frag = urldefrag(urljoin(base, ref))
    rel = by_id[u]
    node = docs[rel]
    for tok in [t for t in frag.split("/") if t]:
        node = node[tok.replace("~1", "/").replace("~0", "~")]
    return node, rel


def flatten(node, rel, depth=0):
    """All (node, rel) reachable via $ref/allOf/oneOf/anyOf/if/then/else (not into properties)."""
    out, stack, seen = [], [(node, rel)], set()
    while stack:
        n, r = stack.pop()
        if not isinstance(n, dict) or id(n) in seen:
            continue
        seen.add(id(n))
        out.append((n, r))
        if "$ref" in n:
            stack.append(resolve(n["$ref"], r))
        for k in ("allOf", "oneOf", "anyOf"):
            for s in n.get(k, []):
                stack.append((s, r))
        for k in ("then", "else"):
            if k in n:
                stack.append((n[k], r))
    return out


def prop(node, rel, name):
    res = []
    for n, r in flatten(node, rel):
        p = n.get("properties", {})
        if name in p and p[name] not in (True, False):
            res.append((p[name], r))
    return res


def consts_at(node, rel, name):
    vals = set()
    for pn, pr in prop(node, rel, name):
        for n, r in flatten(pn, pr):
            if "const" in n:
                vals.add(n["const"])
            if "enum" in n:
                vals.update(n["enum"])
    return vals


def ref_names(node, rel, name):
    names = set()
    for pn, pr in prop(node, rel, name):
        for n, r in flatten(pn, pr):
            if "$ref" in n:
                names.add(n["$ref"].split("/")[-1])
    return names


DEVICE_OK = {"seallink-owner-command/1", "seallink-statement/1", "seallink-auth-challenge/1",
             "seallink-auth-upgrade/1", "seallink-invocation/1", "seallink-session-open/1"}
WARD_OK = {"seallink-grant/1", "seallink-assent/1", "seallink-termination/1", "seallink-statement/1"}
MODULE_7B = {"seallink-session-open/1": "bearer-sessions", "seallink-migration/1": "service-migration",
             "seallink-ticket/1": "artifact-notarization", "seallink-tier2-name-history/1": "artifact-notarization"}
roles = {r["role"]: r for r in load_json("registry/key-roles.json")["roles"]}
reserved = set(load_json("registry/object-types.json")["reserved_internal_domains"])

table = []
for t, e in OBJECT_TYPES.items():
    path, _, frag = e["schema"].partition("#")
    node, rel = (resolve("#" + frag, path) if frag else (docs[path], path))
    has_payload = bool(prop(node, rel, "payload"))
    has_sigs = bool(prop(node, rel, "signatures"))
    has_ga = bool(prop(node, rel, "guardian_approvals"))
    if has_payload:
        tconsts = set()
        for pn, pr in prop(node, rel, "payload"):
            for n, r in flatten(pn, pr):
                tconsts |= consts_at(n, r, "type")
    else:
        tconsts = consts_at(node, rel, "type")
    sigkinds = ref_names(node, rel, "signatures") if has_sigs else set()
    row = {"type": t, "signed": e["signed"], "schema": e["schema"], "type_consts": sorted(tconsts),
           "payload": has_payload, "signatures": has_sigs, "guardian_approvals": has_ga,
           "sig_kind": sorted(sigkinds), "module": e["module"], "max_bytes": e["max_bytes"]}
    table.append(row)
    if tconsts != {t}:
        defects.append(f"{t}: schema type const set {sorted(tconsts)} != {{{t}}}")
    if e["signed"] != (has_payload and (has_sigs or has_ga)):
        defects.append(f"{t}: signed={e['signed']} but schema payload={has_payload} sigs={has_sigs} ga={has_ga}")
    if e["signed"]:
        if e["max_bytes"] < 16384:
            defects.append(f"{t}: signed type with max_bytes {e['max_bytes']} < 16384 (SPEC-01 §4.2 rule 1)")
        dev = "DeviceSignatureSet" in sigkinds
        if dev != (t in DEVICE_OK):
            defects.append(f"{t}: envelope sig kind {sorted(sigkinds)} vs SPEC-01 §4.2 rule 2 allow-list membership {t in DEVICE_OK}")
        if has_ga != (t in WARD_OK):
            defects.append(f"{t}: guardian_approvals={has_ga} vs SPEC-01 §4.2 rule 5 allow-list membership {t in WARD_OK}")
        if t in WARD_OK and e["max_bytes"] != 131072:
            defects.append(f"{t}: ward-signable type max_bytes {e['max_bytes']} != 131072")
        for r in e.get("signer_roles", []):
            if r not in roles:
                defects.append(f"{t}: signer_role {r} not in key-roles.json")
            elif t not in roles[r].get("allowed_operations", []) and r not in ("guardian_quorum",):
                notes.append(f"{t}: signer_role {r!r} but key-roles[{r}].allowed_operations lacks {t}")
    exp_mod = MODULE_7B.get(t, "core")
    if e["module"] != exp_mod:
        defects.append(f"{t}: registry module {e['module']} != SPEC-01 Step 7b {exp_mod}")
# reverse: key-roles allowed_operations naming a type whose signer_roles lacks the role
for r, rr in roles.items():
    for op in rr.get("allowed_operations", []):
        if op in OBJECT_TYPES and OBJECT_TYPES[op]["signed"] and r not in OBJECT_TYPES[op].get("signer_roles", []):
            notes.append(f"key-roles[{r}] allows {op} but object-types[{op}].signer_roles={OBJECT_TYPES[op].get('signer_roles')}")
        if op.startswith("seallink-") and op not in OBJECT_TYPES:
            defects.append(f"key-roles[{r}].allowed_operations names unregistered {op}")
    for op in rr.get("forbidden_operations", []):
        m = re.fullmatch(r"seallink-[a-z0-9-]+/\d+", op)
        if m and op not in OBJECT_TYPES:
            defects.append(f"key-roles[{r}].forbidden_operations names unregistered {op}")

# every schema const that looks like a type tag
tag = re.compile(r"^seallink-[a-z0-9-]+/\d+$")
schema_tags = {}


def walk(n, rel, path):
    if isinstance(n, dict):
        for k, v in n.items():
            if k == "const" and isinstance(v, str) and tag.match(v):
                schema_tags.setdefault(v, []).append(f"{rel}:{'/'.join(path)}")
            elif k == "enum" and isinstance(v, list):
                for x in v:
                    if isinstance(x, str) and tag.match(x):
                        schema_tags.setdefault(x, []).append(f"{rel}:{'/'.join(path)}(enum)")
            else:
                walk(v, rel, path + [str(k)])
    elif isinstance(n, list):
        for i, v in enumerate(n):
            walk(v, rel, path + [str(i)])


for rel, d in docs.items():
    walk(d, rel, [])
unreg_schema = {k: v for k, v in schema_tags.items() if k not in OBJECT_TYPES and k not in reserved}
for k, v in unreg_schema.items():
    notes.append(f"schema const/enum {k!r} not registered nor reserved: {v[:3]}")

# prose tokens
tok = re.compile(r"seallink-[a-z0-9{},-]+/\d+")
prose = {}
for rel in CORPUS:
    s = read_text(rel)
    for m in tok.finditer(s):
        x = m.group(0)
        m2 = re.match(r"seallink-\{([a-z0-9,]+)\}-([a-z0-9-]+)/(\d+)", x)
        xs = [f"seallink-{a}-{m2.group(2)}/{m2.group(3)}" for a in m2.group(1).split(",")] if m2 else [x]
        for y in xs:
            prose.setdefault(y, []).append(f"{rel}:{line_of(s, m.start())}")
unknown = {k: v for k, v in prose.items() if k not in OBJECT_TYPES and k not in reserved}
never = [t for t in OBJECT_TYPES if t not in prose]
for k, v in sorted(unknown.items()):
    notes.append(f"prose token {k!r} (not a registered type nor reserved domain): {len(v)}x e.g. {v[:3]}")
if never:
    notes.append(f"registered types never cited in the 41 files: {never}")
count_claims = []
for rel in CORPUS:
    s = read_text(rel)
    for m in re.finditer(r"(\d+)/(\d+)`? \*{0,2}(?:exercised )?(?:canonical )?object types|(\d+) (?:canonical |registered )?object types", s):
        count_claims.append((rel, line_of(s, m.start()), m.group(0)))
write_json(os.path.join(LOGDIR, "object_types.json"),
           {"table": table, "defects": defects, "notes": notes, "schema_tags": schema_tags,
            "prose_unknown": unknown, "count_claims": count_claims})
print(f"{len(OBJECT_TYPES)} registered types; reserved internal domains {len(reserved)}")
for r in table:
    print(f"  {r['type']:34s} signed={r['signed']!s:5s} consts={r['type_consts']} sig={r['sig_kind']} ga={r['guardian_approvals']} mod={r['module']}")
for c in count_claims:
    print("COUNT-CLAIM", c)
for n in notes:
    print("NOTE ", n)
for d in defects:
    print("BAD  ", d)
result(bool(defects), f"{len(defects)} object-type parity defect(s)" if defects else
       f"39/39 types: schema const, signed shape, sig-kind, ward allow-list, module, caps consistent")
