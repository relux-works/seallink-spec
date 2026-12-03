#!/usr/bin/env python3
"""Mechanical checker (docs slice): SL-* rule IDs.

Extracts every rule declaration (ID, state, path:line) from spec/ + profiles/ with the same
grammar speclint uses (table row `| `SL-X-NNN` | `state` |` or a parenthesised group
`(`SL-X-NNN`, `decided|open`)`), then cross-checks:
  * archive/rule-inventory.md status column,
  * OPEN-QUESTIONS.md (rule -> OQ mapping, OQ status),
  * every other reference to an SL-* id anywhere in the tree (ADRs, README, CONFORMANCE, GUIDE,
    RUNNERS, registries, schemas, vectors' `rules` arrays, tools) for phantom ids.
Read-only. Prints a report; exit code 0 always (it is a census tool, not a PoC).
"""
import json
import pathlib
import re
import sys
import argparse


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)

RID = re.compile(r"`(SL-[A-Z]+-\d{3})`")
RID_BARE = re.compile(r"\b(SL-[A-Z]+-\d{3})\b")

normative = sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted((ROOT / "profiles").glob("PROFILE-*.md"))

decl = {}  # rid -> list[(state, loc, line)]
for path in normative:
    rel = str(path.relative_to(ROOT))
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|\s*`?(decided|open)?`?", line)
        if m:
            decl.setdefault(m.group(1), []).append((m.group(2), f"{rel}:{n}", line[:160]))
        for grp in re.findall(r"\(([^()\n]+?)\)", line):
            sm = re.search(r",\s*`(decided|open)`", grp)
            if sm:
                for rid in RID.findall(grp):
                    if not (m and m.group(1) == rid):
                        decl.setdefault(rid, []).append((sm.group(1), f"{rel}:{n}", grp[:160]))

print(f"declared rule ids: {len(decl)}")
by_state = {}
for rid, ds in decl.items():
    for st, loc, _ in ds:
        by_state.setdefault(st, []).append(rid)
print({k: len(v) for k, v in by_state.items()})
multi = {r: d for r, d in decl.items() if len(d) > 1}
print(f"declared more than once: {len(multi)}")
for r, d in sorted(multi.items()):
    print("  ", r, d)
opens = sorted(r for r, d in decl.items() if any(s == "open" for s, _, _ in d))
print("OPEN rules in normative text:")
for r in opens:
    print("  ", r, decl[r])

# inventory
inv = {}
inv_path = ROOT / "archive" / "rule-inventory.md"
for n, line in enumerate(inv_path.read_text(encoding="utf-8").splitlines(), 1):
    m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|\s*`(decided|open)`\s*\|(.*)", line)
    if m:
        inv[m.group(1)] = (m.group(2), f"archive/rule-inventory.md:{n}", m.group(3)[:200])
print(f"\ninventory rows: {len(inv)}")
print("missing in inventory:", sorted(set(decl) - set(inv)))
print("extra in inventory:", sorted(set(inv) - set(decl)))
print("STATE MISMATCH spec vs inventory:")
for r in sorted(decl):
    if r in inv:
        st_spec = {s for s, _, _ in decl[r]}
        if inv[r][0] not in st_spec:
            print("  ", r, "spec:", decl[r], "inventory:", inv[r][:2])

# OPEN-QUESTIONS
oq_path = ROOT / "OPEN-QUESTIONS.md"
print("\nOPEN-QUESTIONS rows:")
oq_rules = {}
for n, line in enumerate(oq_path.read_text(encoding="utf-8").splitlines(), 1):
    m = re.match(r"^\|\s*`(OQ-\d{3})`\s*\|(.*)", line)
    if m:
        rids = RID.findall(line)
        st = re.findall(r"`(open|decided|provisional)`", line)
        st2 = re.findall(r"— `(decided|open|provisional)`", line)
        print(f"  {m.group(1)} line {n}: rules={rids} states={st or st2}")
        for r in rids:
            oq_rules.setdefault(r, []).append((m.group(1), (st or st2 or ['?'])[0], n))
print("open rules without an OQ row naming them:", [r for r in opens if r not in oq_rules])
print("OQ rows marked open whose rule is not `open` in spec:")
for r, lst in sorted(oq_rules.items()):
    for oq, st, n in lst:
        spec_states = {s for s, _, _ in decl.get(r, [])}
        if st == "open" and "open" not in spec_states:
            print("  ", oq, r, "spec states:", spec_states, f"OPEN-QUESTIONS.md:{n}")
        if st == "decided" and "open" in spec_states:
            print("   (decided OQ on open rule)", oq, r, "spec states:", spec_states, f"OPEN-QUESTIONS.md:{n}")

# phantom references everywhere
print("\nPhantom rule-id references (not declared in spec/profiles):")
scan = []
for pat in ("*.md", "decisions/*.md", "guides/*.md", "archive/*.md", "profiles/*.md", "profiles/drafts/*.md",
            "spec/*.md", "vectors/*.md", "conformance/**/*.md", "registry/*.json", "schemas/*.json",
            "conformance/schemas/*.json", "conformance/*.json", "tools/*.py", ".github/workflows/*.yml",
            "profiles/drafts/registry/*.json"):
    scan += sorted(ROOT.glob(pat))
seen_phantom = {}
for path in scan:
    rel = str(path.relative_to(ROOT))
    if rel == "CHANGELOG.md":
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        continue
    for n, line in enumerate(text.splitlines(), 1):
        for rid in RID_BARE.findall(line):
            if rid not in decl:
                seen_phantom.setdefault(rid, []).append(f"{rel}:{n}")
for rid, locs in sorted(seen_phantom.items()):
    print("  ", rid, len(locs), locs[:6])

# rule-id ranges like `SL-WIRE-001`..`SL-WIRE-009` or SL-GRNT-004/009..012
print("\nRange references whose endpoints are undeclared:")
for path in scan:
    rel = str(path.relative_to(ROOT))
    if rel == "CHANGELOG.md":
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        continue
    for n, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"`(SL-[A-Z]+)-(\d{3})((?:[/.]+\d{3})+)`", line):
            pre = m.group(1)
            nums = [m.group(2)] + re.findall(r"\d{3}", m.group(3))
            for x in nums:
                if f"{pre}-{x}" not in decl:
                    print("  ", rel, n, m.group(0))

# vectors: rules arrays
print("\nVector rule references:")
for vp in sorted((ROOT / "vectors").glob("*.json")):
    data = json.loads(vp.read_text(encoding="utf-8"))
    found = {}

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("rule", "rules", "rule_id", "rule_ids", "violated_rule"):
                    vals = v if isinstance(v, list) else [v]
                    for x in vals:
                        if isinstance(x, str):
                            for rid in RID_BARE.findall(x):
                                found[rid] = found.get(rid, 0) + 1
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(data)
    ph = sorted(r for r in found if r not in decl)
    print(f"  {vp.name}: {len(found)} distinct rule ids referenced; phantom={ph}")
    if vp.name in ("security-conformance.json", "refusal-coverage-matrix.json"):
        cov = set(found)
        globals().setdefault("VEC_COV", set()).update(cov)
    else:
        globals().setdefault("VEC_COV", set()).update(found)
never = sorted(set(decl) - globals().get("VEC_COV", set()))
print(f"\nDeclared rules never referenced by any vector `rules` key: {len(never)}")
print("  ", never)
