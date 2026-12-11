#!/usr/bin/env python3
"""Slice F / claim 1: header & release-label coherence across the 41 pinned normative files
(list parsed from CONFORMANCE.md §4.1 item 1) and the non-normative docs.

Usage: python3 -I check_headers.py [REPO_ROOT]
Prints a tally; ends with RESULT: REFUTED (no header defect) or RESULT: CONFIRMED (defect list).
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")
BARE = "1.0.0-draft.27"
TAG = "v" + BARE
defects = []

conf = (ROOT / "CONFORMANCE.md").read_text("utf-8").splitlines()
# §4.1 item 1: the line after "1. **Exact Pinned 41-File Normative Corpus"
idx = next(i for i, l in enumerate(conf) if l.startswith("1. **Exact Pinned 41-File Normative Corpus"))
pinned = re.findall(r"`([^`]+)`", conf[idx + 1])
print(f"[pinned list] CONFORMANCE.md:{idx + 2} -> {len(pinned)} entries; sorted={pinned == sorted(pinned)}; unique={len(set(pinned)) == len(pinned)}")
if len(pinned) != 41 or pinned != sorted(pinned):
    defects.append("pinned list not 41 sorted entries")

# Compare the pinned list against the actual tree categories
actual = sorted(
    [p.relative_to(ROOT).as_posix() for p in (ROOT / "spec").glob("*.md")]
    + [p.relative_to(ROOT).as_posix() for p in (ROOT / "schemas").glob("*.schema.json")]
    + [p.relative_to(ROOT).as_posix() for p in (ROOT / "registry").glob("*.json")]
    + [p.relative_to(ROOT).as_posix() for p in (ROOT / "conformance" / "schemas").glob("*.schema.json")]
    + [p.relative_to(ROOT).as_posix() for p in (ROOT / "profiles").glob("PROFILE-*.md")]
    + ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
)
print(f"[tree] candidate normative files on disk: {len(actual)}; equal to pinned list: {actual == pinned}")
if actual != pinned:
    defects.append(f"pinned list != tree: missing={sorted(set(actual)-set(pinned))} extra={sorted(set(pinned)-set(actual))}")

MD_VERSION = re.compile(r"^- \*\*Version:\*\* `([^`\n]+)`$", re.M)
MD_STATUS = re.compile(r"^- \*\*Status:\*\* (.*)$", re.M)
MD_MATURITY = re.compile(r"^- \*\*Evidence / Maturity:\*\*[ \t]+`([^`\n]+)`(?: \(([^)\n]+)\))?$", re.M)
MD_MATURITY_ANY = re.compile(r"^- \*\*Evidence / Maturity:\*\*(.*)$", re.M)

tally = {"md_version_ok": 0, "md_status_decided": 0, "md_no_status": [], "maturity": {}, "registry_ok": 0, "schema_id_ok": 0}
for rel in pinned:
    p = ROOT / rel
    text = p.read_text("utf-8")
    if rel.endswith(".md"):
        vs = MD_VERSION.findall(text)
        if vs == [BARE]:
            tally["md_version_ok"] += 1
        else:
            defects.append(f"{rel}: Version lines {vs}")
        st = MD_STATUS.findall(text)
        if not st:
            tally["md_no_status"].append(rel)
        elif st[0].startswith("`decided`"):
            tally["md_status_decided"] += 1
        else:
            defects.append(f"{rel}: Status {st}")
        mats = MD_MATURITY_ANY.findall(text)
        if rel.startswith("spec/") or rel.startswith("profiles/PROFILE-"):
            m = MD_MATURITY.findall(text)
            if len(m) != 1 or len(mats) != 1:
                defects.append(f"{rel}: maturity lines strict={m} any={mats}")
            else:
                tally["maturity"][rel] = m[0][0]
        elif mats:
            print(f"  note: {rel} carries a maturity line: {mats}")
        # any other bare-version occurrences (gate fails closed on them for draft tags)
        extra = text.count(BARE) - len(vs) - (1 if rel == "vectors/RUNNERS.md" else 0)
        if extra:
            defects.append(f"{rel}: {extra} extra occurrences of {BARE}")
        if rel == "vectors/RUNNERS.md":
            l1 = text.splitlines()[0]
            ok = l1 == f"# SealLink Conformance Vector Runner Contract (`{TAG}`)"
            print(f"[RUNNERS line 1] {l1!r} ok={ok}")
            if not ok:
                defects.append("RUNNERS line 1")
    elif rel.startswith("registry/"):
        doc = json.loads(text)
        n_lines = len(re.findall(r'^\s*"version"\s*:\s*"' + re.escape(BARE) + r'",?$', text, re.M))
        if doc.get("version") == BARE and n_lines == 1 and text.count(BARE) == 1:
            tally["registry_ok"] += 1
        else:
            defects.append(f"{rel}: version={doc.get('version')!r} lines={n_lines} occurrences={text.count(BARE)}")
    elif rel.endswith(".schema.json"):
        doc = json.loads(text)
        exp = f"https://seallink.org/releases/{TAG}/{rel}"
        ids = re.findall(r'"\$id"\s*:\s*"https://seallink\.org/releases/[^"]*"', text)
        if doc.get("$id") == exp and len(ids) == 1:
            tally["schema_id_ok"] += 1
        else:
            defects.append(f"{rel}: $id={doc.get('$id')!r} root-like-ids={len(ids)}")
        refs_q = text.count(f'"https://seallink.org/releases/{TAG}/schemas/')
        refs_any = text.count(f"https://seallink.org/releases/{TAG}/schemas/")
        others = len(re.findall(r"https://seallink\.org/releases/v(?!" + re.escape(BARE) + r"/)", text))
        if rel.startswith("conformance/"):
            print(f"[conformance schema] {rel}: quoted $ref-prefix count={refs_q} (unquoted {refs_any}); foreign release URLs={others}")
        elif refs_q != (1 if rel.startswith("schemas/") else 0) or others:
            # schemas/*: the only occurrence must be the root $id (its own /schemas/ path)
            defects.append(f"{rel}: release-URL occurrences quoted={refs_q} foreign={others}")

print(f"[md] Version == `{BARE}` exactly once: {tally['md_version_ok']}/14")
print(f"[md] Status `decided`: {tally['md_status_decided']}/14; without Status line: {tally['md_no_status']}")
vals = {}
for rel, v in tally["maturity"].items():
    vals.setdefault(v, []).append(rel)
print(f"[md] Evidence / Maturity: { {k: len(v) for k, v in vals.items()} } -> {vals}")
if sorted(vals.get("prose", [])) != ["spec/SPEC-00-architecture.md"] or len(vals.get("vectors", [])) != 10:
    defects.append(f"maturity distribution {vals}")
print(f"[registry] top-level version == {BARE} (single line, single occurrence): {tally['registry_ok']}/10")
print(f"[schema] root $id under https://seallink.org/releases/{TAG}/: {tally['schema_id_ok']}/17")

# Non-normative docs: current-version claims
print("\n[non-normative version strings]")
nn = ["README.md", "guides/GUIDE-01-custody-and-signers.md", "decisions/README.md", "profiles/README.md",
      "profiles/drafts/README.md", "SLIP-TEMPLATE.md", "archive/rule-inventory.md",
      "conformance/traces-regtest/README.md", "conformance/p2a-regtest/README.md"]
nn += sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "profiles" / "drafts").glob("PROFILE-*.md"))
for rel in nn:
    t = (ROOT / rel).read_text("utf-8")
    cur = t.count(BARE)
    stale = sorted(set(re.findall(r"1\.0\.0-draft\.(\d+)", t)) - {"27"}, key=int)
    head = [l for l in t.splitlines()[:6] if re.search(r"Version|Baseline", l)]
    print(f"  {rel}: '{BARE}' x{cur}; other 1.0.0-draft.N labels: {stale}; header: {head[:1]}")
reg = json.loads((ROOT / "profiles/drafts/registry/payment-schemes.json").read_text("utf-8"))
print(f"  profiles/drafts/registry/payment-schemes.json: version={reg.get('version')!r}")

print("\nDEFECTS:" if defects else "\nDEFECTS: none")
for d in defects:
    print("  -", d)
print("RESULT: CONFIRMED" if defects else "RESULT: REFUTED")
