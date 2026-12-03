#!/usr/bin/env python3
"""DOCS PoC: rule STATES and decided-constant status disagree across spec / rule inventory / OPEN-QUESTIONS, and
the "complete per-rule conformance index" restates superseded normative facts.

Claims (all mechanical; both sides printed with path:line)
-----------------------------------------------------------
A. `SL-LDGR-008` (freshness: LAG / S / K / tip-age).  spec/SPEC-02 §4 declares it `decided`; OPEN-QUESTIONS.md §2
   marks OQ-010..013 `decided` ("Promoted & Locked"); but
     - spec/SPEC-02-ledger-and-names.md:4 (document Status) still says rules are decided "except provisional
       freshness constants ... marked `open` in OPEN-QUESTIONS.md";
     - archive/rule-inventory.md:62 lists the rule as `open` ("constants `open`: OQ-010..013"), and :196 repeats it;
     - README.md:62, OPEN-QUESTIONS.md:1/4 and decisions/README.md:116 still advertise "provisional" constants.
   SL-ARCH-010 item 3 gives `open` operational meaning ("readers MUST fail closed on any unprofiled open construct").
B. Which rules are `open`?  Three answers: the spec's state token (1 rule), the inventory (6 rules), and
   OPEN-QUESTIONS §1 (6 rows, a different set: OQ-007 names `SL-LDGR-004`, which is plain `decided` everywhere).
C. The inventory ("mechanically validated by tools/speclint.py" - only ids and refusal codes are) restates
   superseded facts: grant `max_bytes` 65536 (now 131072), a "5-subphase" 0x13 automaton (now 6, with Phase 2b),
   a `recovery_delayed_transfer` ScriptPolicy template (exists nowhere), 71 case-fold aliases (schema: 87).
"""
import argparse
import json
import pathlib
import re
import sys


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


def L(rel):
    return (ROOT / rel).read_text(encoding="utf-8").splitlines()


def cite(rel: str, pat: str, before: int = 50, after: int = 170, first_only: bool = False) -> list[int]:
    out = []
    for n, line in enumerate(L(rel), 1):
        m = re.search(pat, line)
        if m:
            print(f"  {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            out.append(n)
            if first_only:
                break
    return out


RID = re.compile(r"`(SL-[A-Z]+-\d{3})`")
decl = {}
for path in sorted((ROOT / "spec").glob("SPEC-*.md")) + sorted((ROOT / "profiles").glob("PROFILE-*.md")):
    rel = str(path.relative_to(ROOT))
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|\s*`(decided|open)`", line)
        if m:
            decl[m.group(1)] = (m.group(2), f"{rel}:{n}", "")
        for grp in re.findall(r"\(([^()\n]+?)\)", line):
            sm = re.search(r",\s*`(decided|open)`(.*)", grp)
            if sm:
                for rid in RID.findall(grp):
                    decl.setdefault(rid, (sm.group(1), f"{rel}:{n}", sm.group(2).strip()))
inv = {}
for n, line in enumerate(L("archive/rule-inventory.md"), 1):
    m = re.match(r"^\|\s*`(SL-[A-Z]+-\d{3})`\s*\|\s*`(decided|open)`\s*\|(.*?)\|", line)
    if m:
        inv[m.group(1)] = (m.group(2), n, m.group(3).strip())
oq = {}
for n, line in enumerate(L("OPEN-QUESTIONS.md"), 1):
    m = re.match(r"^\|\s*`(OQ-\d{3})`\s*\|", line)
    if m:
        st = "decided" if "— `decided`" in line else ("open" if re.search(r"\|\s*`open`", line) else "?")
        oq[m.group(1)] = (st, n, RID.findall(line))

print("== A. SL-LDGR-008 / OQ-010..013")
a1 = cite("spec/SPEC-02-ledger-and-names.md", r"\(`SL-LDGR-008`, `decided`\)", 60, 5)
a2 = cite("spec/SPEC-02-ledger-and-names.md", r"except provisional freshness constants", 60, 80)
a3 = cite("archive/rule-inventory.md", r"`SL-LDGR-008` \| `open`", 2, 215)
a4 = cite("archive/rule-inventory.md", r"\*\(constants `open`: `OQ-010\.\.013`\)\*", 110, 5)
for k in ("OQ-010", "OQ-011", "OQ-012", "OQ-013", "OQ-014", "OQ-015"):
    print(f"  OPEN-QUESTIONS.md:{oq[k][1]}: {k} -> `{oq[k][0]}` (rules {oq[k][2]})")
a5 = cite("OPEN-QUESTIONS.md", r"^# SealLink Open Questions and Provisional Parameters", 0, 0)
a6 = cite("OPEN-QUESTIONS.md", r"provisional numeric constant", 60, 40)
a7 = cite("README.md", r"provisional numeric constants", 80, 40)
a8 = cite("decisions/README.md", r"provisional constants", 60, 80)
cite("spec/SPEC-00-architecture.md", r"`open` \(explicitly unresolved and tracked in `OPEN-QUESTIONS.md`; readers MUST fail closed", 20, 30)

print("\n== B. Which rules are `open`?")
spec_open = sorted(r for r, (st, _, _) in decl.items() if st == "open")
spec_hybrid = sorted(r for r, (st, _, tail) in decl.items() if st == "decided" and "`open`" in tail)
inv_open = sorted(r for r, (st, _, _) in inv.items() if st == "open")
oq_open_rules = sorted({r for k, (st, _, rs) in oq.items() if st == "open" for r in rs})
print(f"  spec/ state token `open`           : {spec_open}")
print(f"  spec/ `decided ... / open ...` hybrid: {spec_hybrid}")
for r in spec_open + spec_hybrid:
    print(f"      {decl[r][1]}: `{r}`, `{decl[r][0]}`{(' ' + decl[r][2][:90]) if decl[r][2] else ''}")
print(f"  archive/rule-inventory.md `open`   : {inv_open}")
print(f"  OPEN-QUESTIONS.md §1 `open` rows   : {oq_open_rules}")
only_inv = sorted(set(inv_open) - set(spec_open) - set(spec_hybrid))
only_oq = sorted(set(oq_open_rules) - set(inv_open))
for r in only_inv:
    print(f"  -> `open` ONLY in the inventory: {r} (archive/rule-inventory.md:{inv[r][1]}) vs {decl[r][1]} `{decl[r][0]}`")
for r in only_oq:
    k = next(k for k, (st, _, rs) in oq.items() if st == "open" and r in rs)
    print(f"  -> open OQ with no `open` rule anywhere: {k} (OPEN-QUESTIONS.md:{oq[k][1]}) names {r}: "
          f"{decl[r][1]} `{decl[r][0]}`, archive/rule-inventory.md:{inv[r][1]} `{inv[r][0]}`")
mismatch = sorted(r for r in decl if r in inv and inv[r][0] != decl[r][0])
print(f"  state token differs spec vs inventory for {len(mismatch)} rules: {mismatch}")

print("\n== C. Inventory restates superseded normative facts")
reg = {t["type"]: t for t in json.loads((ROOT / "registry" / "object-types.json").read_text(encoding="utf-8"))["types"]}
c1 = cite("archive/rule-inventory.md", r"Universal `seallink-grant/1` \(`<= 65536` bytes\)", 30, 10)
cite("spec/SPEC-06-grants-and-delegation.md", r"A `seallink-grant/1` \(`<= 131072` bytes", 0, 30)
print(f"  registry/object-types.json: seallink-grant/1 max_bytes = {reg['seallink-grant/1']['max_bytes']}")
c2 = cite("archive/rule-inventory.md", r"5-subphase deterministic automaton \(`1->2->3->4->4b`\)", 60, 10)
cite("spec/SPEC-04-origin-and-guardianship.md", r"Deterministic 6-subphase per-height order \(`1 -> 2 -> 2b -> 3 -> 4 -> 4b`", 5, 10)
c3 = cite("archive/rule-inventory.md", r"`recovery_delayed_transfer`", 150, 5)
common = json.loads((ROOT / "schemas" / "common.schema.json").read_text(encoding="utf-8"))
templates = set()


def walk(o):
    if isinstance(o, dict):
        t = o.get("template")
        if isinstance(t, dict) and "const" in t:
            templates.add(t["const"])
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)


walk(common)
print(f"  schemas/common.schema.json branch templates: {sorted(templates)}")
c4 = cite("archive/rule-inventory.md", r"71 Unicode case-fold aliases", 90, 20)
nv = json.loads((ROOT / "schemas" / "name-value.schema.json").read_text(encoding="utf-8"))
print(f"  schemas/name-value.schema.json propertyNames.not.enum: {len(nv['propertyNames']['not']['enum'])} aliases")
cite("spec/SPEC-03-identity-and-custody.md", r"all 87 Unicode simple case-fold and Latin ligature aliases", 30, 60)
cite("archive/rule-inventory.md", r"mechanically validated by `tools/speclint.py`", 40, 110)

ok = (a1 and a2 and a3 and a4 and a5 and a7 and all(oq[k][0] == "decided" for k in ("OQ-010", "OQ-011", "OQ-012", "OQ-013"))
      and "SL-LDGR-008" in only_inv and "SL-LDGR-004" in only_oq and c1 and c2 and c3 and c4
      and reg["seallink-grant/1"]["max_bytes"] == 131072 and "recovery_delayed_transfer" not in templates
      and len(nv["propertyNames"]["not"]["enum"]) == 87)
if ok:
    print("CONFIRMED: SL-LDGR-008/OQ-010..013 are `decided` in SPEC-02 §4 and OPEN-QUESTIONS §2 but `open`/'provisional' in the "
          "SPEC-02 status header, the rule inventory, README and decisions/README; the set of `open` rules differs between "
          "spec (1 + 4 hybrid), inventory (6) and OPEN-QUESTIONS (6, incl. OQ-007 -> decided SL-LDGR-004); the inventory "
          "also restates superseded facts (grant 65536 B, 5-subphase 0x13, recovery_delayed_transfer, 71 aliases)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
