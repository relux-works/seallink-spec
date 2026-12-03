#!/usr/bin/env python3
"""DOCS PoC: `conformance/floor.json` `mutation_min_kill_pct` (the D19-DEC-10B kill-rate floors) is read by nothing.

Claim
-----
* conformance/floor.json:2  - "Minimum monotonic conformance floors enforced by tools/speclint.py and
  tools/mutation_audit.py".
* conformance/floor.json:44-62 - `mutation_min_kill_pct` = full 100.0 x3, vectors_only verifier
  {all 99.0, boundary 99.5, logic 99.3, wrong-code 99.3, refusal-return 98.5}, vectors_only ref {all 24.0}.
* decisions/ADR-038:32 - floor.json "Enforces hard minimums on ... per-file mutation site & kill-rate floors (both
  full `100%` and `--vectors-only` `>= 99.0%` verifier) so regressions cannot hide behind deleted tests".
* CHANGELOG.md:19 - "added `--vectors-only` to `tools/mutation_audit.py` + `conformance/floor.json` + CI/Release".

Reality at the tag: no tool and no workflow reads `mutation_min_kill_pct`.  `tools/mutation_audit.py` loads only
`mutation_min_sites` and exits on `pct >= args.min_kill_pct` (CLI flag, default 100.0); `tools/speclint.py` checks
11 other floor keys.  The kill-rate thresholds that actually gate CI/Release are string literals in two workflow
matrices; the floor values `vectors_only.verifier.all = 99.0` and `vectors_only.ref.all = 24.0` have no job at all.
So the "monotonic floor" for the honest vectors-only oracle can be lowered by editing one YAML literal with
floor.json untouched (or floor.json can be edited with zero effect).

Scenario: purely mechanical - enumerate every consumer of floor.json keys in tools/, conformance/ and the workflows.
"""
import argparse
import ast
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

floor_path = ROOT / "conformance" / "floor.json"
floor = json.loads(floor_path.read_text(encoding="utf-8"))
floor_lines = floor_path.read_text(encoding="utf-8").splitlines()
ln = next(i for i, l in enumerate(floor_lines, 1) if '"mutation_min_kill_pct"' in l)
print(f"conformance/floor.json:2: {floor['description']}")
print(f"conformance/floor.json:{ln}: mutation_min_kill_pct = {json.dumps(floor['mutation_min_kill_pct'])}")

adr = "decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md"
for i, l in enumerate((ROOT / adr).read_text(encoding="utf-8").splitlines(), 1):
    m = re.search(r"kill-rate floors", l)
    if m:
        print(f"{adr}:{i}: ...{l[max(0, m.start() - 170):m.end() + 130]}...")

# every consumer of every floor key
consumers: dict[str, list[str]] = {k: [] for k in floor if k != "description"}
scan = sorted(ROOT.glob("tools/*.py")) + sorted(ROOT.glob("conformance/**/*.py")) + sorted(ROOT.glob(".github/workflows/*.yml"))
for p in scan:
    relp = str(p.relative_to(ROOT))
    for i, l in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        for k in consumers:
            if k in l:
                consumers[k].append(f"{relp}:{i}")
print("\nConsumers of each floor.json key (tools/*.py, conformance/**/*.py, .github/workflows/*.yml):")
for k, locs in consumers.items():
    print(f"   {k:28s} {len(locs)} reference(s) {locs[:3]}")

# what mutation_audit.py actually reads from floor.json and what decides its exit code
ma_src = (ROOT / "tools" / "mutation_audit.py").read_text(encoding="utf-8")
tree = ast.parse(ma_src)
fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_load_min_sites_floor")
keys_read = sorted({c.value for c in ast.walk(fn) if isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value.startswith("mutation_")})
exit_line = next(i for i, l in enumerate(ma_src.splitlines(), 1) if "return 0 if pct >= args.min_kill_pct else 1" in l)
floor_fns = sorted({n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and "floor.json" in ast.get_source_segment(ma_src, n)})
print(f"\ntools/mutation_audit.py:{fn.lineno}: _load_min_sites_floor() reads floor keys {keys_read}")
print(f"tools/mutation_audit.py: functions that touch floor.json at all: {floor_fns}")
print(f"tools/mutation_audit.py:{exit_line}: {ma_src.splitlines()[exit_line - 1].strip()}   <- CLI flag only")

# what the workflows hard-code
print("\nKill-rate thresholds that actually gate CI / Release (YAML literals):")
jobs_vo = set()
for wf in ("ci.yml", "release.yml"):
    wl = (ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8").splitlines()
    for i, l in enumerate(wl, 1):
        s = l.strip()
        is_step = s.startswith("run: python3 tools/mutation_audit.py")   # real job steps only (not release-notes prose)
        if s.startswith("min_pct:") or is_step:
            print(f"   .github/workflows/{wf}:{i}: {s[:190]}")
        if is_step and "--vectors-only" in s:
            jobs_vo.add((re.search(r"--target (\S+)", s).group(1), re.search(r"--mode (\S+)", s).group(1)))
print(f"   --vectors-only job steps (target, mode): {sorted(jobs_vo)} -> per-mode matrix only; no `--mode all`, no `--target ref`")
vo = floor["mutation_min_kill_pct"]["vectors_only"]
print(f"   floor values with NO enforcing job anywhere: vectors_only.verifier.all={vo['verifier']['all']}, vectors_only.ref.all={vo['ref']['all']}")

dead = not consumers["mutation_min_kill_pct"]
if dead and keys_read == ["mutation_min_sites"] and all(t == "verifier" and m != "all" for t, m in jobs_vo):
    print("CONFIRMED: floor.json mutation_min_kill_pct (100% full / 99.0-99.5% vectors-only verifier / 24% ref) is consumed by no "
          "tool or workflow; kill-rate gates live only as YAML literals, contrary to floor.json's own description and ADR-038")
    sys.exit(0)
print("NOT REPRODUCED: a consumer of mutation_min_kill_pct exists")
sys.exit(1)
