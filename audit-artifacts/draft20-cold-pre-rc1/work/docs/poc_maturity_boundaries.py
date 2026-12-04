#!/usr/bin/env python3
"""DOCS-02 PoC: the maturity / release-boundary documents do not say one consistent thing about what
`v1.0.0-rc1` freezes, what `v1.0.0` additionally needs, and which open items are post-1.0.

Mechanical checks (all read-only):
  1. `chain-tested` has two different definitions: SPEC-00 §5.1(4) "regtest and/or mainnet" (already met by
     conformance/traces-regtest/, yet every header says `vectors`) vs CONFORMANCE §4 "production/mainnet ...
     across both independent implementations".
  2. ADR-036 says the decided OQ-010..015 constants still allow "empirical mainnet calibration before
     chain-tested maturity", while OPEN-QUESTIONS §2 calls them "Promoted & Locked for v1.0".
  3. No slice document defines the v1.0.0 (final) gate or what may change between rc1 and v1.0.0:
     the bare tag `v1.0.0` (no suffix) occurs nowhere; SPEC-00 §5.1(5) says "Once v1.0 freezes" without a tag.
  4. Open items are not classified rc1-blocking / 1.0-blocking / post-1.0 in the "authoritative registry"
     (OPEN-QUESTIONS §1 has no such column); the ADR record classifies the same OQ differently
     (OQ-004: ADR-007 "Deferred to v2 / SLIP" vs OPEN-QUESTIONS `open`; OQ-002: index "Open" vs ADR-027 "Deferred").
  5. The rc1 gate's `normative_tree_sha256` (release.yml) pins profiles/drafts/ (non-normative) but not
     CONFORMANCE.md / OPEN-QUESTIONS.md, so the conformance contract and the open-item list are not frozen by it.
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import subprocess
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


ap = argparse.ArgumentParser()
ap.add_argument("--repo")
args = ap.parse_args()
REPO = Path(args.repo).resolve() if args.repo else find_repo(Path(__file__).resolve().parent)


def lines(rel: str) -> list[str]:
    return (REPO / rel).read_text(encoding="utf-8").splitlines()


def cite(rel: str, needle: str, before: int = 60, after: int = 160) -> int:
    for n, line in enumerate(lines(rel), 1):
        i = line.find(needle)
        if i >= 0:
            print(f"    {rel}:{n}: ...{line[max(0, i - before):i + len(needle) + after]}...")
            return n
    print(f"    [missing] {rel}: {needle!r}")
    return 0


res = {}
print("== 1. Two definitions of `chain-tested`")
n1 = cite("spec/SPEC-00-architecture.md", "`chain-tested` — end-to-end verified on Namecoin regtest and/or mainnet.", 0, 0)
n2 = cite("CONFORMANCE.md", "and qualified under production/mainnet conditions across both independent implementations", 200, 0)
obs = json.loads((REPO / "conformance/traces-regtest/observed-traces.json").read_text(encoding="utf-8"))
ntr = len([k for k in obs if re.match(r"trace_0\d_", k)]) if isinstance(obs, dict) else 0
print(f"    observed-traces.json: chain={obs.get('chain')!r}, spec_version={obs.get('spec_version')!r}")
hdr = [(f, l) for f in sorted(glob.glob(str(REPO / "spec/SPEC-0*.md"))) for l in lines(str(Path(f).relative_to(REPO)))[:8] if "Evidence / Maturity" in l]
levels = sorted({re.search(r"`(prose|vectors|dual-impl|chain-tested)`", l).group(1) for _, l in hdr})
print(f"    conformance/traces-regtest/observed-traces.json: {ntr} live regtest traces; spec header maturity levels used: {levels}")
res[1] = bool(n1 and n2 and ntr >= 9 and "chain-tested" not in levels)

print("== 2. 'decided / locked' constants vs 'calibration before chain-tested'")
a = cite("decisions/" + Path(glob.glob(str(REPO / "decisions/ADR-036-*.md"))[0]).name,
         "allowing empirical mainnet calibration before `chain-tested` maturity", 120, 0)
b = cite("OPEN-QUESTIONS.md", "## 2. Decided Numeric Constants (Promoted & Locked for v1.0)", 0, 0)
res[2] = bool(a and b)

print("== 3. No definition of the v1.0.0 (final) gate / rc1 -> v1.0.0 change policy")
docs = (["README.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "SLIP-TEMPLATE.md", "profiles/README.md", "vectors/RUNNERS.md",
         "guides/GUIDE-01-custody-and-signers.md", "decisions/README.md"]
        + [str(Path(p).relative_to(REPO)) for p in sorted(glob.glob(str(REPO / "spec/*.md")) + glob.glob(str(REPO / "decisions/ADR-*.md")))])
bare, rc1 = [], []
for rel in docs:
    for n, line in enumerate(lines(rel), 1):
        if re.search(r"v1\.0\.0(?![-.\w])", line):
            bare.append(f"{rel}:{n}")
        if "rc1" in line:
            rc1.append(f"{rel}:{n}")
print(f"    occurrences of the bare release tag `v1.0.0` (final) in {len(docs)} docs: {bare or 'NONE'}")
print(f"    occurrences of `rc1`: {rc1}")
n3 = cite("spec/SPEC-00-architecture.md", "Once v1.0 freezes, changes follow a three-tier governance process", 60, 0)
res[3] = (not bare) and bool(n3)

print("== 4. Open items not classified by release boundary; ADR record classifies them inconsistently")
oq_hdr = cite("OPEN-QUESTIONS.md", "| ID | Owning Spec | Status | Topic | Current Safe Fallback / Blocking Scope |", 0, 0)
c1 = cite("OPEN-QUESTIONS.md", "| `OQ-004` | `SPEC-03 §4` (`SL-IDEN-009`) | `open` |", 0, 40)
c2 = cite("decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md", "(`OQ-004` `.well-known` / DNSSEC domain binding: `Deferred to v2 / SLIP`)", 20, 0)
c3 = cite("decisions/README.md", "`Accepted (v1.0)` · `Open OQ-002`", 120, 10)
c4 = cite("decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md", "`Deferred to v2 / SLIP`, `OQ-002`", 80, 0)
c5 = cite("OPEN-QUESTIONS.md", "mainnet propagation remain open before `chain-tested` maturity", 120, 0)
res[4] = bool(oq_hdr and c1 and c2 and c3 and c4 and c5)

print("== 5. Files pinned by the rc1 gate's normative_tree_sha256 (release.yml)")
yml = (REPO / ".github/workflows/release.yml").read_text(encoding="utf-8")
m = re.search(r'\["git", "ls-files", "-z", (.*?)\]', yml)
paths = re.findall(r'"([^"]+)"', m.group(1)) if m else []
tracked = subprocess.check_output(["git", "-C", str(REPO), "ls-files", *paths], text=True).split()
drafts = [t for t in tracked if t.startswith("profiles/drafts/")]
print(f"    pathspecs: {paths}")
print(f"    pinned files: {len(tracked)}; of which profiles/drafts/ (non-normative): {len(drafts)}; "
      f"CONFORMANCE.md pinned: {'CONFORMANCE.md' in tracked}; OPEN-QUESTIONS.md pinned: {'OPEN-QUESTIONS.md' in tracked}")
res[5] = bool(paths) and len(drafts) > 0 and "CONFORMANCE.md" not in tracked and "OPEN-QUESTIONS.md" not in tracked

print("\nper-item:", res)
if all(res.values()):
    print("CONFIRMED: the frozen maturity documents define `chain-tested` two ways, let 'locked' constants be recalibrated "
          "before chain-tested, never define the v1.0.0 gate or the rc1->v1.0.0 change policy, classify open items "
          "inconsistently, and the rc1 tree pin covers profiles/drafts/ but not CONFORMANCE.md / OPEN-QUESTIONS.md")
    sys.exit(0)
print(f"NOT REPRODUCED: {[k for k, v in res.items() if not v]}")
sys.exit(1)
