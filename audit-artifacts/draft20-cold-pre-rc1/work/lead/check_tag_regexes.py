#!/usr/bin/env python3
"""Which tag names skip the rc1 Go+Rust gate? Evaluates the workflows' own regexes with bash `[[ =~ ]]` semantics.

Extracts from the audited tree:
  * the tag-validity regex of release.yml (`invalid release tag name`) and deploy-site.yml (`requires a valid semver release tag`);
  * the draft-exemption regex in front of the Go+Rust gate in release.yml and deploy-site.yml.
For each probe name prints: valid? gated? and flags any name that is accepted, skips the gate, and is not of the
exact form `vX.Y.Z-draft.N`.

Usage: python3 check_tag_regexes.py [--repo PATH]
Ends with `TAG-REGEX: n probe names, k accepted-but-ungated non-draft names` (exit 0 iff k == 0).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

PROBES = [
    "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0-rc.01", "v1.0.0-RC1", "v1.0.0", "v1.0.1", "v2.0.0", "v1.0.0-beta.1", "v1.0.0-final",
    "v1.0.0-rc1.draft.1", "v1.0.0-draft.21", "v1.0.0-draft.0", "v1.0.0-draft.020", "v1.0.0-draft.21.1", "v1.0.0-draft", "v1.0.0-draft.",
    "v1.0.0-draft.1-rc1", "v1.0.0-draftx.1", "v1.0.0-draft.1a", "v01.0.0-draft.1", "v1.0.0-.draft.1", "v1.0.0-draft..1",
    "v1.0.0-draft.1\n", "1.0.0-rc1", "v1.0.0-rc1 ", "v1.0.0+build.1", "v1.0.0-rc_1",
]


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def bash_match(rx: str, s: str) -> bool:
    cp = subprocess.run(["bash", "-c", 'if [[ "$1" =~ $2 ]]; then exit 0; else exit 1; fi', "_", s, rx])
    return cp.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    rel = (repo / ".github/workflows/release.yml").read_text()
    dep = (repo / ".github/workflows/deploy-site.yml").read_text()
    valid_rel = re.search(r'if \[\[ ! "\$\{TAG\}" =~ (\S+) \]\]; then\n\s*echo "ERROR: invalid release tag name', rel).group(1)
    valid_dep = re.search(r'if \[\[ ! "\$\{TAG\}" =~ (\S+) \]\]; then\n\s*echo "ERROR: deploy-site requires a valid semver', dep).group(1)
    draft_rel = re.findall(r'if \[\[ ! "\$\{TAG\}" =~ (\^v\[0-9\]\+.*?-draft.*?) \]\]; then', rel)[0]
    draft_dep = re.findall(r'if \[\[ ! "\$\{TAG\}" =~ (\^v\[0-9\]\+.*?-draft.*?) \]\]; then', dep)[0]
    print(f"release.yml validity : {valid_rel}\ndeploy-site validity : {valid_dep}\nrelease.yml draft-exemption (gate skipped when it matches): {draft_rel}\n"
          f"deploy-site draft-exemption: {draft_dep}\n")
    bad = []
    print(f"{'probe':24s} {'valid(rel)':10s} {'valid(dep)':10s} {'gate(rel)':10s} {'gate(dep)':10s}")
    for t in PROBES:
        v_r, v_d = bash_match(valid_rel, t), bash_match(valid_dep, t)
        g_r, g_d = not bash_match(draft_rel, t), not bash_match(draft_dep, t)
        exact_draft = re.fullmatch(r"v\d+\.\d+\.\d+-draft\.\d+", t) is not None
        flag = (v_r and not g_r and not exact_draft) or (v_d and not g_d and not exact_draft) or (g_r != g_d) or (v_r != v_d)
        if flag:
            bad.append(t)
        print(f"{t!r:24s} {str(v_r):10s} {str(v_d):10s} {('GATED' if g_r else 'skipped'):10s} {('GATED' if g_d else 'skipped'):10s} {'<-- !' if flag else ''}")
    print(f"\nTAG-REGEX: {len(PROBES)} probe names, {len(bad)} accepted-but-ungated non-draft names or release/deploy disagreements {bad}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
