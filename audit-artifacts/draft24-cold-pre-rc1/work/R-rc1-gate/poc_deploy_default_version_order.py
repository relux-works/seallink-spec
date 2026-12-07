#!/usr/bin/env python3
"""PoC (slice R, draft.24, LOW): deploy-site.yml's workflow_dispatch default-version resolution still ranks tags with
`git -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname | head -n 1` (deploy-site.yml:69), i.e. the ordering
that draft.23 M-25 showed mis-ranks mixed RC spellings. D24-FIX-19 (CHANGELOG.md:30) claims it "replaced
`git --sort=-v:refname` with strict numeric RC tag ranking (`rc.10 > rc9`, ...) across `release.yml`,
`deploy-site.yml`, and `verify_rc1_gate.py`" - only the promotion pipeline (deploy-site.yml:154) was changed.

The verbatim `if/elif/else` TAG-resolution block of the audited deploy-site.yml (lines 64-70) is executed with
`bash -e` for a dispatch from main with an empty `version` input, against tag sets that contain mixed RC spellings,
and compared with the gate's own numeric ranking (`verify_rc1_gate.select_latest_rc_tag`).
CONFIRMED if the workflow picks a lower-numbered RC than the numeric ranking for at least one set.

Run from the repo root: /tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python -P -s \\
    audit-artifacts/draft24-cold-pre-rc1/work/R-rc1-gate/poc_deploy_default_version_order.py
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
AUDITED = "58ab5b5af4d1a8c1994647e9202e23e1111e4b3e"
WORK = Path("/tmp/claude-1001/s/511564478008/scratchpad/R/poc-deploy-order")


def main() -> int:
    try:
        dep = subprocess.run(["git", "-C", str(REPO), "show", f"{AUDITED}:.github/workflows/deploy-site.yml"], capture_output=True, text=True, check=True).stdout
        lines = dep.split("\n")
        i0 = next(i for i, ln in enumerate(lines) if ln.strip() == 'if [[ -n "${INPUT_VERSION}" ]]; then')
        i1 = next(i for i in range(i0, len(lines)) if lines[i].strip() == "fi")
        block = "\n".join(ln.strip() for ln in lines[i0:i1 + 1])
        print(f"deploy-site.yml:{i0 + 1}-{i1 + 1} (verbatim):\n{block}\n")
        gsrc = subprocess.run(["git", "-C", str(REPO), "show", f"{AUDITED}:tools/verify_rc1_gate.py"], capture_output=True, check=True).stdout
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        (WORK / "gate.py").write_bytes(gsrc)
        spec = importlib.util.spec_from_file_location("gate", str(WORK / "gate.py"))
        G = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(G)
        repo = WORK / "repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=x", "-c", "user.email=x@x", "-c", "commit.gpgsign=false", "commit", "-q",
                        "--allow-empty", "-m", "x"], check=True)
        wrong = 0
        for tags in (["v1.0.0-draft.24", "v1.0.0-rc9", "v1.0.0-rc.10"], ["v1.0.0-draft.24", "v1.0.0-rc1", "v1.0.0-rc.2"], ["v1.0.0-rc2", "v1.0.0-rc10"]):
            for t in subprocess.run(["git", "-C", str(repo), "tag"], capture_output=True, text=True).stdout.split():
                subprocess.run(["git", "-C", str(repo), "tag", "-d", t], capture_output=True, check=True)
            for t in tags:
                subprocess.run(["git", "-C", str(repo), "tag", t], check=True)
            env = dict(os.environ, INPUT_VERSION="", GITHUB_REF="refs/heads/main", GITHUB_REF_NAME="main")
            p = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", block + '\necho "TAG=${TAG}"'], cwd=str(repo), env=env, capture_output=True, text=True)
            got = p.stdout.strip().split("TAG=")[-1]
            want = G.select_latest_rc_tag("v1.0.0", tags)
            bad = got != want
            wrong += bad
            print(f"tags={tags}: deploy-site default TAG={got!r}; numeric ranking (gate --select-rc-tag)={want!r}{'  <-- superseded RC chosen' if bad else ''}")
        if wrong:
            print(f"RESULT: CONFIRMED -- deploy-site.yml:{i0 + 1}-{i1 + 1} default version picks a superseded RC in {wrong}/3 mixed-spelling sets (rc9 over rc.10, rc1 over rc.2)")
            return 0
        print("RESULT: NOT-CONFIRMED -- default version resolution matches numeric RC ranking")
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
