#!/usr/bin/env python3
"""PoC (TOOL-05): deploy-site.yml's manual `workflow_dispatch` path (empty `version`) picks the "latest"
release with `git tag --list 'v*' --sort=-v:refname | head -n 1`. Git's version sort orders a pre-release
suffix AFTER the bare version, so once `v1.0.0` exists the production site is rebuilt from an RC/draft tag.
Runs the exact command (extracted from the workflow) in a throw-away repository. Run from repo root.
"""
import re, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
wf = (ROOT / ".github/workflows/deploy-site.yml").read_text(encoding="utf-8")
m = re.search(r"TAG=\$\((git tag --list 'v\*' --sort=-v:refname \| head -n 1)", wf)
if not m:
    print("NOT REPRODUCED: latest-tag command not found in deploy-site.yml"); sys.exit(1)
cmd = m.group(1)
with tempfile.TemporaryDirectory() as d:
    run = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True, text=True).stdout
    run("git", "init", "-q")
    run("git", "-c", "user.email=a@b", "-c", "user.name=x", "commit", "-q", "--allow-empty", "-m", "x")
    for t in ("v1.0.0-draft.17", "v1.0.0-draft.18", "v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0"):
        run("git", "tag", t)
    picked = subprocess.run(cmd, shell=True, cwd=d, capture_output=True, text=True).stdout.strip()
    order = subprocess.run("git tag --list 'v*' --sort=-v:refname", shell=True, cwd=d, capture_output=True, text=True).stdout.split()
print(f"deploy-site.yml latest-tag command: {cmd}")
print(f"tags (descending as git sorts them): {order}")
print(f"selected for production deploy: {picked}")
if picked != "v1.0.0":
    print(f"CONFIRMED: with v1.0.0 published, a version-less workflow_dispatch deploys {picked} instead of v1.0.0")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
