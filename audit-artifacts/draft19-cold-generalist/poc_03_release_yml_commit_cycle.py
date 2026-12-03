#!/usr/bin/env python3
"""
PoC 03 (BLOCKER): `.github/workflows/release.yml` RC/Final Dual-Implementation Gate
Contains a Mathematically Impossible Git Commit-Hash Self-Reference Cycle.

Lines 42-43 check out `TAG_COMMIT` (`git checkout --detach "${TAG_COMMIT}"`).
Lines 73-77 read `conformance/independent-verification.json` FROM THAT SAME `TAG_COMMIT`
working tree and require `doc.get("commit") == TAG_COMMIT`.

Because Git's commit hash is `SHA1("commit <len>\0tree <tree_sha> ...")` and `<tree_sha>`
commits to the exact blob SHA-1 of `conformance/independent-verification.json`, requiring
the file inside commit `C` to contain `"commit": C` requires a cryptographic SHA-1
fixed-point/preimage — mathematically impossible to satisfy for `v1.0.0-rc1` or `v1.0.0`.

Also notes the tag-regex mismatch (`-rc[0-9]+` rejects `-rc.1` dot-style tags despite
`-draft.19` using dot-style prerelease tags).

Citations:
  - .github/workflows/release.yml:42-43, 69-88
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def main() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    lines = text.splitlines()

    print("=== PoC 03: .github/workflows/release.yml RC/Final Commit-Hash Circularity ===")
    for idx in (41, 42, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78):
        print(f"  release.yml:{idx + 1}: {lines[idx]}")

    # Extract exact regex and python check from workflow
    assert 'git checkout --detach "${TAG_COMMIT}"' in text
    assert "if doc.get(\"tag\") != tag or doc.get(\"commit\") != commit:" in text
    m_re = re.search(r'=~\s+(\^v\[0-9\]\+[^\s]+-rc[^\s]+)\s+\]\]', text)
    assert m_re is not None
    rc_regex = m_re.group(1)
    print(f"\n  Extracted RC/Final gate regex: {rc_regex}")
    print(f"  Matches 'v1.0.0-rc1' : {bool(re.match(rc_regex, 'v1.0.0-rc1'))}")
    print(f"  Matches 'v1.0.0'     : {bool(re.match(rc_regex, 'v1.0.0'))}")
    print(f"  Matches 'v1.0.0-rc.1': {bool(re.match(rc_regex, 'v1.0.0-rc.1'))} (dot-style prerelease bypassed!)")

    # Demonstrate in an isolated temporary git repository that committing ANY predicted
    # commit hash C into conformance/independent-verification.json changes the resulting
    # commit SHA to C' != C (unless you break SHA-1 fixed-point resistance).
    with tempfile.TemporaryDirectory(prefix="sl-poc03-git-") as td:
        repo = Path(td)
        env = {
            "GIT_AUTHOR_NAME": "Audit",
            "GIT_AUTHOR_EMAIL": "audit@example.invalid",
            "GIT_COMMITTER_NAME": "Audit",
            "GIT_COMMITTER_EMAIL": "audit@example.invalid",
            "GIT_AUTHOR_DATE": "1800000000 +0000",
            "GIT_COMMITTER_DATE": "1800000000 +0000",
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
        }
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
        conf = repo / "conformance"
        conf.mkdir()
        iv_path = conf / "independent-verification.json"

        # Step 1: Commit a placeholder to learn commit SHA C1
        iv_path.write_text(json.dumps({"tag": "v1.0.0-rc1", "commit": "0" * 40, "implementations": ["go", "rust"]}), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "rc1"], cwd=repo, check=True, env=env)
        c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True, env=env).strip()

        # Step 2: Amend the file with `"commit": c1` -> Git produces a brand-new commit hash c2 != c1!
        iv_path.write_text(json.dumps({"tag": "v1.0.0-rc1", "commit": c1, "implementations": ["go", "rust"]}), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, env=env)
        subprocess.run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo, check=True, env=env)
        c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True, env=env).strip()

        doc = json.loads(iv_path.read_text(encoding="utf-8"))
        gate_passed = doc.get("tag") == "v1.0.0-rc1" and doc.get("commit") == c2
        print(f"\n  Attempted embedded commit : {c1}")
        print(f"  Actual resulting TAG_COMMIT: {c2}")
        print(f"  release.yml gate passes?   : {gate_passed}")
        assert c1 != c2 and not gate_passed

    print("  CONFIRMED: release.yml RC/Final gate requires a SHA-1 commit fixed point and blocks v1.0.0-rc1 & v1.0.0!")


if __name__ == "__main__":
    main()
