#!/usr/bin/env python3
"""PoC B-06 (BLOCKER): Cryptographic SHA-1 Fixed-Point Deadlock + `-rc.1` Regex Bypass
in the v1.0.0-rc1 Independent Verification Release Gate (D19-DEC-10C).

Proves:
  1. `.github/workflows/release.yml:43,69-88` checks out TAG_COMMIT, reads
     `conformance/independent-verification.json` FROM INSIDE TAG_COMMIT, and requires
     `doc["commit"] == TAG_COMMIT` — a Git SHA-1 fixed point impossible to construct!
  2. Regex `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$` is bypassed completely by SemVer dot-form
     `v1.0.0-rc.1` (matching `v1.0.0-draft.19`), and is absent from `deploy-site.yml`.

Refs:
  - .github/workflows/release.yml:42-43, 68-88
  - .github/workflows/deploy-site.yml

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _extract_rc_regex(workflow_text: str) -> str:
    m = re.search(r'if \[\[ "\$\{TAG\}" =~ (\^[^ ]+\$) \]\]; then', workflow_text)
    assert m is not None, "Could not locate RC/Final tag regex in release.yml"
    return m.group(1)


def main() -> int:
    rel_yml = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    dep_yml = (REPO_ROOT / ".github/workflows/deploy-site.yml").read_text(encoding="utf-8")

    # Verify exact workflow gate clauses exist verbatim
    assert 'git checkout --detach "${TAG_COMMIT}"' in rel_yml
    assert 'mp = pathlib.Path("conformance/independent-verification.json")' in rel_yml
    assert 'if doc.get("tag") != tag or doc.get("commit") != commit:' in rel_yml

    # Positive control 1: Simulate cutting a real Git commit & tag `v1.0.0-rc1` in a temp repo.
    # Writing any predicted commit hash into conformance/independent-verification.json changes the
    # Git tree hash and therefore the resulting commit hash (SHA-1 fixed-point impossibility!).
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        def git(*args: str) -> str:
            return subprocess.check_output(["git", "-C", str(tmp), *args], text=True).strip()

        git("init", "-q")
        git("config", "user.email", "audit@example.invalid")
        git("config", "user.name", "Audit")
        (tmp / "vectors").mkdir()
        (tmp / "vectors/v.json").write_text("{}", encoding="utf-8")
        (tmp / "conformance").mkdir()
        git("add", ".")
        git("commit", "-q", "-m", "base")
        base_commit = git("rev-parse", "HEAD")

        # Attempt to record base_commit in independent-verification.json and commit -> new SHA != base_commit
        manifest = {
            "tag": "v1.0.0-rc1",
            "commit": base_commit,
            "implementations": [{"language": "go", "status": "pass"}, {"language": "rust", "status": "pass"}],
            "vector_suite_sha256": {"v.json": hashlib.sha256(b"{}").hexdigest()},
        }
        (tmp / "conformance/independent-verification.json").write_text(json.dumps(manifest), encoding="utf-8")
        git("add", "conformance/independent-verification.json")
        git("commit", "-q", "-m", "add independent-verification.json")
        tag_commit = git("rev-parse", "HEAD")

        assert tag_commit != base_commit, "Git SHA-1 collision?!"
        loaded = json.loads((tmp / "conformance/independent-verification.json").read_text(encoding="utf-8"))
        # Exact check from release.yml:77 fails on ANY self-referential commit:
        gate_passes = (loaded.get("tag") == "v1.0.0-rc1" and loaded.get("commit") == tag_commit)
        assert gate_passes is False
        print(f"[POS-1] SHA-1 fixed-point deadlock verified: embedded commit={loaded['commit'][:12]} != TAG_COMMIT={tag_commit[:12]}")

    # Positive control 2 + Negative control: RC regex check & absence in deploy-site.yml
    rc_re = _extract_rc_regex(rel_yml)
    assert re.search(rc_re, "v1.0.0-rc1") is not None, "[NEG] v1.0.0-rc1 should match gate regex"
    assert re.search(rc_re, "v1.0.0") is not None, "[NEG] v1.0.0 should match gate regex"
    print(f"[NEG] Gate regex {rc_re!r} matches v1.0.0-rc1 and v1.0.0")

    bypass_tag = "v1.0.0-rc.1"
    assert re.search(rc_re, bypass_tag) is None, f"[POS-2] Expected {bypass_tag} to bypass {rc_re}"
    assert "independent-verification.json" not in dep_yml, "[POS-3] Expected gate absent in deploy-site.yml"
    print(f"[POS-2] SemVer dot-form tag {bypass_tag!r} completely bypasses gate regex {rc_re!r}")
    print("[POS-3] independent-verification.json gate is completely absent from .github/workflows/deploy-site.yml")

    print("PASS: B-06 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
