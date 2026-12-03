#!/usr/bin/env python3
"""
PoC 04 (BLOCKER B-07):
  - B-07: `.github/workflows/release.yml:28, 68-88` RC/Final Gate (`D19-DEC-10C`):
    1. Cryptographically Impossible SHA-1 Fixed-Point Catch-22: reads
       `conformance/independent-verification.json` from the checked-out `TAG_COMMIT`
       and requires `doc["commit"] == TAG_COMMIT` (impossible without breaking Git SHA-1!).
    2. Dotted-RC Regex Bypass: `L28` admits `v1.0.0-rc.1` (matching `v1.0.0-draft.19`),
       `v1.0.0-beta.1`, `v1.0.0-final`, while `L69` ONLY triggers the RC gate on
       `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$` — letting `v1.0.0-rc.1` completely skip
       the `independent-verification.json` RC gate!

Exit 0 iff BOTH defects reproduce empirically against unmodified draft.19 (fe8cc226).
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run_b07_release_rc_gate_catch22_and_regex_bypass() -> None:
    rel_yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    # Extract exact regexes from release.yml lines 28 and 69
    m_allow = re.search(r'if \[\[ ! "\$\{TAG\}" =~ (\^[^\s]+\$) \]\]; then', rel_yml)
    m_rc = re.search(r'if \[\[ "\$\{TAG\}" =~ (\^[^\s]+\$) \]\]; then', rel_yml)
    assert m_allow is not None and m_rc is not None, "Expected tag regexes in release.yml"
    allow_re = re.compile(m_allow.group(1))
    rc_re = re.compile(m_rc.group(1))

    # Assert exact Catch-22 check exists in release.yml after `git checkout --detach "${TAG_COMMIT}"`
    idx_checkout = rel_yml.find('git checkout --detach "${TAG_COMMIT}"')
    idx_manifest = rel_yml.find('mp = pathlib.Path("conformance/independent-verification.json")')
    idx_cmp = rel_yml.find('doc.get("commit") != commit')
    assert -1 not in (idx_checkout, idx_manifest, idx_cmp) and idx_checkout < idx_manifest < idx_cmp

    # 1. Empirical demonstration of the SHA-1 fixed-point impossibility on a real Git repo!
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=td, check=True)
        subprocess.run(["git", "config", "user.email", "auditor@seallink.test"], cwd=td, check=True)
        subprocess.run(["git", "config", "user.name", "Auditor"], cwd=td, check=True)
        (p / "conformance").mkdir()
        (p / "vectors").mkdir()
        (p / "vectors" / "suite.json").write_text("{}", encoding="utf-8")

        # Commit 1: write placeholder commit hash -> commit -> obtain C1
        iv_path = p / "conformance" / "independent-verification.json"
        iv_path.write_text(json.dumps({"tag": "v1.0.0-rc1", "commit": "0" * 40}), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=td, check=True)
        subprocess.run(["git", "commit", "--no-gpg-sign", "-q", "-m", "rc1 attempt 1"], cwd=td, check=True)
        c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

        # Commit 2: write C1 into independent-verification.json -> commit -> produces C2 != C1!
        iv_path.write_text(json.dumps({"tag": "v1.0.0-rc1", "commit": c1}), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=td, check=True)
        subprocess.run(["git", "commit", "--no-gpg-sign", "--amend", "-q", "-m", "rc1 attempt 2"], cwd=td, check=True)
        c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
        recorded = json.loads(iv_path.read_text(encoding="utf-8"))["commit"]
        assert c2 != c1 and recorded != c2, "Git SHA-1 fixed point is impossible!"

    # 2. Empirical regex test: v1.0.0-rc1 triggers gate (Control), while v1.0.0-rc.1 bypasses gate!
    ctrl_rc1_allowed = bool(allow_re.match("v1.0.0-rc1"))
    ctrl_rc1_gated = bool(rc_re.match("v1.0.0-rc1"))
    ctrl_final_gated = bool(rc_re.match("v1.0.0"))
    bypass_tags = ["v1.0.0-rc.1", "v1.0.0-beta.1", "v1.0.0-final", "v1.0.0-rc1.0"]
    bypass_results = {t: (bool(allow_re.match(t)), bool(rc_re.match(t))) for t in bypass_tags}

    print("[B-07 - release.yml RC/Final Gate SHA-1 Fixed-Point Catch-22 & Dotted-RC Bypass]")
    print(f"  1. SHA-1 Catch-22: file records '{recorded[:12]}...', HEAD is '{c2[:12]}...' (always mismatches!)")
    print(f"  2. Control: v1.0.0-rc1 allowed={ctrl_rc1_allowed}, gated={ctrl_rc1_gated}; v1.0.0 gated={ctrl_final_gated}")
    print(f"  3. BYPASS (allowed=True, gated=False): {bypass_results}")

    assert ctrl_rc1_allowed and ctrl_rc1_gated and ctrl_final_gated
    assert all(allowed and not gated for allowed, gated in bypass_results.values())


if __name__ == "__main__":
    run_b07_release_rc_gate_catch22_and_regex_bypass()
    print("POC_04_REPRODUCED_OK")
