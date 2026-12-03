#!/usr/bin/env python3
"""PoC M-02 (MEDIUM): `.github/workflows/release.yml` RC/Final Dual-Implementation Gate
Regex Skips Dotted SemVer RC & Pre-Release Tags (e.g., `v1.0.0-rc.1`, `v1.0.0-beta.1`).

Target: SealLink v1.0.0-draft.19 @ fe8cc226fa1f4105bb15206e7299936c70227b0c
Location: .github/workflows/release.yml:28, 69

Exit 0 iff BOTH the gate-bypass tags reproduce AND positive/negative controls hold.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def eval_bash_regex(tag: str, pattern: str) -> bool:
    proc = subprocess.run(
        ["bash", "-c", f'TAG="$1"; [[ "${{TAG}}" =~ {pattern} ]]', "_", tag],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def main() -> int:
    rel_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    # Extract exact regexes directly from unmodified release.yml lines 28 & 69
    m_outer = re.search(r'if \[\[ ! "\$\{TAG\}" =~ (\S+) \]\]; then', rel_yml)
    m_rc = re.search(r'if \[\[ "\$\{TAG\}" =~ (\S+) \]\]; then', rel_yml)
    assert m_outer is not None and m_rc is not None, "Failed to extract regexes from release.yml"
    outer_re = m_outer.group(1)
    rc_re = m_rc.group(1)
    print(f"[EXTRACTED] release.yml:28 outer_re = {outer_re}")
    print(f"[EXTRACTED] release.yml:69 rc_re    = {rc_re}")

    # EXPLOIT: Standard SemVer dotted RC & non-draft prerelease tags PASS outer gate and BYPASS RC Go+Rust gate!
    bypass_tags = ["v1.0.0-rc.1", "v1.0.0-rc.2", "v1.0.0-beta.1", "v1.0.0-alpha.1", "v1.0.0-pre1"]
    for t in bypass_tags:
        allowed = eval_bash_regex(t, outer_re)
        gated = eval_bash_regex(t, rc_re)
        print(f"[EXPLOIT] tag={t:16s} -> outer_allowed={allowed}, rc_gate_enforced={gated}")
        assert allowed is True, f"Expected {t} allowed by L28"
        assert gated is False, f"Expected {t} to bypass L69"

    # NEGATIVE CONTROLS:
    # 1. Undotted RC and Final tags DO trigger the RC/Final Go+Rust gate
    for t in ("v1.0.0-rc1", "v1.0.0"):
        allowed = eval_bash_regex(t, outer_re)
        gated = eval_bash_regex(t, rc_re)
        print(f"[CONTROL] tag={t:16s} -> outer_allowed={allowed}, rc_gate_enforced={gated}")
        assert allowed is True and gated is True

    # 2. Draft tag legitimately passes L28 and skips L69
    assert eval_bash_regex("v1.0.0-draft.19", outer_re) is True
    assert eval_bash_regex("v1.0.0-draft.19", rc_re) is False

    print("PASS: PoC M-02 reproduced dotted RC / non-draft prerelease bypass of release.yml Go+Rust gate.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
