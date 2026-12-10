#!/usr/bin/env python3
"""PoC (slice R, draft.24, LOW claim accuracy): the D24-FIX-19 "in-repo synthetic v1.0.0-rc1 -> v1.0.0 triple-check
promotion self-test verifying GUIDE-01 bump" (CHANGELOG.md:30) verifies only a GUIDE-01 copy that it bumps itself,
and the production gate never reads guides/ at all.

Facts checked mechanically:
  F1 tools/verify_rc1_gate.py references guides/GUIDE-01 only inside run_self_test() (lines 1387-1418);
     verify_rc1_gate()/verify_promoted_from() never read it.
  F2 run_self_test() writes its own bumped copy (MD_VERSION_LINE_RE.sub(... dst_bare ...)) and then asserts that copy;
     it passes when the repository's real GUIDE-01 carries ANY version label (here `0.0.1-stale`).
  F3 the self-test "triple-check" calls verify_promoted_from(..., require_rc_manifest=False) only; it runs neither
     speclint nor run_traces_regtest.py --self-check.
(A missing GUIDE-01 bump in a real v1.0.0 is still caught in CI by the trusted speclint stale-version lint over
guides/*.md, speclint.py:2137-2144 - see the harness G9 GUIDE-speclint scenario.)

Run from the repo root: /tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python -P -s \\
    audit-artifacts/draft25-cold-pre-rc1/work/R-rc1-gate/d24rerun_poc_selftest_guide01_vacuous.py
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rc1lib25 as L  # noqa: E402

WORK = Path("/tmp/claude-1001/s/813929563205/scratchpad/R/d24rerun-poc-guide01")


def main() -> int:
    try:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        clone = L.ensure_clone(WORK)
        src = (clone / "tools/verify_rc1_gate.py").read_text(encoding="utf-8")
        lines = src.split("\n")
        refs = [i + 1 for i, ln in enumerate(lines) if "GUIDE-01" in ln or "guides" in ln]
        st_start = next(i + 1 for i, ln in enumerate(lines) if ln.startswith("def run_self_test"))
        st_end = next(i + 1 for i, ln in enumerate(lines) if ln.startswith("def main"))
        f1 = bool(refs) and all(st_start <= r < st_end for r in refs)
        print(f"F1 GUIDE-01/guides references at lines {refs}; run_self_test spans {st_start}-{st_end - 1}: all inside self-test = {f1}")
        selfbump = 'g1_txt = MD_VERSION_LINE_RE.sub(rf"\\g<1>{dst_bare}\\g<3>", g1_src.read_text(encoding="utf-8"), count=1)' in src
        st_src = src[src.index("def run_self_test"):src.index("def main")]
        vpf_calls = re.findall(r"verify_promoted_from\([^)]*\)", st_src)
        f3 = (len(vpf_calls) == 4 and all("require_rc_manifest=False" in x for x in vpf_calls) and "subprocess" not in st_src
              and "run_traces_regtest" not in st_src and "--self-check" not in st_src)
        print(f"   verify_promoted_from calls in self-test: {len(vpf_calls)}, all require_rc_manifest=False; subprocess calls in self-test: {st_src.count('subprocess')}")
        print(f"F2a self-test bumps its own GUIDE-01 copy: {selfbump}")
        print(f"F3 self-test promotion = verify_promoted_from(require_rc_manifest=False) only, no speclint / --self-check: {f3}")
        g = clone / "guides/GUIDE-01-custody-and-signers.md"
        t = g.read_text(encoding="utf-8")
        t2 = re.sub(r"^(- \*\*Version:\*\* `)[^`]+(`)$", r"\g<1>0.0.1-stale\g<2>", t, count=1, flags=re.M)
        assert t2 != t
        g.write_text(t2, encoding="utf-8")
        env = dict(os.environ, SEALLINK_ROOT=str(clone), TMPDIR=str(WORK))
        p = subprocess.run([L.PY, "-I", str(clone / "tools/verify_rc1_gate.py"), "--self-test"], cwd=str(clone), env=env, capture_output=True, text=True)
        f2 = p.returncode == 0 and "--self-test PASS" in p.stdout
        print(f"F2b --self-test with the repository GUIDE-01 Version = `0.0.1-stale`: exit={p.returncode} :: {L.last_line(p.stdout + p.stderr)[:160]}")
        if f1 and selfbump and f2 and f3:
            print("RESULT: CONFIRMED -- the self-test's GUIDE-01 'bump verification' asserts a copy it bumped itself (passes with a stale real GUIDE-01), "
                  "the production gate never reads guides/, and the self-test promotion runs only verify_promoted_from(require_rc_manifest=False)")
            return 0
        print(f"RESULT: NOT-CONFIRMED -- f1={f1} selfbump={selfbump} f2={f2} f3={f3}")
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- PoC error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
