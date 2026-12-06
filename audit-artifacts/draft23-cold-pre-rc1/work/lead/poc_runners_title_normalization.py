#!/usr/bin/env python3
"""PoC: CONFORMANCE.md §4.1 item 4 (vectors/RUNNERS.md line-1 rule) does not match the file it normalizes,
so `normative_content_sha256` is not derivable from the text alone.

- CONFORMANCE.md:88 says: replace the line-1 heading tag `(v<bare>)` -> `(<RELEASE_TAG>)`.
  The neighbouring Markdown rule on the same line escapes literal backticks (`- **Version:** \\`<bare>\\``),
  so the RUNNERS token is byte-literally "(v<bare>)" with NO backticks.
- vectors/RUNNERS.md:1 actually ends with "(`v1.0.0-draft.23`)" (backticks), so the literal token occurs 0 times
  and a `count == 1` implementation fails closed; the two non-literal repairs give different digests.
- tools/verify_rc1_gate.py silently uses a third rule (keep the backticks), which the text never states.

Run from the repo root:  python poc_runners_title_normalization.py
Clean-room part does not import tools/; the final comparison imports tools/verify_rc1_gate.py only to show
which reading the gate picked.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
TAG = "v1.0.0-draft.23"
BARE = TAG[1:]


def main() -> int:
    conf = (ROOT / "CONFORMANCE.md").read_text("utf-8").splitlines()
    rule = next(l for l in conf if "line-1 heading tag" in l)
    lineno = conf.index(rule) + 1
    tokens = re.findall(r"`((?:[^`\\]|\\`)+)`", rule)
    print(f"CONFORMANCE.md:{lineno} code spans: {tokens[:4]}")
    lit_old = tokens[1].replace("<bare>", BARE)   # "(v<bare>)"
    lit_new = tokens[2]                            # "(<RELEASE_TAG>)"
    md_rule_has_escaped_backticks = "\\`" in rule
    runners1 = (ROOT / "vectors/RUNNERS.md").read_text("utf-8").split("\n", 1)[0]
    print(f"vectors/RUNNERS.md:1 = {runners1!r}")
    n_literal = runners1.count(lit_old)
    print(f"literal token {lit_old!r} -> {lit_new!r}: occurrences on line 1 = {n_literal} (rule requires count == 1)")

    outs = {}
    for mode in ("keep-backticks", "drop-backticks"):
        env = dict(os.environ, RUNNERS_MODE=mode)
        p = subprocess.run([sys.executable, "-I", str(HERE / "digests_from_text.py"), str(ROOT), TAG],
                           capture_output=True, text=True, env=env)
        m = re.search(r"normative_content_sha256 = ([0-9a-f]{64})", p.stdout)
        outs[mode] = m.group(1) if m else None
        print(f"clean-room reading {mode:15s}: normative_content_sha256 = {outs[mode]}")
    env = dict(os.environ, RUNNERS_MODE="literal")
    p = subprocess.run([sys.executable, "-I", str(HERE / "digests_from_text.py"), str(ROOT), TAG],
                       capture_output=True, text=True, env=env)
    literal_fails = "NORMALIZATION FAIL vectors/RUNNERS.md" in (p.stdout + p.stderr)
    print(f"clean-room reading literal        : {'FAILS CLOSED (token absent)' if literal_fails else 'ok?'}")

    sys.path.insert(0, str(ROOT / "tools"))
    import verify_rc1_gate as g  # only to show which reading the gate implements
    tool = g.compute_normative_content_sha256(ROOT, TAG)
    picked = [k for k, v in outs.items() if v == tool]
    print(f"tools/verify_rc1_gate.py           : normative_content_sha256 = {tool}  (matches: {picked})")

    confirmed = (n_literal == 0 and md_rule_has_escaped_backticks and literal_fails
                 and outs["keep-backticks"] != outs["drop-backticks"] and picked == ["keep-backticks"])
    if confirmed:
        print("RESULT: CONFIRMED - §4.1 RUNNERS line-1 rule is byte-literally unsatisfiable; the two repairs give "
              f"{outs['keep-backticks'][:8]}.. vs {outs['drop-backticks'][:8]}..; the gate silently uses keep-backticks")
        return 0
    print("RESULT: NOT-CONFIRMED - RUNNERS line-1 rule is unambiguous")
    return 1


if __name__ == "__main__":
    sys.exit(main())
