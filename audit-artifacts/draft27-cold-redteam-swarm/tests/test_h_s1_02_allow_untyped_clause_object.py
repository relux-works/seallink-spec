#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-02 (Badge I, tier-2):
Standalone `ClauseObject` / `allow_untyped: true` wire validation in
`tools/seallink_verifier.py:2702-2755` (and `SPEC-05 §2.1(2)` / `vectors/RUNNERS.md:206`,
while omitted entirely from `SPEC-01 §7`):
  1. `allow_untyped=True` unconditionally validates untyped objects against
     `schemas/contract.schema.json#/$defs/ClauseObject`, YET L2704-2725 gates LF
     permission in `text` behind `set(keys) <= {"text", "title", "machine_terms"}`.
  2. Consequently, a malformed `ClauseObject` with an unknown key AND a legal LF in
     `text` (`{"extra":1,"text":"line1\\nline2"}`) refuses `WIRE_STRING` instead of
     `WIRE_MEMBER`, a >65536B one refuses `WIRE_STRING` instead of `WIRE_SIZE`, and a
     non-canonical one (`{"text":"line1\\nline2","extra":1}`) refuses `WIRE_STRING`
     instead of `WIRE_NOT_CANONICAL` — contradicting the exact same inputs without `\n`!
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_verifier as sv  # noqa: E402


def test_regression_control() -> None:
    """Valid standalone ClauseObject with LF in text ADMITS under allow_untyped=True,
    and single-line ClauseObject with unknown key/oversize/non-canonical order returns
    WIRE_MEMBER / WIRE_SIZE / WIRE_NOT_CANONICAL."""
    v = sv.Tier1Verifier(enabled_modules={"core"})
    valid_clause = b'{"text":"line1\\nline2","title":"t"}'
    assert v.verify_wire_bytes(valid_clause, allow_untyped=True)[0] is True
    assert v.verify_wire_bytes(valid_clause, allow_untyped=False) == (False, "WIRE_STRING")

    # Without \n in text, extra key -> WIRE_MEMBER, >65536B -> WIRE_SIZE
    assert v.verify_wire_bytes(b'{"extra":1,"text":"line1"}', allow_untyped=True) == (False, "WIRE_MEMBER")
    big_no_lf = b'{"extra":1,"text":"a' + b"x" * 66000 + b'"}'
    assert v.verify_wire_bytes(big_no_lf, allow_untyped=True) == (False, "WIRE_SIZE")
    assert v.verify_wire_bytes(b'{"title":"t","text":"line1\\nline2"}', allow_untyped=True) == (False, "WIRE_NOT_CANONICAL")


def test_demonstration_gap() -> None:
    """Adding a schema-legal LF (x-seallink-allow-lf: true) inside ClauseObject.text MUST NOT
    invert WIRE_MEMBER, WIRE_SIZE, or WIRE_NOT_CANONICAL into WIRE_STRING."""
    v = sv.Tier1Verifier(enabled_modules={"core"})

    res_extra = v.verify_wire_bytes(b'{"extra":1,"text":"line1\\nline2"}', allow_untyped=True)
    assert res_extra == (False, "WIRE_MEMBER"), (
        f"H-S1-02 CONFIRMED: ClauseObject with unknown key + legal LF in text returned {res_extra} "
        f"instead of (False, 'WIRE_MEMBER')"
    )

    big_with_lf = b'{"extra":1,"text":"a\\n' + b"x" * 66000 + b'"}'
    res_big = v.verify_wire_bytes(big_with_lf, allow_untyped=True)
    assert res_big == (False, "WIRE_SIZE"), (
        f"H-S1-02 CONFIRMED: >65536B ClauseObject with unknown key + legal LF in text returned {res_big} "
        f"instead of (False, 'WIRE_SIZE')"
    )

    res_noncanon = v.verify_wire_bytes(b'{"text":"line1\\nline2","extra":1}', allow_untyped=True)
    assert res_noncanon == (False, "WIRE_NOT_CANONICAL"), (
        f"H-S1-02 CONFIRMED: non-canonical ClauseObject with unknown key + legal LF in text returned "
        f"{res_noncanon} instead of (False, 'WIRE_NOT_CANONICAL')"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)
