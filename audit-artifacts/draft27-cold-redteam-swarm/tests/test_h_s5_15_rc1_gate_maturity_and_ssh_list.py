#!/usr/bin/env python3
"""
H-S5-15 (Badge I, tier-3): Release-gate rigidity in `CONFORMANCE.md §4` &
`tools/verify_rc1_gate.py:1125` (`11/11` literal `dual-impl` blocks higher
`chain-tested` maturity defined by `SPEC-00 §5.1` L120, plus unenumerated
"6 strong SSH key types" in `CONFORMANCE.md §4`).

Root cause:
1. `SPEC-00 §5.1` L119-120 defines the maturity progression strictly as
   `prose` < `vectors` < `dual-impl` < `chain-tested` ("advancing strictly after
   `dual-impl`"). Yet BOTH `CONFORMANCE.md §4` L70 and
   `tools/verify_rc1_gate.py:1125` (`if tok != "dual-impl":`) reject ANY
   non-draft release whose documents have progressed to `chain-tested`!
2. `CONFORMANCE.md §4` L69 references "6 strong SSH key types" without
   enumerating all 6 (`tools/verify_rc1_gate.py:77-84`).
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "verify_rc1_gate.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "verify_rc1_gate.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "verify_rc1_gate.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "verify_rc1_gate.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import verify_rc1_gate as gate  # noqa: E402


def _make_maturity_tree(td: Path, maturity_token: str) -> None:
    for rel in gate.PINNED_MATURITY_DOCS:
        fp = td / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(
            f"# Doc\n- **Version:** `1.0.1-rc1`\n- **Evidence / Maturity:** `{maturity_token}`\n",
            encoding="utf-8",
        )


def test_regression_control() -> None:
    """`dual-impl` passes _verify_maturity_headers on v1.0.1-rc1; lower maturity `vectors` is rejected."""
    with tempfile.TemporaryDirectory(prefix="sl-h-s5-15-ctrl-") as tmp:
        td_ok = Path(tmp) / "ok"
        _make_maturity_tree(td_ok, "dual-impl")
        res = gate._verify_maturity_headers(td_ok, "v1.0.1-rc1")
        assert len(res) == 11 and all(v == "dual-impl" for v in res.values())

        td_low = Path(tmp) / "low"
        _make_maturity_tree(td_low, "vectors")
        try:
            gate._verify_maturity_headers(td_low, "v1.0.1-rc1")
            raise AssertionError("Lower maturity 'vectors' must be rejected on non-draft tag")
        except RuntimeError:
            pass


def test_demonstration_gap() -> None:
    """
    Intended invariants:
    (A) Per `SPEC-00 §5.1` L119-120, `chain-tested` is strictly higher than
        `dual-impl`, so a non-draft release tree with `Evidence / Maturity: chain-tested`
        MUST be accepted by `_verify_maturity_headers` (at least `dual-impl`).
    (B) `CONFORMANCE.md §4` MUST explicitly enumerate all 6 allowed SSH key types
        enforced by `verify_rc1_gate.ALLOWED_SSH_KEY_TYPES`.
    """
    chain_tested_err: str | None = None
    with tempfile.TemporaryDirectory(prefix="sl-h-s5-15-gap-") as tmp:
        td_ct = Path(tmp) / "ct"
        _make_maturity_tree(td_ct, "chain-tested")
        try:
            gate._verify_maturity_headers(td_ct, "v1.0.1-rc1")
        except RuntimeError as exc:
            chain_tested_err = str(exc)

    conf_text = (REPO_ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")
    missing_ktypes = sorted(kt for kt in gate.ALLOWED_SSH_KEY_TYPES if kt not in conf_text)

    assert chain_tested_err is None and not missing_ktypes, (
        f"H-S5-15 Badge I CONFIRMED: (A) verify_rc1_gate._verify_maturity_headers rejected higher "
        f"`chain-tested` maturity on v1.0.1-rc1: {chain_tested_err!r}; "
        f"(B) CONFORMANCE.md omits explicit enumeration of allowed SSH key types: {missing_ktypes!r}"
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
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
