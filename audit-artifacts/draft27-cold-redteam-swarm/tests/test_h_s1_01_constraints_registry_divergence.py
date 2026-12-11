#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-01 (Badge II, tier-2):
Normative SSOT `registry/constraints.json` L36 & L44 (`prefix` and `suffix`
`narrowing_rule`) directly contradicts `SPEC-01 §6.2` (`D27-FORK-2`) and
`tools/seallink_ref.py:3430,3440`:
  - `SPEC-01 §6.2` and `seallink_ref.narrows_predicate` require `arg_type == "string"`
    before permitting `eq`/`in <= prefix`/`suffix` narrowing (blocking the unsound
    attenuation `{"eq": "10"} <= {"prefix": "1"}` on a `uint53` argument, where
    `match({"eq":"10"}, 10) == True` while `match({"prefix":"1"}, 10) == False`!).
  - `registry/constraints.json` omits the `arg_type == 'string'` guard on BOTH `prefix`
    and `suffix` `narrowing_rule`, causing any clean-room verifier implementing the SSOT
    registry table directly to accept unsound `uint53` capability widening!
  - Additionally, `schemas/runner-contract.schema.json#/$defs/ActionProfileOverride/properties/arg_types`
    omits `"boolean"` from its enum `["string", "uint53"]`.
"""

from __future__ import annotations

import json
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

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _eval_registry_narrowing_rule(rule_expr: str, child: dict, parent: dict) -> bool:
    """Clean-room evaluator executing the exact Python-like expression in registry/constraints.json."""
    cop, cval = next(iter(child.items()))
    pop, pval = next(iter(parent.items()))

    class _P:
        def __init__(self, op: str, operand):
            self.op = op
            self.operand = operand

    ns = {"child": _P(cop, cval), "parent": _P(pop, pval), "isinstance": isinstance, "str": str, "all": all, "set": set}
    return bool(eval(rule_expr, {"__builtins__": {}}, ns))  # noqa: S307


def test_regression_control() -> None:
    """Verify Badge II precondition: unmodified tools/seallink_ref.py & Tier1Verifier ALREADY
    defend against uint53 prefix/suffix -> eq/in widening AND verify the soundness witness."""
    child_eq = {"eq": "10"}
    parent_pre = {"prefix": "1"}
    parent_suf = {"suffix": "0"}

    # Soundness witness: arg=10 matches child {"eq":"10"} but does NOT match parent {"prefix":"1"} or {"suffix":"0"}!
    assert sl.match_predicate(child_eq, 10) is True
    assert sl.match_predicate(parent_pre, 10) is False
    assert sl.match_predicate(parent_suf, 10) is False

    # tools/seallink_ref.py defends cleanly when arg_type == "uint53", and allows on "string"
    assert sl.narrows_predicate(child_eq, parent_pre, arg_type="string") is True
    assert sl.narrows_predicate(child_eq, parent_pre, arg_type="uint53") is False
    assert sl.narrows_predicate(child_eq, parent_suf, arg_type="uint53") is False

    # And Tier1Verifier._capability_narrows enforces this using registry/actions.json arg_types (mail/list.limit is uint53)
    ccap = {"action": "mail/list", "quotas": [], "target": "mailbox:id/alice:work", "where": {"limit": child_eq}}
    pcap = {"action": "mail/list", "quotas": [], "target": "mailbox:id/alice:work", "where": {"limit": parent_pre}}
    assert sv.Tier1Verifier._capability_narrows(ccap, pcap) is False


def test_demonstration_gap() -> None:
    """Assert rulebook parity: registry/constraints.json prefix & suffix narrowing_rule MUST
    carry the SPEC-01 §6.2 arg_type == 'string' guard so a clean-room implementation reading
    registry/constraints.json agrees with seallink_ref.narrows_predicate on uint53 arguments."""
    reg = json.loads((REPO_ROOT / "registry" / "constraints.json").read_text(encoding="utf-8"))
    by_op = {entry["op"]: entry for entry in reg["predicates"]}

    for op_name, parent_pred in (("prefix", {"prefix": "1"}), ("suffix", {"suffix": "0"})):
        rule = by_op[op_name]["narrowing_rule"]
        assert "arg_type" in rule, (
            f"H-S1-01 CONFIRMED (Badge II): registry/constraints.json '{op_name}' narrowing_rule "
            f"omits the SPEC-01 §6.2 (D27-FORK-2) arg_type == 'string' guard: {rule!r}. "
            f"Evaluating it verbatim on child={{'eq':'10'}} <= parent={parent_pred} (uint53 arg) yields "
            f"{_eval_registry_narrowing_rule(rule, {'eq': '10'}, parent_pred)} vs tools/seallink_ref.py False!"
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
