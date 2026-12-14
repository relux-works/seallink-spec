"""Shared counterexample-test harness for the draft.28 pre-merge red-team swarm.

Every test script in this directory is standalone: run it with
``python -I -B tests/<script>.py`` from any working directory. Each script
must print a DEMONSTRATION line (the documented inconsistency) and a CONTROL
line (the paired regression assertion: the close, correct variant behaves as
the rulebook intends), then ``RESULT: CONFIRMED`` and exit 0. Any assertion
failure exits non-zero.

Discipline (see REPORT.md):
- only public APIs of the reference tools: ``seallink_verifier`` public classes
  (``Tier1Verifier``, ``FencedJournal``, ``ChainView``, ``LedgerBindingProfile``,
  ``ReadOnlyJournalOverlay``), public ``seallink_ref`` functions, the public
  vector-runner harness ``build_security_suite.execute_security_case`` that
  ``speclint.py`` itself imports, ``speclint``, ``verify_rc1_gate``, ``build_site``;
- zero calls to ``_private`` helpers, zero monkey-patching, zero mocks;
- strict Draft 2020-12 JSON Schema validation is required (``require_jsonschema=True``).
"""
from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
PINNED = "59b1cd426a31261d7477f2fe73a1afec7c4ec3bb"
AUDIT_DIR = "audit-artifacts/draft28-premerge-redteam-swarm"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def assert_pinned() -> None:
    """Fail unless everything outside the audit directory is byte-identical to the pinned commit."""
    anc = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", PINNED, "HEAD"],
        capture_output=True,
    )
    if anc.returncode != 0:
        raise SystemExit(f"pinned commit {PINNED} is not an ancestor of HEAD")
    diff = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--quiet", PINNED, "--", ".", f":(exclude){AUDIT_DIR}"],
        capture_output=True,
    )
    if diff.returncode != 0:
        raise SystemExit("working tree differs from the pinned commit outside the audit directory")
    status = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--", ".", f":(exclude){AUDIT_DIR}"],
        capture_output=True,
        text=True,
    )
    if status.stdout.strip():
        raise SystemExit("untracked or modified files outside the audit directory:\n" + status.stdout)


def require_strict_jsonschema() -> None:
    import seallink_verifier as sv

    if not sv.jsonschema_available():
        raise SystemExit("jsonschema (strict Draft 2020-12) is unavailable; install tools/requirements-ci.txt")


def setup() -> None:
    assert_pinned()
    require_strict_jsonschema()


def load_json(rel: str) -> Any:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


SECURITY_SUITES = (
    "vectors/security-conformance-01-wire-identity-origin.json",
    "vectors/security-conformance-02-logs-contracts-spv.json",
    "vectors/security-conformance-03-grants-sessions-modules.json",
)


def find_case(case_id: str) -> dict[str, Any]:
    """Return a deep copy of a published security-conformance case by id."""
    for rel in SECURITY_SUITES:
        for case in load_json(rel)["cases"]:
            if case.get("id") == case_id:
                return copy.deepcopy(case)
    raise KeyError(case_id)


def run_case(case: dict[str, Any]) -> tuple[str, str | None]:
    """Execute one case through the public vector-runner harness used by speclint (strict schemas)."""
    import build_security_suite as sec

    return sec.execute_security_case(case, require_jsonschema=True)


def spec_line(rel: str, lineno: int) -> str:
    lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
    return lines[lineno - 1]


def assert_text(rel: str, lineno: int, needle: str) -> str:
    """Assert that the cited rulebook line contains the quoted phrase (keeps citations honest)."""
    line = spec_line(rel, lineno)
    if needle not in line:
        raise AssertionError(f"{rel}:{lineno} does not contain {needle!r}")
    return line


def check(cond: bool, label: str, detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"{label} FAILED {detail}")
    print(f"{label}: ok {detail}".rstrip())


def done(finding_id: str) -> None:
    print(f"RESULT: CONFIRMED {finding_id}")
