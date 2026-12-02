#!/usr/bin/env python3
"""Replay the unchanged positive cases sampled for the 0x14 and artifact review."""
from importlib.metadata import version
import json
from pathlib import Path
import platform
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from build_security_suite import execute_security_case


CASES = (
    "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit",
    "d11-0x14-checkpoint-seq4-terminal-admit",
    "d13-m4-maturing-0x14-successor-allows-prev-head-admit",
    "d14-b07-log-handover-2hop-iterative-admit",
    "d16-h02-honest-rbf-same-checkpoint-state-id-admit",
    "d17-dec1-0x14-3step-parent-swap-rbf-admit",
    "d18-dec3-stateful-peaks-advance-admit",
    "d11-release-log-tracked-admit",
    "d11-release-reinstated-allowed-admit",
    "d11-artf-hardened-2of3-fsverity-and-release-floor-admit",
)


def main():
    suite = json.loads((ROOT / "vectors/security-conformance.json").read_text())
    by_id = {case["id"]: case for case in suite["cases"]}
    print("Python", platform.python_version(), "jsonschema", version("jsonschema"))
    for name in CASES:
        case = by_id[name]
        actual = execute_security_case(case)
        print(name, actual)
        if actual != (case["expected_verdict"], case["expected_refusal"]):
            raise SystemExit(f"Unexpected verdict for {name}")


if __name__ == "__main__":
    main()
