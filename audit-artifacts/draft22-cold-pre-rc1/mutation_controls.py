"""Replay the audit's floor and unmodified-worker controls in a disposable directory."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PYTHON = sys.executable


def floor_controls(scratch):
    # The tools and test data come from the checkout. Only the private floor is edited.
    for entry in ROOT.iterdir():
        if entry.name in (".git", "audit-artifacts", "conformance"):
            continue
        if entry.name == "tools":
            shutil.copytree(entry, scratch / entry.name,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            (scratch / entry.name).symlink_to(entry)
    dest = scratch / "conformance"
    dest.mkdir()
    for entry in (ROOT / "conformance").iterdir():
        if entry.name != "floor.json":
            (dest / entry.name).symlink_to(entry)
    floor = json.loads((ROOT / "conformance/floor.json").read_text())
    cases = [
        ("canonical", [], "keep", None, 0),
        ("absent floor", [], "absent", None, 1),
        ("missing mutation bucket", ["mutation_min_kill_pct"], "delete", None, 1),
        ("unexpected target", ["mutation_min_sites", "unregistered"], "set", {}, 1),
        ("missing adapter logic", ["mutation_min_sites", "adapter", "logic"], "delete", None, 1),
        ("unregistered mode", ["mutation_min_kill_pct", "vectors_only", "ref", "unknown"], "set", 50, 1),
        ("absent aggregate", ["mutation_min_kill_pct", "vectors_only", "verifier", "all"], "delete", None, 1),
        ("boolean rate", ["mutation_min_kill_pct", "full", "adapter"], "set", True, 1),
        ("rate above 100", ["mutation_min_kill_pct", "vectors_only", "ref", "logic"], "set", 101, 1),
        ("negative sites", ["mutation_min_sites", "ref", "logic"], "set", -1, 1),
        ("absent required target", ["mutation_min_kill_pct", "vectors_only", "ref"], "delete", None, 1),
        ("unexpected top-level property", ["review_extra_key"], "set", 1, 0),
    ]
    floor_file = dest / "floor.json"
    for label, keys, mode, value, observed_exit in cases:
        obj = deepcopy(floor)
        if keys:
            parent = obj
            for key in keys[:-1]:
                parent = parent[key]
            if mode == "delete":
                del parent[keys[-1]]
            else:
                parent[keys[-1]] = value
        if mode == "absent":
            floor_file.unlink(missing_ok=True)
        else:
            floor_file.write_text(json.dumps(obj))
        p = subprocess.run([PYTHON, "-I", "tools/mutation_audit.py", "--target", "adapter",
                            "--mode", "logic", "--list-sites"], cwd=scratch, capture_output=True, text=True)
        print(f"{label}: exit {p.returncode} {(p.stderr or p.stdout).splitlines()[0]}", flush=True)
        if p.returncode != observed_exit:
            raise SystemExit(f"unexpected probe result for {label}")
    p = subprocess.run([PYTHON, "-I", "tools/speclint.py", "--strict", "--require-jsonschema",
                        "--vectors-only"], cwd=scratch, capture_output=True, text=True)
    print(f"speclint unexpected top-level property: exit {p.returncode}", flush=True)
    if p.returncode != 0:
        raise SystemExit(p.stderr + p.stdout)


def guard_control():
    spec = importlib.util.spec_from_file_location("sl_mutation_audit", ROOT / "tools/mutation_audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    suites = {p.name: json.loads(p.read_text()) for p in (ROOT / "vectors").glob("*.json")}
    counts = (sum(name.startswith("trace-") for name in suites),
              len(suites["constraints-and-schemas.json"]["negative_semantic_fixtures"]),
              len(suites["refusal-coverage-matrix.json"]["cases"]),
              len(suites["security-conformance.json"]["cases"]))
    print(f"guard unit counts (trace, constraints-semantic, matrix, security) = {counts}", flush=True)
    store = audit._preload_schema_store(ROOT)
    codes = audit._load_registered_refusal_codes()
    passed, detail = audit._verify_worker_units_baseline(
        ["ref", "verifier"], suites, store, codes, vectors_only=True)
    print(f"unmodified guard (both targets) = {passed} {detail}", flush=True)
    if not passed:
        raise SystemExit(detail)
    final = suites["security-conformance.json"]["cases"][-1]
    final["expected_verdict"] = "REVIEW_CONTROL"
    passed, detail = audit._verify_worker_units_baseline(
        ["verifier"], suites, store, codes, vectors_only=True)
    print(f"last unit mismatch guard = {passed} {detail}", flush=True)
    if passed or final["id"] not in detail:
        raise SystemExit("last-unit control failed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sl-floor-review-") as tmp:
        floor_controls(Path(tmp))
    guard_control()
