#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
POC_DIR="$SCRIPT_DIR/pocs"
TARGET_BASE="59b1cd426a31261d7477f2fe73a1afec7c4ec3bb"
EXPECTED_NDJSON_SHA256="47e2f2655ba818a880fe7e3d3ea0c23bed0d731c7360ba0dd5ddbf82912d9d30"

PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "========================================================================"
echo "SealLink v1.0.0-draft.28 (PR #14 Pre-Merge Candidate) Red-Team PoC Suite"
echo "========================================================================"
echo "Repo root:   $REPO_ROOT"
echo "HEAD commit: $(git -C "$REPO_ROOT" rev-parse HEAD)"
echo "Target base: $TARGET_BASE"

# 1. Verify target commit is unmodified outside audit-artifacts/draft28-premerge-redteam-b/
OUTSIDE_DIFFS="$(git -C "$REPO_ROOT" diff "$TARGET_BASE" --name-only -- . ':!audit-artifacts/draft28-premerge-redteam-b' || true)"
if [[ -n "$OUTSIDE_DIFFS" ]]; then
  echo "ERROR: Modifications detected outside audit-artifacts/draft28-premerge-redteam-b/:" >&2
  echo "$OUTSIDE_DIFFS" >&2
  exit 1
fi
echo "Clean tree vs $TARGET_BASE outside audit-artifacts/draft28-premerge-redteam-b/: OK"

# 2. Verify Python + strict Draft 2020-12 jsonschema active
"$PYTHON_BIN" - "$REPO_ROOT" <<'PY'
import sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo / "tools"))
import jsonschema
import cryptography
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be active"
print(f"Python:      {sys.version.splitlines()[0]}")
print(f"jsonschema:  {jsonschema.__version__} (Draft 2020-12 active: {sv.jsonschema_available()})")
print(f"cryptography:{cryptography.__version__}")
PY

# 3. Verify pinned baseline corpus (4,897 rows, exact canonical_ndjson_sha256)
TMP_NDJSON="$(mktemp -t seallink-baseline-XXXXXX.ndjson)"
trap 'rm -f "$TMP_NDJSON"' EXIT
echo ""
echo "------------------------------------------------------------------------"
echo "[Baseline] Running speclint --require-jsonschema --vectors-only"
echo "------------------------------------------------------------------------"
"$PYTHON_BIN" "$REPO_ROOT/tools/speclint.py" --require-jsonschema --vectors-only --emit-ndjson "$TMP_NDJSON"
ROWS="$(wc -l < "$TMP_NDJSON" | tr -d ' ')"
ACTUAL_SHA="$(sha256sum "$TMP_NDJSON" | awk '{print $1}')"
echo "Baseline rows:   $ROWS (expected 4897)"
echo "Baseline sha256: $ACTUAL_SHA"
if [[ "$ROWS" != "4897" || "$ACTUAL_SHA" != "$EXPECTED_NDJSON_SHA256" ]]; then
  echo "ERROR: Baseline corpus mismatch!" >&2
  exit 1
fi

# 4. Verify zero private _helper calls and zero monkey-patching across all pocs/*.py
echo ""
echo "------------------------------------------------------------------------"
echo "[Hygiene] AST verification: 0 private _helper calls, 0 monkey-patching"
echo "------------------------------------------------------------------------"
"$PYTHON_BIN" - "$POC_DIR" <<'PY'
import ast, sys
from pathlib import Path

poc_dir = Path(sys.argv[1])
seallink_mods = {
    "seallink_verifier", "seallink_ref", "nc_rpc_adapter",
    "verify_rc1_gate", "build_site", "speclint", "mutation_audit",
    "run_traces_regtest", "verify_vectors", "build_security_suite",
    "resolve_manifest",
}
files = sorted(poc_dir.glob("*.py"))
issues = []
for py in files:
    src = py.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(py))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            mod_root = node.module.split(".")[0]
            if mod_root in seallink_mods or mod_root == "tools":
                for alias in node.names:
                    if alias.name.startswith("_"):
                        issues.append(f"{py.name}:{node.lineno}: private import {node.module}.{alias.name}")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_") and not (node.attr.startswith("__") and node.attr.endswith("__")):
                if not (isinstance(node.value, ast.Name) and node.value.id == "self"):
                    issues.append(f"{py.name}:{node.lineno}: private attr {ast.unparse(node.value)}.{node.attr}")
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Attribute):
                    if not (isinstance(t.value, ast.Name) and t.value.id in ("self", "cloned")):
                        issues.append(f"{py.name}:{node.lineno}: attr assign {ast.unparse(t)}")
        if isinstance(node, ast.Call):
            fn = ast.unparse(node.func)
            if fn in ("setattr", "monkeypatch", "getattr", "delattr") or "mock" in fn or ".patch" in fn:
                issues.append(f"{py.name}:{node.lineno}: forbidden call {fn}")
if issues:
    print("HYGIENE VIOLATIONS:", file=sys.stderr)
    for i in issues:
        print("  -", i, file=sys.stderr)
    sys.exit(1)
print(f"AST Hygiene OK: 0 violations across {len(files)} Python files in pocs/")
PY

# 5. Run all standalone poc_*.py scripts
PASSED=0
TOTAL=0
for poc in "$POC_DIR"/poc_*.py; do
  TOTAL=$((TOTAL + 1))
  echo ""
  echo "========================================================================"
  echo "[PoC $TOTAL] $(basename "$poc")"
  echo "========================================================================"
  "$PYTHON_BIN" "$poc"
  PASSED=$((PASSED + 1))
done

echo ""
echo "========================================================================"
echo "ALL $PASSED / $TOTAL STANDALONE PUBLIC-API PoC SUITES PASSED (EXIT 0)"
echo "========================================================================"
