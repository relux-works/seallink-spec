#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
POC_DIR="$SCRIPT_DIR/pocs"

echo "================================================================================"
echo "SealLink v1.0.0-draft.23 Cold-Start Adversarial Red-Team PoC Suite"
echo "================================================================================"
echo "Target ref: v1.0.0-draft.23 (commit 945e99c2f0dc4c0b10bc331a743aeabff2cf267f)"
echo "Audit HEAD: $(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "unknown")"
echo "Target tag v1.0.0-draft.23 commit: $(git -C "$REPO_ROOT" rev-parse v1.0.0-draft.23^{commit} 2>/dev/null || echo "unknown")"
echo "Target tag v1.0.0-draft.23 tree:   $(git -C "$REPO_ROOT" rev-parse v1.0.0-draft.23^{tree} 2>/dev/null || echo "unknown")"
python3 -B - "$REPO_ROOT" <<'PY'
import importlib.metadata, platform, sys
from pathlib import Path
repo_root = Path(sys.argv[1])
sys.path.insert(0, str(repo_root / "tools"))
import seallink_verifier as sv
avail = sv.jsonschema_available()
js_ver = importlib.metadata.version("jsonschema")
print(f"Python: {platform.python_version()} | jsonschema: {js_ver} | seallink_verifier.jsonschema_available(): {avail}")
assert avail is True, "Strict Draft 2020-12 jsonschema MUST be enabled!"
PY
echo "================================================================================"

PASS=0
FAIL=0
TOTAL=0

for script in "$POC_DIR"/poc_*.py; do
    TOTAL=$((TOTAL + 1))
    name="$(basename "$script")"
    echo ""
    echo ">>> [$TOTAL] Running $name"
    if python3 -B "$script"; then
        PASS=$((PASS + 1))
    else
        echo "!!! FAIL: $name (exit $?)"
        FAIL=$((FAIL + 1))
    fi
done

echo ""
echo "================================================================================"
echo "SUMMARY: $PASS/$TOTAL PASSED, $FAIL FAILED (strict Draft 2020-12 JSON Schema ON)"
echo "================================================================================"

if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
