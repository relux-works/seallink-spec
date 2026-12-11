#!/usr/bin/env bash
# Run only against the pinned tree. Nothing from the caller's working tree is an input to the verifier.
set -euo pipefail
artifact=$(cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(git -C "$artifact" rev-parse --show-toplevel)
pin=bff37882bcfdc0c13a3f72920d9c4699480a575b
tree=d42d7b36c3cc271510377954d7864dadacdca163
case "${1:-all}" in all|examples|vectors) mode=${1:-all};; *) echo 'usage: run_all.sh [all|examples|vectors]' >&2; exit 2;; esac
if [[ -n ${D27_PYTHON:-} ]]; then py=$(command -v "$D27_PYTHON")
elif command -v python3.12 >/dev/null; then py=$(command -v python3.12)
else py=$(command -v python3.11); fi
test "$(git -C "$repo" rev-parse "$pin^{tree}")" = "$tree"
mkdir -p "$repo/.temp"
scratch=$(mktemp -d "$repo/.temp/draft27-repro.XXXXXX")
scratch=$(cd "$scratch" && pwd -P)
mkdir -p "$scratch"/{src,home,cache,config,tmp}
git -C "$repo" archive "$pin" | tar -xf - -C "$scratch/src"
# Preserve the scratch directory and exact inputs for inspection. No mutable checkout is imported.
cd "$scratch/src"
printf 'source=%s tree=%s mode=%s\n' "$pin" "$tree" "$mode"
clean=(env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$scratch/home" USERPROFILE="$scratch/home"
       XDG_CACHE_HOME="$scratch/cache" XDG_CONFIG_HOME="$scratch/config" TMPDIR="$scratch/tmp"
       TMP="$scratch/tmp" TEMP="$scratch/tmp" LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
       PYTHONNOUSERSITE=1 PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1)
"${clean[@]}" "$py" -c 'import sys; assert sys.version_info >= (3, 11); print(sys.version.split()[0])'
"${clean[@]}" "$py" -m venv "$scratch/venv"
python="$scratch/venv/bin/python"
opts=()
if [[ -n ${D27_WHEELHOUSE:-} ]]; then
    [[ "$D27_WHEELHOUSE" == /* && -d "$D27_WHEELHOUSE" ]] || { echo 'D27_WHEELHOUSE must be an absolute directory' >&2; exit 2; }
    opts=(--no-index --find-links "$D27_WHEELHOUSE")
fi
"${clean[@]}" "$python" -m pip install --quiet --only-binary=:all: --require-hashes "${opts[@]}" -r tools/requirements-ci.txt
"${clean[@]}" "$python" -c 'from importlib.metadata import version; print(", ".join(f"{p}={version(p)}" for p in ("attrs","jsonschema","jsonschema-specifications","referencing","rpds-py")))'
if [[ "$mode" != vectors ]]; then
    cp "$artifact/test_doc_examples.py" "$scratch/src/"
    "${clean[@]}" "$python" test_doc_examples.py
    echo 'examples_exit=0'
fi
if [[ "$mode" != examples ]]; then
    "${clean[@]}" "$python" tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$scratch/results.ndjson"
    "${clean[@]}" "$python" - "$scratch/results.ndjson" <<'PY'
import hashlib, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
print(f"canonical_ndjson_rows={len(data.splitlines())} sha256={hashlib.sha256(data).hexdigest()}")
PY
    echo 'vectors_exit=0'
fi
