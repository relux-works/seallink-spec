#!/usr/bin/env bash
# Independent re-run of the release gates of SealLink v1.0.0-draft.17.
#
# Every gate runs on a pristine `git archive` of the reviewed commit, never on the
# working tree, so the audit cannot contaminate (or be contaminated by) local edits.
# Vector determinism uses two further pristine copies (PYTHONHASHSEED=1 and =42)
# and compares both with each other AND with the committed bytes.
#
# Usage:  run_gates.sh <repo> <commit> <scratch-dir> <python>
# Output: <scratch-dir>/gates/*.log and <scratch-dir>/gates/summary.tsv
set -u
REPO=$(cd "$1" && pwd); COMMIT=$2; SCRATCH=$3; PY=$4
OUT="$SCRATCH/gates"; rm -rf "$OUT"; mkdir -p "$OUT"
export PYTHONDONTWRITEBYTECODE=1
export HOME="$SCRATCH/home"; mkdir -p "$HOME"         # isolated HOME
export TMPDIR="$SCRATCH/tmp"; mkdir -p "$TMPDIR"

fresh() {  # fresh <dir>: pristine copy of the reviewed tree
  rm -rf "$1"; mkdir -p "$1"; git -C "$REPO" archive "$COMMIT" | tar -x -C "$1"
}
gate() {   # gate <name> <dir> <cmd...>: run, log, record exit code and wall time
  local name=$1 dir=$2; shift 2
  local t0=$(date +%s.%N)
  (cd "$dir" && "$@") >"$OUT/$name.log" 2>&1; local rc=$?
  local t1=$(date +%s.%N)
  printf '%s\t%s\t%.1f\n' "$name" "$rc" "$(echo "$t1 - $t0" | bc)" >>"$OUT/summary.tsv"
}

echo "python: $($PY --version 2>&1); jsonschema: $($PY -c 'import importlib.metadata as m;print(m.version("jsonschema"))')" >"$OUT/env.txt"
echo "commit: $COMMIT tree: $(git -C "$REPO" rev-parse "$COMMIT^{tree}")" >>"$OUT/env.txt"

C="$SCRATCH/clean"; fresh "$C"
gate speclint            "$C" "$PY" tools/speclint.py --require-jsonschema
gate nc_rpc_adapter      "$C" "$PY" tools/nc_rpc_adapter.py
gate traces_self_check   "$C" "$PY" conformance/traces-regtest/run_traces_regtest.py --self-check
gate sha256_traces       "$C/conformance/traces-regtest" sha256sum -c SHA256SUMS
gate sha256_p2a          "$C/conformance/p2a-regtest" sha256sum -c SHA256SUMS
gate bundle_check        "$C" "$PY" tools/build_bundle.py --version v1.0.0-draft.17 --check
gate bundle_out          "$C" "$PY" tools/build_bundle.py --version v1.0.0-draft.17 --out "$OUT/bundle.md" --sha256-out "$OUT/bundle.sha256"
gate build_site          "$C" "$PY" tools/build_site.py --version v1.0.0-draft.17 --archive-tags none --out "$OUT/site"
# The gates must not rewrite any tracked file (checked against a second pristine copy).
P="$SCRATCH/pristine"; fresh "$P"
gate tree_unchanged      "$SCRATCH" diff -r -q -x __pycache__ "$P" "$C"

for seed in 1 42; do
  G="$SCRATCH/gen$seed"; fresh "$G"
  gate "gen_vectors_seed$seed" "$G" env PYTHONHASHSEED=$seed "$PY" tools/gen_vectors.py
done
{
  for f in $(cd "$SCRATCH/clean/vectors" && ls *.json); do
    a=$(sha256sum <"$SCRATCH/gen1/vectors/$f" | cut -c1-64)
    b=$(sha256sum <"$SCRATCH/gen42/vectors/$f" | cut -c1-64)
    c=$(sha256sum <"$SCRATCH/clean/vectors/$f" | cut -c1-64)
    s="DIFF"; [ "$a" = "$b" ] && [ "$b" = "$c" ] && s="SAME"
    printf '%s\t%s\t%s\n' "$s" "$c" "$f"
  done
} >"$OUT/determinism.tsv"
grep -q DIFF "$OUT/determinism.tsv"; printf 'determinism\t%s\t0\n' "$([ $? -eq 0 ] && echo 1 || echo 0)" >>"$OUT/summary.tsv"
echo DONE >"$OUT/DONE"
