#!/usr/bin/env bash
# Live Namecoin Core nc28.0 re-verification (REPORT.md §7). Non-deterministic by nature (chain tip, regtest txids).
#   run_live.sh <repo> <commit> <scratch-dir> <python with jsonschema>=4.18> <nc28.0 bin dir> <mainnet datadir>
# 1) the repository's 8-trace regtest harness from a pristine `git archive`, with raw-transaction capture
# 2) independent decode of every accepted transaction (node txid / `namecoin-tx -json` / own parser) + verdict diff
# 3) throwaway regtest nodes: -prune vs -txindex (SPEC-02:31 note), OP_RETURN relay boundary 42..84 bytes
# 4) read-only JSON-RPC against the synced mainnet node: consensus parity + multi-page Tier-2 SPV end to end
set -euo pipefail
REPO=$1 COMMIT=$2 SCR=$3 PY=$4 BIN=$5 DD=$6
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$SCR/live-out"
rm -rf "$SCR/live-repo" "$OUT" "$SCR/policy-work" && mkdir -p "$SCR/live-repo" "$OUT" "$SCR/home" "$SCR/tmp"
git -C "$REPO" archive "$COMMIT" | tar -x -C "$SCR/live-repo"
export PYTHONDONTWRITEBYTECODE=1
env HOME="$SCR/home" TMPDIR="$SCR/tmp" "$PY" "$HERE/run_traces_capture.py" --repo "$SCR/live-repo" --bin-dir "$BIN" --out-dir "$OUT" \
  | tee "$OUT/live-traces-pass.txt"
"$PY" "$HERE/decode_capture.py" --capture "$OUT/rpc-capture.json" --live "$OUT/observed-traces.live.json" \
  --recorded "$SCR/live-repo/conformance/traces-regtest/observed-traces.json" --bin-dir "$BIN" \
  --out "$OUT/live-regtest.json" --evidence-out "$OUT/regtest-broadcasts.json"
env HOME="$SCR/home" TMPDIR="$SCR/tmp" "$PY" "$HERE/nc28_regtest_policy.py" --repo "$SCR/live-repo" --bin-dir "$BIN" \
  --work "$SCR/policy-work" --out "$OUT/regtest-policy.json"
"$PY" "$HERE/nc28_mainnet.py" --repo "$SCR/live-repo" --datadir "$DD" --out "$OUT/live-mainnet.json"
echo "live outputs in $OUT"
