#!/usr/bin/env bash
# Re-run every PoC of this audit against a CLEAN checkout of 4522c4b; logs go to logs/<poc>.log.
#   usage: ./run_all_pocs.sh <checkout-of-4522c4b> [--with-mutation]
# --with-mutation additionally runs the slow mutation PoCs (~25 min verifier/logic, ~5 min verifier/boundary,
# ~10 min ref/logic, ~10 min excluded-site survival on 12 cores). Use a clean `git worktree` for these:
# tools/mutation_audit.py copies the whole repository once per worker.
set -u
REPO="${1:?usage: run_all_pocs.sh <checkout-of-4522c4b> [--with-mutation]}"
MUT="${2:-}"
cd "$(dirname "$0")"
mkdir -p logs
for p in poc_*.py; do
  case "$p" in
    poc_mutation_vector_only_oracle.py|poc_mutation_excluded_sites_survive.py) continue ;;
  esac
  echo "== $p"
  timeout 3600 python3 "$p" --repo "$REPO" > "logs/${p%.py}.log" 2>&1
  grep -h '^RESULT' "logs/${p%.py}.log" || tail -2 "logs/${p%.py}.log"
done
if [ "$MUT" = "--with-mutation" ]; then
  python3 poc_mutation_excluded_sites_survive.py --repo "$REPO" > logs/poc_mutation_excluded_sites_survive.log 2>&1
  for tm in "verifier logic" "verifier boundary" "ref logic"; do
    set -- $tm
    python3 poc_mutation_vector_only_oracle.py --repo "$REPO" --target "$1" --mode "$2" \
      --json-out "logs/mut_vector_only_$1_$2.json" > "logs/mut_vector_only_$1_$2.log" 2>&1
    grep -h 'Mutation audit' "logs/mut_vector_only_$1_$2.log"
  done
fi
