#!/usr/bin/env bash
# Slice F — run every check/PoC sequentially (<= 1 process at a time) and print the RESULT lines.
# Usage: bash run_all.sh [REPO_ROOT]
set -u
ROOT="${1:-/home/agent/seallink-spec-d27-cold-ced2a8-f}"
PY=/home/agent/seallink-spec-d27-cold-ced2a8-env/v312/bin/python
cd "$(dirname "$0")"
for s in f01_nostr_disjointness_scope.py f02_superseded_casefold_scope.py f03_runners_shard_size.py \
         f04_site_render_golden.py f05_tag_parity_subject.py f06_promotion_allowlist_conflict.py \
         f07_adr025_termination_mempool.py f08_low_stale_text.py \
         check_headers.py check_conformance_examples.py check_digest_framing.py check_links.py \
         check_section_refs.py check_counts.py; do
  printf '%-40s ' "$s"
  "$PY" -B -I "$s" "$ROOT" 2>&1 | grep -E '^RESULT:' | tail -1
done
