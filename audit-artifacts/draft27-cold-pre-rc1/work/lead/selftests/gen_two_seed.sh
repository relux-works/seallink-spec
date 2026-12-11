#!/bin/bash
# Two-seed vector regeneration determinism (mirrors .github/workflows/ci.yml:38-54) in a scratch worktree
set -u
PY=$1
cd "$2"
H1=$(PYTHONHASHSEED=1 $PY -P -s -c 'print(hash("seallink-seed-probe"))')
H42=$(PYTHONHASHSEED=42 $PY -P -s -c 'print(hash("seallink-seed-probe"))')
echo "hash seed probe: H1=$H1 H42=$H42 distinct=$([ "$H1" != "$H42" ] && echo yes || echo NO)"
s=$(date +%s)
PYTHONHASHSEED=1 $PY -P -s tools/gen_vectors.py > /dev/null 2>&1; echo "gen seed1 exit=$? secs=$(( $(date +%s)-s ))"
sha256sum vectors/*.json > /tmp/claude-1001/s/163982517416/scratchpad/seed1.sha
git diff --stat --exit-code -- vectors/ && echo "seed1: vectors byte-identical to tag"
s=$(date +%s)
PYTHONHASHSEED=42 $PY -P -s tools/gen_vectors.py > /dev/null 2>&1; echo "gen seed42 exit=$? secs=$(( $(date +%s)-s ))"
sha256sum vectors/*.json > /tmp/claude-1001/s/163982517416/scratchpad/seed42.sha
diff -u /tmp/claude-1001/s/163982517416/scratchpad/seed1.sha /tmp/claude-1001/s/163982517416/scratchpad/seed42.sha && echo "seed1 vs seed42: identical sha256 set"
git diff --stat --exit-code -- vectors/ && echo "seed42: vectors byte-identical to tag"
git status --porcelain | head
