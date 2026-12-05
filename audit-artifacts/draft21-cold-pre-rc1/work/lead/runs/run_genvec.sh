#!/bin/bash
# Two-seed vector regeneration determinism (mirrors release.yml step) in a throwaway clone at bd4e015.
G=/tmp/claude-1001/s/447856876254/scratchpad/genvec
S=/tmp/claude-1001/s/447856876254/scratchpad/runs
PY=/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python
cd $G
sha256sum vectors/*.json > $S/genvec_committed.sha
( time PYTHONHASHSEED=1 $PY -P -s tools/gen_vectors.py ) > $S/genvec_seed1.log 2>&1; echo "exit=$?" >> $S/genvec_seed1.log
sha256sum vectors/*.json > $S/genvec_seed1.sha
git diff --stat -- vectors/ > $S/genvec_seed1.diffstat
( time PYTHONHASHSEED=42 $PY -P -s tools/gen_vectors.py ) > $S/genvec_seed42.log 2>&1; echo "exit=$?" >> $S/genvec_seed42.log
sha256sum vectors/*.json > $S/genvec_seed42.sha
git diff --stat -- vectors/ > $S/genvec_seed42.diffstat
git status --porcelain > $S/genvec_status.txt
diff $S/genvec_committed.sha $S/genvec_seed1.sha && diff $S/genvec_seed1.sha $S/genvec_seed42.sha && echo "DETERMINISTIC+MATCHES-COMMITTED" > $S/genvec_verdict.txt || echo "MISMATCH" > $S/genvec_verdict.txt
