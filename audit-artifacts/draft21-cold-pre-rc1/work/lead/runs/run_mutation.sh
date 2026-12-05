#!/bin/bash
# Full-mode then vectors-only 4-mode strict-semantic mutation audits on a clean detached worktree at bd4e015.
set -u
M=/home/agent/seallink-spec-d21-cold-66-mut
S=/tmp/claude-1001/s/447856876254/scratchpad/runs
PY=/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python
W=${WORKERS:-8}
cd "$M"
date -u +%FT%TZ > $S/mut_full.start
/usr/bin/time -v $PY -I tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers $W --json-out $S/mut_full.json > $S/mut_full.stdout 2> $S/mut_full.stderr
echo "exit=$?" > $S/mut_full.exit
date -u +%FT%TZ > $S/mut_vo.start
/usr/bin/time -v $PY -I tools/mutation_audit.py --target all --mode all --strict-semantic --vectors-only --workers $W --json-out $S/mut_vo.json > $S/mut_vo.stdout 2> $S/mut_vo.stderr
echo "exit=$?" > $S/mut_vo.exit
date -u +%FT%TZ > $S/mut.end
git -C "$M" status --porcelain > $S/git_status_after_mut.txt
