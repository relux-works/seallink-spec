#!/usr/bin/env bash
# Runs every slice-G script twice (python -I => PYTHONHASHSEED ignored, random hash seed per run) plus once with
# PYTHONHASHSEED=7/99 under -P -s, and compares stdout byte-for-byte. Sequential (machine is loaded).
cd /home/agent/seallink-spec-d24-cold-7a6ae2d2 || exit 2
PY=/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python
W=audit-artifacts/draft24-cold-pre-rc1/work/G-governance-docs
T=$(mktemp -d /tmp/claude-1001/s/511564478008/scratchpad/gdet.XXXX)
out=$W/determinism.log; : > $out
for s in check_status_headers.py check_open_questions.py check_backslashes.py poc_conformance41_codespans.py check_links.py check_adr_index.py poc_adr_decision_d24.py poc_changelog_r23_traceability.py poc_session_halt_checkpoint_debit.py poc_cleanroom_allowlist.py poc_guide01_promotion_text.py poc_maturity_header_freeze.py check_governance_parity.py poc_published_claims_d24.py poc_statement_head_crossclass.py repo_counts_d24.py; do
  $PY -I $W/$s > $T/a.txt 2>&1; ea=$?
  $PY -I $W/$s > $T/b.txt 2>&1; eb=$?
  PYTHONHASHSEED=7 $PY -P -s $W/$s > $T/c.txt 2>&1; ec=$?
  PYTHONHASHSEED=99 $PY -P -s $W/$s > $T/d.txt 2>&1; ed=$?
  if cmp -s $T/a.txt $T/b.txt && cmp -s $T/a.txt $T/c.txt && cmp -s $T/a.txt $T/d.txt && [ $ea = $eb ] && [ $ea = $ec ] && [ $ea = $ed ]; then st=IDENTICAL; else st=DIFFERENT; fi
  echo "$s exit=$ea/$eb/$ec/$ed sha256=$(sha256sum < $T/a.txt | cut -c1-16) $st :: $(tail -1 $T/a.txt | cut -c1-140)" >> $out
done
rm -rf $T
echo DONE >> $out
