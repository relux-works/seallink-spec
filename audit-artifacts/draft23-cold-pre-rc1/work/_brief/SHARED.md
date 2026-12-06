# Shared brief: SealLink v1.0.0-draft.23 cold pre-rc1 qualification (slice auditors)

You are one of several parallel slice auditors reviewing SealLink `v1.0.0-draft.23` with fresh eyes before the `v1.0.0-rc1` freeze. The lead auditor assembles the final report. The lead runs speclint, the mutation audit, the regtest trace checks and the live-site/GitHub ops checks. Do not repeat those unless your slice prompt says so.

## Target (verified by the lead)
- Repo checkout (READ-ONLY except your own work dir): `/home/agent/seallink-spec-d23-cold-cc2b6a85`
  - HEAD = `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` = tag `v1.0.0-draft.23`. Tree `5aa98fec19359ed4784e03819babb7cd29c42ca1`, tag object `d750960bd4acf0d7b05a84d4cec09d95024faff6`. The SSH tag signature verifies against `ALLOWED_SIGNERS`.
- Your writable dir: `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/<your-slice>/`. Write ALL scripts, PoCs and logs there. Do not create or modify files anywhere else in the repo.
- Do NOT run git commands that change state (commit, checkout, switch, stash, reset, clean, worktree, branch, fetch, push). Read-only `git show`, `git log`, `git diff`, `git grep` are fine. Prior audit branches are already fetched as `origin/audit/draft22-*` and can be read with `git show origin/audit/<branch>:<path>`.
- Do NOT touch `/home/agent/seallink-spec`, which is a shared checkout used by other agents. Do not touch any other `/home/agent/seallink-spec-*` dir either. The one exception is read-only use of the previous audit's artifacts listed below.
- Python: `/tmp/claude-1001/s/276296953222/scratchpad/venv312/bin/python`, which is CPython 3.12.16 with hash-pinned `jsonschema==4.23.0` + `referencing`. Use `-P -s` when importing anything from the repo. System `python3` is 3.14 without the pinned jsonschema. There are no other third-party packages; if you need crypto, write it in pure Python. `go` 1.26 and `ssh-keygen` (OpenSSH 10.2) are available.
- Canonical NDJSON emitted by the reference: gzip at `audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz`.
  - Command: `speclint.py --strict --require-jsonschema --emit-ndjson`, PYTHONHASHSEED=1.
  - It is byte-identical to the `--vectors-only` output with seed 42.
  - 3,261 rows, sha256 `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`, all rows `ok:true`.
  - Use it to diagnose, never as an input to a "clean-room derivation".
- The machine is shared: 12 cores, and the lead is running a 10-worker mutation audit. Run at most 2 heavy Python processes at a time.
  - Do NOT run `tools/mutation_audit.py`, `tools/speclint.py`, `tools/gen_vectors.py` or `run_traces_regtest.py`.
  - `vectors/security-conformance.json` is 95 MB: parse it once per script.
- Network: read-only fetches of public sources are allowed if really needed (Namecoin Core source, RFC text). Put downloads in `/tmp/claude-1001/s/276296953222/scratchpad/dl-<slice>/`. Never execute downloaded code. Never send user- or project-identifying data anywhere.

## Normative reader corpus (the clean-room boundary)
The 41 normative files are listed exactly in `CONFORMANCE.md §4.1` item 1:
- `spec/SPEC-00..07` (8 files);
- `schemas/*.schema.json` (15);
- `registry/*.json` (10);
- the decided `profiles/PROFILE-{agent,artifact,mail}-v1.md` (3; NOT `profiles/drafts/`);
- `conformance/schemas/{chainview,independent-verification}.schema.json` (2);
- `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`.

Clean-room readers may additionally use the data in the 9 `vectors/*.json` files and `conformance/traces-regtest/SHA256SUMS`.

Informative only: `decisions/ADR-*.md`, `decisions/README.md`, `guides/GUIDE-01*.md`, `README.md`, `CHANGELOG.md`, `archive/`.
- **Clean-room slices MUST NOT read `tools/*.py`, `conformance/traces-regtest/run_traces_regtest.py`, `conformance/p2a-regtest/p2a_peer.py`, or any other implementation code.** Your slice prompt says whether you are clean-room. Work only from the normative corpus + vectors. If the corpus is insufficient to reproduce an expected vector outcome, that gap is a FINDING; do not "fix" it by peeking at code.
- Non-clean-room slices may read `tools/` when needed. Every finding must still be anchored to normative text, or to a published claim in README/CHANGELOG/CONFORMANCE/release notes.
- To confirm that the REFERENCE behaves as you derive, a non-clean-room slice (or the lead) may drive it. The entry point is `tools/build_security_suite.execute_security_case(case)` for `security-conformance.json` cases, imported with `sys.path.insert(0, 'tools')`. Pre-import `build_security_suite`, `build_refusal_matrix` and `speclint` once in the parent if you loop over many cases.

## What draft.23 claims (read CHANGELOG.md lines 5-33 once)
draft.23 claims to close 100% of the findings of 7 draft.22 audit tracks (R22-1..R22-7) via `D23-FIX-01..20`. It also claims 6 ratified "governance forks" (#1–#6, Option A) and "CAA-1 traps #1–#4".

The previous cold audit of draft.22 by this lead is R22-5 in the CHANGELOG: NO-GO, 7 BLOCKER / 11 HIGH / 28 MEDIUM / 17 LOW + 7 OPS. It lives at `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/`, with `REPORT.md` plus `work/<slice>/FINDINGS.md` and `poc_*.py`. It is READ-ONLY.
- You may read it to know what was found before, and re-use or adapt its PoCs. Copy them into your own dir and adapt them to draft.23 (line numbers and case ids moved; the old PoCs assume the draft.22 tree).
- Part of your job is re-checking whether each prior finding in your slice is REALLY fixed, not just re-worded. Finding NEW defects matters even more, especially in machinery ADDED or CHANGED in draft.23. Past experience says most blockers sit in newly added machinery and in "fixes" that patched the reference without updating the text, or vice versa.
- Other draft.22 tracks are on `origin/audit/draft22-{cleanroom-go,cleanroom-rust,targeted-security,cold-redteam,cold-pre-rc1,cold-pre-rc1-astra}`, readable with `git show`. Use them only to know prior claims.

## Severity scale
- **BLOCKER**: must be fixed before freezing rc1. Any one of these qualifies:
  - a normative contradiction or omission that stops a conforming clean-room implementation from reproducing the canonical NDJSON (a vector outcome not derivable from, or contradicting, the 41-file corpus);
  - a false ADMIT or security bypass reachable under the spec;
  - a release/rc1 gate that fails open;
  - a published qualification claim that is false in a way that invalidates the rc1 evidence.
- **HIGH**: a serious normative, interop or security defect with a narrower blast radius, or a strong-wording claim that is materially false.
- **MEDIUM**: a real inconsistency or ambiguity a careful implementer could get wrong; a missing negative vector for a normative MUST; a moderate claim mismatch.
- **LOW**: editorial issues, minor doc drift, hardening nits.
- **Zero findings is a valid and welcome result.** Do not inflate severity, and do not report speculation as a finding. Mark borderline or unverified issues `NOTE (unconfirmed)` and keep them out of the findings table.

## Evidence standard (mandatory for every finding)
1. Exact anchors: `path:line` for each normative statement involved, with short verbatim quotes.
2. A reproducible PoC `poc_<short_slug>.py` in your work dir:
   - runs from the repo root with the venv python, deterministically and offline;
   - ends by printing exactly one line, `RESULT: CONFIRMED` or `RESULT: NOT-CONFIRMED`, plus a one-line reason;
   - exits 0 if confirmed, 1 if not, 2 on error.
3. A concrete failure scenario: inputs → what the spec requires → the observed or derived contradictory result.
4. A minimal, architecturally clean fix in 1–3 sentences.

Also record **verified-clean checks**: what you tested that holds, with the exact script or command and its result. The final report needs a full empirical verification log, so clean results matter as much as findings.

## Output
- Subagents in this environment generally CANNOT write `.md`/`.txt` report files; the harness blocks it. Do not fight that. Your scripts and logs (`*.py`, `*.log`, `*.json`) are fine.
- Your FINAL MESSAGE must contain the complete report in English markdown. The lead saves it verbatim as `FINDINGS.md`. Sections:
  1. Scope & method.
  2. Verified clean: a table of check | evidence | result.
  3. Findings: a table of ID | severity | title | anchors, then one block per finding with anchors + quotes, failure scenario, PoC path + observed output, and fix.
  4. Prior-finding regression: a table of draft.22 ID | status at draft.23 (FIXED / PARTLY / NOT FIXED / N/A) | evidence.
  5. Notes (unconfirmed).
  6. Files created.
- Prefix your finding IDs with your slice letter (e.g. `A-01`). Be factual and concise, give exact numbers, and use no marketing language.
