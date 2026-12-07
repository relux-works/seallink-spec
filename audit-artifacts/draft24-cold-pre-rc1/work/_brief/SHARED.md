# Shared brief: SealLink v1.0.0-draft.24 cold pre-rc1 qualification (slice auditors)

You are one of several parallel slice auditors reviewing SealLink `v1.0.0-draft.24` with fresh eyes before the `v1.0.0-rc1` freeze. The lead auditor assembles the final report. The lead runs speclint, the mutation audit, the regtest trace checks, the digest recomputation and the live-site/GitHub ops checks. Do not repeat those unless your slice prompt says so.

## Target (verified by the lead)
- Repo checkout (READ-ONLY except your own work dir): `/home/agent/seallink-spec-d24-cold-7a6ae2d2`
  - HEAD = `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` = tag `v1.0.0-draft.24`. Tree `487552175261ab2c8d2a81c6b785d1ef597ac5d5`, tag object `d54911cd6e383e234950fcc8861bf9f5e1da5620`. The SSH tag signature verifies against `ALLOWED_SIGNERS`.
- Your writable dir: `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/<your-slice>/`. Write ALL scripts, PoCs and logs there. Do not create or modify files anywhere else in the repo (no edits to tracked files, ever).
- Do NOT run git commands that change state (commit, checkout, switch, stash, reset, clean, worktree, branch, fetch, push). Read-only `git show`, `git log`, `git diff`, `git grep` are fine. Prior audit branches are already fetched as `origin/audit/draft23-*` (`cleanroom-go`, `cleanroom-rust`, `cold-pre-rc1`, `cold-pre-rc1-astra`, `cold-pre-rc1-cc2b6a85`, `cold-pre-rc1-neon`, `cold-redteam`) and can be read with `git show origin/audit/<branch>:<path>`. `git diff 945e99c 58ab5b5 -- <path>` shows exactly what draft.24 changed.
- Do NOT touch `/home/agent/seallink-spec` (a shared checkout used by other agents — two other sessions are auditing the same tag there right now) or any other `/home/agent/seallink-spec-*` dir. Exception: read-only use of the previous audit listed below.
- Python: `/tmp/claude-1001/s/511564478008/scratchpad/venv312/bin/python` = CPython 3.12.16 with hash-pinned `jsonschema==4.23.0` + `referencing`. Use `-P -s` when importing anything from the repo. System `python3` is 3.14 without the pinned jsonschema. No other third-party packages; if you need crypto, write it in pure Python. `go` and `ssh-keygen` (OpenSSH 10.x) are available.
- Canonical NDJSON emitted by the reference (lead run): `audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson`.
  - Command: `PYTHONHASHSEED=1 python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson`, 0 errors.
  - 3,414 rows, sha256 `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff`, all rows `ok:true`.
  - Row diff vs draft.23 (3,261 rows): `audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/ndjson_d23_vs_d24_rowdiff.txt` — 156 NEW rows, 3 GONE rows (`d7-b08-agent-session-checkpoint-zero-debit-admit`, `d19-mc2-ac-fido2-sub-localhost-admit`, `d19-mc2-au-fido2-sub-localhost-admit`), 2 CHANGED rows (`d9-m5-0x10-missing-block-time-locked-out-promotes` ADMIT_WARD -> REFUSE ORIGIN_STATUS_INCOMPLETE; `d19-mc1-fido2-origin-bad-rp-host` ADMIT -> REFUSE AUTH_CHALLENGE_INVALID).
  - Use the NDJSON to diagnose, never as an input to a "clean-room derivation".
- The machine is shared and LOADED: 12 cores; the lead runs 8 mutation workers and a twin session runs 7 more. Run at most 1–2 heavy Python processes at a time.
  - Do NOT run `tools/mutation_audit.py`, `tools/speclint.py` (full), `tools/gen_vectors.py` or `run_traces_regtest.py` unless your slice prompt explicitly says so.
  - `vectors/security-conformance.json` is ~99 MB: parse it once per script.
- Network: read-only fetches of public sources are allowed if really needed (Namecoin Core source, RFC text). Put downloads in `/tmp/claude-1001/s/511564478008/scratchpad/dl-<slice>/`. Never execute downloaded code. Never send user- or project-identifying data anywhere.

## Normative reader corpus (the clean-room boundary)
The 41 normative files are listed exactly in `CONFORMANCE.md §4.1` item 1:
- `spec/SPEC-00..07` (8 files);
- `schemas/*.schema.json` (15);
- `registry/*.json` (10);
- the decided `profiles/PROFILE-{agent,artifact,mail}-v1.md` (3; NOT `profiles/drafts/`);
- `conformance/schemas/{chainview,independent-verification}.schema.json` (2);
- `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`.

Clean-room readers may additionally use the data in the 9 `vectors/*.json` files, `conformance/traces-regtest/SHA256SUMS` and `conformance/floor.json`.

Informative only: `decisions/ADR-*.md`, `decisions/README.md`, `guides/GUIDE-01*.md`, `README.md`, `CHANGELOG.md`, `archive/`.
- **Clean-room slices MUST NOT read `tools/*.py`, `conformance/traces-regtest/run_traces_regtest.py`, `conformance/p2a-regtest/p2a_peer.py`, or any other implementation code** (including the draft.23 Go/Rust clean-room code on the audit branches — those are implementations too). Your slice prompt says whether you are clean-room. Work only from the normative corpus + vectors. If the corpus is insufficient to reproduce an expected vector outcome, that gap is a FINDING; do not "fix" it by peeking at code.
- Non-clean-room ("white-box") slices may read `tools/` when needed. Every finding must still be anchored to normative text, or to a published claim in README/CHANGELOG/CONFORMANCE/release notes.
- To confirm what the REFERENCE does, a white-box slice (or the lead) may drive it. Entry point for `security-conformance.json` cases: `tools/build_security_suite.execute_security_case(case)`, imported with `sys.path.insert(0, 'tools')` (run from the repo root, venv python `-P -s`). Pre-import `build_security_suite`, `build_refusal_matrix` and `speclint` once in the parent if you loop over many cases. A PoC that mutates a COPY of a positive fixture (one field) and shows the reference ADMITs something the spec says MUST be refused (or vice versa) is the gold standard.

## What draft.24 claims (read `CHANGELOG.md` lines 5-34 once; `git diff 945e99c 58ab5b5 --stat` for scope)
draft.24 claims to close 100% of the findings of 7 draft.23 audit/clean-room tracks (`R23-1`..`R23-7`) via `D24-FIX-01..22`, plus 7 ratified "governance forks" (#1–#7) and 10 "CAA-1 precision traps".

The previous cold audit of draft.23 by this lead is `R23-6` in the CHANGELOG: NO-GO, 4 BLOCKER / 10 HIGH / 27 MEDIUM / 22 LOW + 6 OPS. It lives READ-ONLY at `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/` (`REPORT.md`, `work/<slice>/FINDINGS.md`, `poc_*.py`). The draft.23 red-team (`R23-3`, 42 PoCs F-01..F-42) is on `origin/audit/draft23-cold-redteam`.
- Copy and adapt prior PoCs into your own dir (line numbers and case ids moved).
- Part of your job is re-checking whether each prior finding in your slice is REALLY fixed, not just re-worded. Finding NEW defects matters MORE — especially in machinery ADDED or CHANGED in draft.24 (`git diff 945e99c 58ab5b5`). Experience from 10 prior rounds: most blockers sit in newly added machinery, in "fixes" that patched the reference without updating the normative text (or vice versa), in new vectors whose expected outcome the text does not determine, and in fixes that close the exact PoC but not its sibling (other entry point, other mode, other role, cold vs warm path).

## Severity scale
- **BLOCKER**: must be fixed before freezing rc1. Any one of these qualifies:
  - a normative contradiction or omission that stops a conforming clean-room implementation from reproducing the canonical NDJSON (a vector outcome not derivable from, or contradicting, the 41-file corpus);
  - a false ADMIT or security bypass reachable under the spec;
  - a release/rc1 gate that fails open;
  - a published qualification claim that is false in a way that invalidates the rc1 evidence.
- **HIGH**: a serious normative, interop or security defect with a narrower blast radius, or a strong-wording claim that is materially false.
- **MEDIUM**: a real inconsistency or ambiguity a careful implementer could get wrong; a missing negative vector for a normative MUST; a moderate claim mismatch.
- **LOW**: editorial issues, minor doc drift, hardening nits.
- **Zero findings is a valid and welcome result.** Do not inflate severity, and do not report speculation as a finding. Mark borderline or unverified issues `NOTE (unconfirmed)` and keep them out of the findings table. Two LOW items are already logged for draft.25 and must NOT be re-reported: `tools/verify_rc1_gate.py:1425` PEP 701 f-string backslash on Python 3.11, and `CHANGELOG.md:7` `+57` vs `+65` arithmetic prose nit.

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
- Try to write your report as `FINDINGS.md` in your work dir. If the harness blocks writing `.md` files, do not fight it.
- In all cases your FINAL MESSAGE must contain the complete report in English markdown (the lead saves it verbatim as `FINDINGS.md` if needed). Sections:
  1. Scope & method.
  2. Verified clean: a table of check | evidence | result.
  3. Findings: a table of ID | severity | title | anchors, then one block per finding with anchors + quotes, failure scenario, PoC path + observed output, and fix.
  4. Prior-finding regression: a table of draft.23 ID | status at draft.24 (FIXED / PARTLY / NOT FIXED / N/A) | evidence.
  5. Notes (unconfirmed).
  6. Files created.
- Prefix your finding IDs with your slice letter (e.g. `A-01`). Be factual and concise, give exact numbers, and use no marketing language.
