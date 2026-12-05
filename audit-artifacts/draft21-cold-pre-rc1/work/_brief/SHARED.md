# Shared brief: SealLink v1.0.0-draft.21 cold pre-rc1 qualification (slice auditors)

You are one of several parallel slice auditors. Each slice is reviewing SealLink `v1.0.0-draft.21` with fresh eyes before the `v1.0.0-rc1` freeze. The lead auditor assembles the final report. The lead already ran speclint, the mutation audit, the regtest trace checks, the rc1 gate dry-run and the GitHub ops checks, so do not repeat those.

## Target (verified by the lead)
- Repo checkout (READ-ONLY except your own work dir): `/home/agent/seallink-spec-d21-cold-66`
  - Branch `audit/draft21-cold-pre-rc1-c86688`, HEAD = `bd4e015af0be5502baa41aeaeeb1e22023d1cf54` = tag `v1.0.0-draft.21` (tree `f532327945baa88afa4cada3e96d314078ddaffc`, SSH tag signature verified against `ALLOWED_SIGNERS`).
- Your writable dir: `/home/agent/seallink-spec-d21-cold-66/audit-artifacts/draft21-cold-pre-rc1/work/<your-slice>/`. Write ALL scripts, PoCs, and logs there. Do not create or modify files anywhere else in the repo.
- Do NOT run git commands that change state (commit, checkout, switch, stash, reset, clean, worktree, branch). The lead commits.
- Do NOT touch `/home/agent/seallink-spec` (a shared checkout used by other agents) or any other `/home/agent/seallink-spec-*` dir. Other agents are auditing the same tag right now. Ignore their files.
- Python: `/tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python` (CPython 3.12.16 with hash-pinned `jsonschema==4.23.0` + `referencing`) or system `python3` (3.14, jsonschema 4.19.2). No other third-party packages are installed. If you need crypto, write it in pure Python. `node` and `go` are also available.
- Canonical NDJSON emitted by the reference (`speclint.py --strict --require-jsonschema --emit-ndjson`), for comparison: `/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson` (3,050 rows, sha256 `a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738`, byte-identical under PYTHONHASHSEED=1 and 42, full and `--vectors-only`).
- The machine is shared and heavily loaded (12 cores, load ~12). Run at most 2 heavy Python processes at a time. Do NOT run `tools/mutation_audit.py`, `tools/speclint.py`, or `run_traces_regtest.py`; the lead already did. `vectors/security-conformance.json` is 75 MB, so parse it once per script.
- Network: read-only fetches of public sources are allowed when needed (for example Namecoin Core source on GitHub, RFC text). Put downloads in `/tmp/claude-1001/s/447856876254/scratchpad/dl-<slice>/`. Never execute downloaded code. Never send any user or project identifying data to external services.

## Normative reader corpus (the clean-room boundary)
`spec/SPEC-00..07`, `schemas/*.schema.json`, `registry/*.json`, decided `profiles/PROFILE-{agent,artifact,mail}-v1.md` (NOT `profiles/drafts/`), `conformance/schemas/chainview.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`, plus the data in `vectors/*.json`. These are informative only: `decisions/ADR-*.md`, `guides/GUIDE-01*.md`, `README.md`, `CHANGELOG.md`, `archive/`.
- **Clean-room slices (A, E1, E2) MUST NOT read `tools/*.py`, `conformance/traces-regtest/run_traces_regtest.py`, `conformance/p2a-regtest/p2a_peer.py`, or any other implementation code.** Work only from the normative corpus. If the corpus is insufficient to reproduce an expected vector outcome, that gap is a FINDING. Do not "fix" it by peeking at the code.
- Other slices may read `tools/` when they need to, but every finding must be anchored to normative text (or to a published claim in README/CHANGELOG/CONFORMANCE/release notes).

## Severity scale
- **BLOCKER**: must be fixed before freezing rc1. Any one of these qualifies:
  - a normative contradiction or omission that stops a conforming clean-room implementation from reproducing the canonical NDJSON;
  - a false ADMIT or security bypass reachable under the spec;
  - a release/rc1 gate that fails open;
  - a published qualification claim that is false in a way that invalidates the rc1 evidence.
- **HIGH**: a serious normative/interop/security defect with a narrower blast radius, or a strong-wording claim that is materially false.
- **MEDIUM**: a real inconsistency or ambiguity that a careful implementer could get wrong; a missing negative vector for a normative MUST; a moderate claim mismatch.
- **LOW**: editorial issues, minor doc drift, hardening nits.
- **Zero findings is a valid and welcome result.** Do not inflate severity, and do not report speculation as a finding. Mark a borderline or unverified issue `NOTE (unconfirmed)` and keep it out of the findings table.

## Evidence standard (mandatory for every finding)
1. Exact anchors: `path:line` for each normative statement involved. Quote the relevant words verbatim and keep the quotes short.
2. A reproducible PoC script `poc_<short_slug>.py` (or `.sh`) in your work dir.
   - Run it from the repo root with the venv python.
   - It ends by printing exactly one line, `RESULT: CONFIRMED` or `RESULT: NOT-CONFIRMED`, plus a one-line reason.
   - Exit code: 0 if confirmed, 1 if not confirmed, 2 on error.
   - It must be deterministic and offline-capable, unless the finding is about live endpoints.
3. A concrete failure scenario: inputs, then expected result per the spec, then the observed or derived contradictory result.
4. A minimal, architecturally clean fix in 1 to 3 sentences.

Also record **verified-clean checks**: the things you tested that hold, each with the exact command/script and its result. The final report needs a full empirical verification log, so clean results matter as much as findings.

## Output
- Try to write your report to `<your work dir>/FINDINGS.md`. If writing `.md` files is blocked, write `FINDINGS.txt`; if that is also blocked, put the whole report in your final message.
- In every case, your FINAL MESSAGE must contain the complete report in markdown, in English, with these sections:
  1. **Scope & method**: what you read and what you ran.
  2. **Verified clean**: a table of check, evidence (script/command), and result.
  3. **Findings**: a table with ID, severity, title, and anchors; then one block per finding containing anchors with quotes, the failure scenario, the PoC path plus its observed output, and the fix.
  4. **Notes (unconfirmed)**, if any.
  5. **List of files you created.**
- Keep the report factual and concise. Use exact numbers, and no marketing language.
