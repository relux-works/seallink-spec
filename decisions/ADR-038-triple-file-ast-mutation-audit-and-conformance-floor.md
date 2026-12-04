# ADR-038: Defeating "Green CI Illusion": Triple-File 4-Mode AST Mutation Audits, `conformance/floor.json`, and Signed Releases (`ALLOWED_SIGNERS`)

- **Status:** `Accepted (v1.0)`
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.4` (100% `refusal-return`) -> `draft.5` (3-mode verifier mutations) -> `draft.16` (added `seallink_ref.py`) -> `draft.17` (3-file AST mutator across `ref`/`verifier`/`adapter`, `conformance/floor.json`, `.pyc` cache fix) -> `draft.18` (4-mode `--strict-semantic` + `logic` CI gate, extended AST operators, `release.yml` explicit annotated tag fetch & `TAG_COMMIT` pinning, `deploy-site.yml` `origin/main` signer staging & secret isolation) -> `draft.19` (`D19-DEC-10B` honest `--vectors-only` 4-mode verifier CI gate alongside `100.0%` full audit; `D19-FIX-19` closed AST blind spots, embedded tag-name replay guard, Tag↔Version↔16 `$id` check, complete `deploy-site.yml` tag isolation, 2-seed `release.yml` determinism) -> `draft.20` (`D20-DEC-10` exact-coverage accelerated `mutation_audit.py`, pure portable `--vectors-only` excluding Python monkeypatch meta-tests, closed 4 AST blind spots [multi-code ternaries, dynamic `REFUSE`, `Assign`/`AnnAssign` `BoolOp`s, trailing `_is_short_circuit_guard`], `ref --vectors-only` CI/Release gate, relative timeout + hard `timeout == 0` check, direct `floor.json` kill-rate enforcement, `needs: [lint, publish]`, `python3 -I`, `persist-credentials: false`, `well-known/` symlink ban, `/\` link sanitizer, `/conformance/schemas/*` headers, & verbatim immutable historical archive preservation)
- **Normative Anchors:** [`conformance/floor.json`](../conformance/floor.json), [`CONFORMANCE.md §4`](../CONFORMANCE.md), [`tools/mutation_audit.py`](../tools/mutation_audit.py), [`ALLOWED_SIGNERS`](../ALLOWED_SIGNERS)
- **Related ADRs:** [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Standard line coverage creates a dangerous illusion of security: during the `draft.15` audit, `S14:H4` demonstrated that deleting FIDO2 `challenge`, `rpIdHash`, and `origin` checks in `tools/seallink_ref.py` left the entire CI suite 100% green because `mutation_audit.py` mutated only `seallink_verifier.py`! In `draft.16`, line-regex matching also skipped `return False` statements carrying inline comments (`0/90`) and stale `.pyc` bytecode occasionally masked mutants.

## Decision Drivers

- Ensure every single security guard, refusal code, comparison boundary, and boolean connective across **all three** reference modules (`seallink_ref.py`, `seallink_verifier.py`, `nc_rpc_adapter.py`) is proven necessary by a failing conformance test.
- Prevent silent suite gutting, schema loosening, or accidental drops in test counts across commits.
- Guarantee end-to-end supply-chain integrity from git commits and tags (`ALLOWED_SIGNERS`) to immutable live `$id` schemas on `seallink.org`.

## Considered Alternatives (and Why Rejected)

- **Line/branch coverage alone:** Proves a line ran, never that removing or inverting its security check causes a test to fail.
- **Verifier-only regex mutation testing (`draft.4`–`draft.15`):** Left cryptographic primitives (`seallink_ref.py`) and RPC observation logic (`nc_rpc_adapter.py`) completely unmutated, and missed commented `return False` guards.
- **Mutable schema URLs or unsigned release tags:** Allows silent retroactive modification of `$id` schemas already referenced by deployed verifiers.

## Decision

Institutionalize four hard CI/Release defense-in-depth gates:

1. **Triple-file 4-mode AST mutation auditor + pure portable `--vectors-only` oracle (`tools/mutation_audit.py`, `D19-DEC-10B`, `D19-FIX-19`, `D20-DEC-10`):** Uses Python AST rewriting (immune to inline comments and `.pyc` stale-cache bugs; closing all AST blind spots including multi-line `return`/`raise`, `return None` guards, `(False, ...)` tuples, `raise ValueError`, multi-code ternary returns, dynamic `VerifierResult("REFUSE", var)`, boolean-valued `Assign`/`AnnAssign` `BoolOp`s, trailing `_is_short_circuit_guard` clauses, and `in`/`not in`/boolean/boundary sites) across `tools/seallink_verifier.py`, `tools/seallink_ref.py`, and `tools/nc_rpc_adapter.py`, enforcing **100.0% kill-rate (`0` survivors, `0` exceptions, `0` timeouts)** under `--strict-semantic` across ALL 4 modes (`refusal-return`, `wrong-code`, `boundary`, and `logic`). Exact-coverage unit indexing + symlinked read-only worker copies eliminate CI timeouts (`timeout == 0` is a hard infrastructure gate with relative `max(300s, 6x baseline)` timeout + 1-shot serial retry). In addition, CI and Release enforce a **pure portable `--vectors-only` 4-mode audit** over BOTH `seallink_verifier.py` AND `seallink_ref.py` running **exclusively** the portable JSON conformance vectors (`vectors/*.json` with zero Python-only `self_test()` or `run_verifier_mutation_tests()` meta-tests), guaranteeing that external clean-room Go/Rust implementations get the same killing coverage as the Python reference!
2. **Monotonic `conformance/floor.json`:** Enforces hard minimums on normative docs, unique `SL-*` rules, object types, refusal codes, schemas, vector checks, security cases, refuse cases, schema checks, and per-file mutation site & kill-rate floors — enforced directly inside `tools/mutation_audit.py` (both full `100%` and `--vectors-only` `verifier` + `ref` floors) so regressions cannot hide behind deleted tests or duplicated YAML literals (cross-checked in `speclint.py` against registry flags, closed schemas, ADR refusal/rule integrity, and Physical-Consistency Gate invariants).
3. **Byte-identical two-seed vector determinism & canonical NDJSON parity:** Both CI and Release verify `PYTHONHASHSEED=1` vs. `42` produces 0-byte diff across all 9 `vectors/*.json` suites (`D19-FIX-19`), and verify full vs. `--vectors-only` `--emit-ndjson` outputs are byte-identical (`D20-DEC-10`).
4. **Signed supply chain, complete tag isolation, & immutable release archiving (`draft.18`–`draft.20`, `D19-FIX-19`, `D20-DEC-10`):** Git commits and release tags `v*` are cryptographically SSH-signed and verified against `origin/main:ALLOWED_SIGNERS` after explicitly fetching the annotated tag object (`git fetch --no-tags origin "refs/tags/${TAG}:refs/tags/${TAG}" --force`), asserting the signed tag object's embedded `tag` header equals `TAG` (blocking tag-name replay spoofing), checking Tag ↔ `SPEC-*.md` Version ↔ all 16 schema `$id` URLs, pinning exact `TAG_COMMIT` across `lint -> mutation_audit -> vectors_only_mutation_audit -> publish -> deploy_site` (with `needs: [lint, publish]` on `deploy_site` and mandatory non-empty `tag_commit` on `workflow_call`), and installing hash-pinned CI dependencies (`--require-hashes`). `deploy-site.yml` runs with `persist-credentials: false` and `python3 -I` (and `speclint.py` never adds `$PWD/tools` to `sys.path`), stages `ALLOWED_SIGNERS` and trusted Python scripts strictly via `git show origin/main:tools/...` into `${RUNNER_TEMP}/trusted/tools/`, bans symlinks in `well-known/`, normalizes `/\` in link sanitization, serves `/conformance/schemas/*` with CORS/cache headers, runs build in a zero-secret job, and preserves `/releases/<tag>/{schemas,conformance/schemas,registry,vectors}/` and immutable historical `.md`/`.html`/`.sha256` bundles verbatim via each SSH-verified tag's own builder or verified release assets (failing loudly on any missing/mismatched archive artifact with zero silent `except Exception: pass`).

## Consequences and Trade-offs

- **Benefits:** Catches dead checks, weak negative vectors, and subtle boundary off-by-ones mechanically on every release; builds high confidence for independent auditors and clean-room implementers.
- **Costs / Accepted Limits:** Longer CI runtimes (parallelized across GitHub Actions matrices) and strict discipline required whenever adding new reference branches (every guard must carry a killing test vector).

## Reconsideration / Evolution Path (`v2` / SLIP)

Thresholds in `conformance/floor.json` ratchet strictly upward (lowered only with an explicit `CHANGELOG.md` justification when removing dead code).
