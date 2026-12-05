# Lead verification log (draft.21 cold pre-rc1, session c86688)

All commands ran in `/home/agent/seallink-spec-d21-cold-66`, a fresh GitHub clone with HEAD = `bd4e015af0be5502baa41aeaeeb1e22023d1cf54`, unless stated otherwise.
Python is `venv312` = CPython 3.12.16 (uv-provided, the same minor version as CI), with `pip install --require-hashes -r tools/requirements-ci.txt` giving jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0 and jsonschema-specifications 2024.10.1.
System CPython 3.14.4 cannot install the pinned rpds-py 0.20.1, because no cp314 wheel exists, so the pinned set needs ≤ 3.13.

## 0. Target identity
- `git ls-remote`:
  - `refs/tags/v1.0.0-draft.21` = `b25b0a42…` (annotated) → `^{}` = `bd4e015af0be5502baa41aeaeeb1e22023d1cf54`;
  - `refs/heads/main` = `bd4e015…`;
  - tree `f532327945baa88afa4cada3e96d314078ddaffc`. Matches the brief.
- `git -c gpg.ssh.allowedSignersFile=./ALLOWED_SIGNERS tag -v v1.0.0-draft.21` → `Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`.
- The plain branch name `audit/draft21-cold-pre-rc1` was claimed locally by a concurrent `agy` session in the shared checkout, so this delivery uses `audit/draft21-cold-pre-rc1-c86688`.

## 1. speclint (brief-mandated invocations)
| run | command | exit | rows | sha256 | wall |
|---|---|---|---|---|---|
| full | `PYTHONHASHSEED=1 venv312/python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson full.ndjson` | 0 (`PASS: 0 errors.`) | 3050 | `a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738` | 1:42 |
| vectors-only | `PYTHONHASHSEED=42 venv312/python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson vo.ndjson` | 0 (`PASS: 0 errors.`) | 3050 | `a785619c…89738` | 1:23 |
- `cmp full.ndjson vo.ndjson` → byte-identical.
- Hash-seed probe `hash("seallink-seed-probe")`: seed 1 → `1872304965013072234`, seed 42 → `5549968693502786398`. The seeds really differ.
- Row census:
  - per suite: constraints 68, ledger 88, matrix 90, security 2648, trace-01 4, trace-02 8, trace-03 9, trace-04 4, wire 131 (total 3050);
  - `ok=false`: 0; violations of the REFUSE⇔non-empty refusal_code rule: 0; duplicate (suite, id): 0; key set always `{id, ok, refusal_code, suite, verdict}`.
- The `--vectors-only` summary line prints `0/10 verifier mutations killed` while passing. This is cosmetic: vectors-only intentionally skips the Python monkeypatch suites.
- Negative control (throwaway clone): flipping one `predicate_matches[].expected` makes speclint exit 1 (`FAILED with 1 error(s)`) while still writing a 3050-row NDJSON with exactly 1 `ok:false` row. The release/deploy workflows therefore stop at the speclint step before `verify_rc1_gate.py`.

## 2. Published counts (independent recount from vectors/registry)
- security-conformance: 2648 cases, split core 2029 / artifact-notarization 227 / bearer-sessions 106 / service-migration 99 / federated-screening 96 / webauthn-fido2 91. That is 1894 REFUSE, across 43 runners.
- refusal-coverage-matrix: 90 cases over 15 runners, and the code set equals all 90 registered codes.
- 39 object types, 10 registries, 15 schemas. All match CHANGELOG/floor.json.

## 3. Regtest evidence
- `python3 -I conformance/traces-regtest/run_traces_regtest.py --self-check` → exit 0: `run_traces_regtest offline --self-check PASS (... SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified)`.
- `sha256sum -c SHA256SUMS` passes in both `conformance/traces-regtest/` (observed-traces.json, trace-07 fixture) and `conformance/p2a-regtest/` (README.md, p2a_peer.py, observed-result.json).
- Independent checker `work/lead/check_traces_evidence.py` (no `tools/` import): `artifact_sha256` 21/21 match the on-disk bytes. Raw-tx OP_RETURN decode: 19/19, using its own segwit-aware tx parser, with exactly one SLNK output per tx, value 0 sat, and action byte equal to the provenance key. The 19 actions equal all `decided` codes of `registry/opreturn-actions.json` (0x06 is `reserved`). The `0x0c` script is 78 B and the `0x13` script 82 B, as registered.
- Recorded node: `/Satoshi:28.0.0/` (version 280000), regtest, final tip 1374, elapsed 1513.36 s, `node_b_rpcwhitelist_enforced: true`.
- `conformance/p2a-regtest/` tree `2e513a722d7f0cd900a13aece0f31289349f2a5b` is identical at draft.17…draft.21; the last commit touching it is `4ff84e2` (draft.2). Untouched.

## 4. Two-seed vector regeneration determinism (mirrors the release.yml/ci.yml step)
- Done in a throwaway `git clone --shared` at `bd4e015`, by `work/lead`'s `run_genvec.sh`, copied here verbatim:
  `PYTHONHASHSEED=1 venv312/python -P -s tools/gen_vectors.py`, then sha256 and `git diff --stat -- vectors/`, then the same for `PYTHONHASHSEED=42`.
- Both runs exit 0 (5m05s and 4m52s wall on the loaded host). `git diff --stat -- vectors/` is empty after each run, and `git status --porcelain` is empty.
- `sha256sum vectors/*.json` is identical across committed, seed 1 and seed 42. Verdict: `DETERMINISTIC+MATCHES-COMMITTED`.

## 5. conformance/floor.json fail-closed (D21-FIX-28)
- Script: `work/lead/poc_floor_json_fail_closed.py`; log in `poc_floor_json_fail_closed.log`.
- Method: 44 single-change variants of `floor.json`, each run through `mutation_audit.py --list-sites --target all --mode all`, both with and without `--vectors-only`. Floor validation runs before `--list-sites` returns. The variants cover:
  - deletion of every target, op, bucket and mode key under `mutation_min_sites` and `mutation_min_kill_pct`;
  - wrong types: bool, float, negative, `"100"` and `101`;
  - a scalar where a per-mode object is required;
  - unknown targets, ops and buckets;
  - a site floor raised above the actual count.
- The unmodified floor exits 0. All 44 variants exit 1 with a `conformance/floor.json` error in BOTH modes. `RESULT: NOT-CONFIRMED`, meaning no fail-open variant was found.
- Site floors are exact: `--list-sites` gives 5,141 full / 4,964 vectors-only sites, and these equal the floor values one for one. Raising any site floor by 1 fails.
- Caveat (by design): `--functions` (dev spot-check) skips all floor checks. CI never passes it.

## 6. GitHub Release v1.0.0-draft.21 (published 2026-12-05T07:01:58Z by Release run 47484888327)
- `gh api repos/relux-works/seallink-spec/releases/tags/v1.0.0-draft.21`: `prerelease: true`, **`immutable: true`**, target `bd4e015af0be…`.
  For comparison, every earlier release (draft.1–draft.20; draft.17 has none) reports `immutable: false`. So immutable releases became active only for releases published after draft.20.
- Assets and sha256: `seallink-spec-v1.0.0-draft.21.md` = `ead097d7d67940ac906b0418e370bb0f2ae2b57883e817e842da53fb4afdca79` (1,505,440 B) and `seallink-spec-v1.0.0-draft.21.html` = `d28a4d6024eab86b32c37c59d286ae5feccfc88287081ec1f6f6954a8d9605b5` (2,066,254 B).
  The `.sha256` sidecars verify (`sha256sum -c` OK), and the GitHub API `digest` fields match.
- **Reproducibility from the signed tag:** in a clean clone at `bd4e015` I ran `tools/build_bundle.py --version v1.0.0-draft.21` and `tools/build_site.py --version v1.0.0-draft.21 --archive-tags none`. Both `.md` and `.html` are byte-identical to the release assets (`cmp` OK).

## 7. Lead re-verification of slice-A BLOCKER claims (raw artifacts, no slice code)
- **A-01, device_signature_algorithms row order:**
  - `grep -n 'device_signature_algorithms#' full.ndjson` → lines 2966–2970 in the order `owner_command_ed25519, owner_command_p256_low_s, owner_command_ssh_ed25519, owner_command_fido2_es256, owner_command_fido2_eddsa`.
  - The vector's member order and `sorted()` both give `ed25519, fido2_eddsa, fido2_es256, p256_low_s, ssh_ed25519`.
  - RUNNERS.md:266 ("keyed by sorted member name (… list in sorted order …)") and :385 ("sorted member key order for dict sections like `device_signature_algorithms`") are contradicted. CONFIRMED.
- **A-02, log_entry_digests row count:**
  - `vectors/wire-jcs-and-hashes.json → artifact_and_log_primitives.log_entry_digests` has 4 members: `entry_0x01..0x03` and `input_content_addr`.
  - full.ndjson lines 2940–2942 emit 3 rows.
  - RUNNERS.md:277 says "`log_entry_digests` (`#<sorted_key>`, `PASS`)" with no exclusion. In contrast, :266 explicitly says "skipping non-vector `"rule"`". CONFIRMED.
- **A-04, `expected_host_id` vs `local_host_id`:**
  - SPEC-03:196 fails root-cancel closed with `DEVICE_UNAUTHORIZED` on "`subject.host_id != local_host_id`". RUNNERS.md:201 documents `local_host_id` (and not `expected_host_id`) for the `statement` runner.
  - The schema (`runner-contract.schema.json` ~6184/6198) declares both keys without semantics.
  - All 6 `d21-fix28-stmt-override-cancel-*` cases carry `expected_host_id: "id/station-a"` and no `local_host_id`; 0 of all `statement` cases use `local_host_id`.
  - Expected outcomes: 1 ADMIT, 4 MANIFEST_MISMATCH, 1 INVOKE_TIME_INVALID. CONFIRMED.

## 8. draft.21 Release workflow outcome (run 47484888327)
- Jobs:
  - lint: success (05:43–05:52Z);
  - all 11 full-mode Mutation Audit jobs: success;
  - all 5 Honest Vectors-Only jobs: success;
  - Aggregate Floor Gate: success;
  - Bundle & Publish Release: success (07:01:47–07:02:02Z);
  - Deploy / Build Static Site: success (07:02:04–07:05:21Z);
  - **Deploy / Deploy seallink.org to Cloudflare Pages: FAILURE** (07:05:26–07:05:51Z).
- The run conclusion is **failure**.
- Failure text (`gh api repos/relux-works/seallink-spec/actions/jobs/145587375803/logs`): `npx wrangler pages deploy site --project-name=seallink-org --branch=main` → `✘ [ERROR] A request to the Cloudflare API (/accounts/***/pages/projects/seallink-org) failed. Authentication error [code: 10000]` → `##[error]The process '/usr/local/bin/npx' failed with exit code 1`.
- Consequence: the draft.21 GitHub Release exists, but seallink.org was NOT redeployed and still serves the draft.20 deployment. The `production` environment's Cloudflare token is rejected, so every future release, including rc1, will fail at the same step until it is rotated. This is classified as ops (OP-01).

## 9. Upstream CI evidence for the mutation claims (project's own runners, tag bd4e015)
- **Full mode, 4 modes, strict-semantic, `--min-kill-pct 100`, Release run 47484888327.** I fetched the 11 job logs via `gh api …/actions/jobs/<id>/logs` and extracted each `Mutation audit [` summary line (saved in `ops/full_mut_summary.txt`):
  - verifier 1382/1382 + 884/884 + 414/414 + 1029/1029 = 3709/3709;
  - ref 500/500 + 186/186 + 320/320 + 249/249 = 1255/1255;
  - adapter 39/39 + 63/63 + 75/75 = 177/177;
  - **total 5141/5141, exception=0, timeout=0**. The CI run on main (47484649430) also concluded success.
- **Vectors-only, strict-semantic, same run:**
  - verifier: refusal-return 1052/1382 (76.1%), wrong-code 765/884 (86.5%), boundary 376/414 (90.8%), logic 878/1029 (85.3%) → **3071/3709 = 82.8%**, exception=0, timeout=0.
  - ref (all modes): **300/1255 = 23.9%**, exception=33, timeout=0.
  - The Aggregate Floor Gate job passed.
- Surviving-site lists are in `ops/verifier_vo_survivors.txt` (638 lines) and `ops/ref_vo_survivors.txt` (955 lines).

## 10. draft.21 built site artifact vs GitHub Release assets (the deploy never happened)
- `gh run download 47484888327 -n seallink-site` (204 MB) is the output of build job 145586480339. It was checked by `check_site_artifact_archives.py`; log in `check_site_artifact_archives.log`, JSON in `site_artifact_archives.json`.
- Archived bundle assets vs GitHub Release assets (each GH asset first authenticated against the API `digest`):
  - 72 MATCH;
  - 2 DIFFER: draft.2 `.md` + `.md.sha256`. The draft.2 release ships only the md pair, and the all-four-files condition forces regeneration with the current generator;
  - 4 NO-GH-RELEASE: draft.17;
  - 2 NO-GH-ASSET: draft.2 html pair.
- draft.21 `schemas/`, `registry/` and `conformance/schemas/` JSON: 26/26 byte-identical to `bd4e015`.
- There is no `/releases/v1.0.0-draft.21/decisions/` subtree. ADRs exist only as the rendered site-level `/decisions/` (39 HTML entries).

## 11. Lead check of E1-F1 against the reference verifier
- `poc_ref_reorg_prev_honest_cp.py`: E1's third-party `reorg_prev_*` injection is applied to `d21-fix02-log-jump-with-consistency-proof-admit` and evaluated with the reference (`execute_security_case`, plus a direct `verify_log_checkpoint` with a `FencedJournal`).
- Result: V1/V2 → `REFUSE CHAIN_FRAME_INVALID` with 0 closures; the control stays ADMIT. The reference is not exploitable.
- E1-F1 is retained as a normative-text BLOCKER:
  - SPEC-05:196/:197 literally mandate the durable closure with no seq/log_id/position binding;
  - vector `d19-mc5-cp-reorg-prev-wrong-lid-refuse` contradicts that literal text;
  - the binding lives only in `tools/`.

## 12. Lead re-run of slice-D PoCs (venv312, repo root)
- D-1 `poc_bare_opreturn_prerequisite.py`: CONFIRMED. `d20-fix34-seal-tx-same-block-funding-refuse` yields `CHAIN_TX_CONSTRUCTION` with the bare `opreturn_hex` in place and `CHAIN_FRAME_INVALID` with it stripped.
- D-2 `poc_version_contradiction_positive.py`: CONFIRMED. ADMIT_AUTONOMOUS needs version 2 or a self-contradicting snapshot; the consistent version-0x7100 snapshot gives REFUSE `REBIND_OUTCOME_MISMATCH:promoted`.
- D-3 `poc_selffunded_registrar_namenew.py`: CONFIRMED. 2 registrar-funded "self-funded" FIRSTUPDATEs; load-bearing for `d21-fix13-…-promotes-admit`.

## 13. Independent corroboration from peer clean-room implementations (other sessions, same tag)
- Remote branches, fetched read-only:
  - `audit/draft21-cleanroom-go` @ `2b5a5c0`: Go, 2,904/3,050 rows pass, NDJSON `a86e3113…`, NO-GO.
  - `audit/draft21-cleanroom-rust` @ `37eddc0`: Rust, 2,844/3,050 rows pass, NDJSON `d09418ef…`, NO-GO.
- Both derive the same hypothetical "all expectations satisfied per the published row definitions" digest, `610942f9fe6dc4ca0295410b286f332cd81fe8c82fbe955f78270594a7af99a0`, which ≠ `a785619c…`.
- `triangulate_dsa_order.py` re-orders ONLY the 5 `device_signature_algorithms#*` rows of the canonical file into RUNNERS' sorted order. The result is exactly `610942f9…` (`RESULT: CONFIRMED`), so BLOCKER A-01 alone reconciles the two digests.
- Both peers also independently report:
  - the Tier-2 empty-tail `TICKET_PROOF_INVALID`/`NAME_VALUE_INVALID` contradiction (= E2-01);
  - the JournalSeed prose vs schema conflict (= A-03).
- The Rust report additionally flags 0x13 consent-before-target-lineage (≈ E2-02) and physically impossible competing spends in `d21-fix28-m4raw-zombie-*`.

## 14. Targeted vectors-only mutation splits (coverage-aware; `uncovered_in_vectors_only` = no vector executes the statement)
- **Verifier, 6 log functions** (`_valid_consistency_proof`, `_validate_trusted_epoch_anchor`, `verify_log_fraud`, `_check_fraud_ancestry`, `_authenticate_predecessor_chain`, `verify_log_checkpoint`):
  - 423 sites, 309 killed (73.0%), 114 not killed (81 UNCOVERED, 33 EXECUTED-unpinned).
  - All 7 `_valid_consistency_proof` survivors and all 14 `verify_log_fraud` survivors are UNCOVERED.
  - EXECUTED-unpinned survivors include the predecessor-anchor binding `ex_anc` `terminal`/`issuer_name`/`issuer_registration` or→and (L9602–9604).
  - Evidence: `runs/mut_vo_ver_targeted_survivors.json`.
- **Ref, 20 normative verification/parsing functions** (via `mutation_audit_patient.py`, which only widens the unmutated-baseline timeout because the host was overloaded):
  - 396 sites, 86 killed (21.7%), 310 not killed: 189 UNCOVERED, 105 EXECUTED-unpinned, 16 exceptions.
  - EXECUTED-unpinned survivors include:
    - `rfc9162_verify_consistency` bounds (`second < first`, `len(hashes) > 64`);
    - the `verify_signature_set` threshold-`m` check and a `WIRE_SIGNATURE` code;
    - `parse_name_output` `OP_2DROP` and length bounds;
    - the `decode_opreturn` `CHAIN_FRAME_INVALID` raise and `loc_type`/pointer-length checks;
    - the `verify_namecoin_auxpow` exact caps (2,000,070 / 1024 / 30).
  - Evidence: `runs/mut_vo_ref_targeted_survivors.json`, `runs/mut_vo_ref_targeted.summary.txt`.

## 15. Local independent full-mode mutation audit (clean detached worktree at bd4e015, venv312, 8 workers, shared host)
- `python -I tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers 8` ran 06:31:31Z → 07:54:14Z, wall 1:22:43, exit 0.
- Result: **5141/5141 killed (100.0%) | semantic_fail=5141, exception=0, timeout=0, not_killed=0**.
- By target: adapter 177/177, ref 1255/1255, verifier 3709/3709.
- By operator: boundary 797/797, logic 1353/1353, refusal-return 1921/1921, wrong-code 1070/1070.
- Evidence: `runs/mut_full.stdout`, `runs/mut_full_summary.json`.

## 16. D21-FIX-28 false-kill guard, empirical check (`poc_mutation_unit_baseline.py`)
- Each vector unit runs ALONE on unmodified code through `mutation_audit._run_forked_oracle(..., exact_units_only=True)`, exactly as a mutant's covering unit would.
- Setup: 6 fork workers; the parent pre-imports the unmodified harness modules.
- Vectors-only: sec 2648/2648, mat 90/90, csem 3/3, trace 4/4.
- Full mode (150-unit stride sample; each child also runs `self_test()`): sec 144/144, mat 5/5, trace 1/1.
- The ref non-exec golden unit survives.
- Total **2,895 unit-runs, 0 failures**, elapsed 1184 s. `RESULT: NOT-CONFIRMED` (no false-kill source).
- Caveat: the tool's own `_verify_worker_units_baseline` runs only `mat_list[0]` and `sec_list[0]`, plus all traces and csem, so the guard alone would not catch a later-unit regression.

## 17. Local independent vectors-only mutation audit (same worktree, 8 workers)
- `python -I tools/mutation_audit.py --target all --mode all --strict-semantic --vectors-only --workers 8` ran 07:54:14Z → 08:12:43Z, wall 18:28, **exit 0** (all `floor.json` vectors-only floors satisfied).
- Totals:
  - verifier **3071/3709 (82.8%)**, exception 0, timeout 0;
  - ref **300/1255 (23.9%)**, exception 33, timeout 0;
  - aggregate 3371/4964 (67.9%).
- Per operator:
  - verifier: boundary 376/414 (90.8), logic 878/1029 (85.3), refusal-return 1052/1382 (76.1), wrong-code 765/884 (86.5);
  - ref: boundary 97/320 (30.3), logic 68/249 (27.3), refusal-return 101/500 (20.2), wrong-code 34/186 (18.3).
  - All identical to CI and to the published CHANGELOG numbers.
- **Site-level identity with CI:** the set of not-killed `(target, op, line, function, outcome)` tuples is identical, with 1,494 distinct tuples on each side and 0 differences. The oracle is deterministic across hosts.
- `git status` of the worktree after both runs: clean.
