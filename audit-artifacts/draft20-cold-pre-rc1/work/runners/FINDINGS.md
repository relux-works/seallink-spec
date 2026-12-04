# FINDINGS — `runners` slice (cold pre-rc1 review, SealLink `v1.0.0-draft.20` = `e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

The reviewer took over from the cut-off predecessor and re-ran every claim. The evidence is 8 scripts in this directory (the kept `ndjson_oracle_echo.py` plus seven `poc_*.py`); all 8 print `CONFIRMED` and exit 0 in `poc_runs.log`. The cached reference NDJSON (`reference-speclint-emit.ndjson`, sha256 `82ca338f…5c87`, 2,857 rows) is identical to the lead's `out/full.ndjson`.

## 1. Verdict for the slice

**1 BLOCKER, 3 HIGH, 3 MEDIUM, 1 LOW.**

The rc1 gate (`CONFORMANCE.md §4`, `OPEN-QUESTIONS.md:21`, `release.yml:85-142`) requires Go and Rust, built only from `spec/`, `schemas/`, `registry/` and `vectors/RUNNERS.md`, to reproduce the reference NDJSON byte for byte. At this tag that cannot be done.

An honest first reading of RUNNERS.md §5–§7 that echoes every vector's expected outcome gets **2,617 of 2,857 rows** right. Its file differs from the reference at **byte 95 of line 1**, only 50 lines land in the correct position, and the sha256 differs. The causes:
- §7.2 prescribes a row `id` that the closed `MatrixCase` schema forbids.
- 2 of the 3 §7.3 "normative sample" rows don't exist in the reference.
- 18 rows are `ok=true` with a code that differs from the vector's own expected code.
- Following the documented runner defaults fails 12 published vectors.
- 104 + 12 verdicts depend on harness inputs whose format exists only in `tools/`.

RUNNERS.md and `vectors/` are hashed into `normative_tree_sha256`, and the Python NDJSON sha is compared byte for byte, so every fix changes a frozen artifact and has to land before rc1 is tagged. No wire or consensus rule is involved; the fixes are to documentation, the runner, and vector expectations.

## 2. Findings

| ID | Sev | Title | Key citations | PoC |
|---|---|---|---|---|
| RUNNERS-01 | BLOCKER | The NDJSON contract (§7) can't be reproduced from the documents: 240/2,857 rows wrong, the `id` rule contradicts the schema, the normative samples are wrong | `RUNNERS.md:274,290-292,295-298,233,255-257`; `runner-contract#/$defs/MatrixCase`; `speclint.py:680,786,1192,2484-2490` | `poc_ndjson_contract_gaps.py`, `ndjson_oracle_echo.py` |
| RUNNERS-02 | HIGH | 18 gate rows are `ok=true` with a code that contradicts the vector's own `expected_refusal` and SPEC-02 | `constraints-and-schemas.json` (17 chainview fixtures + text-ban fixture); `speclint.py:1204-1209,1405`; `SPEC-02:63,64,66`; `RUNNERS.md:239-244` | `poc_ndjson_expected_vs_emitted_codes.py` |
| RUNNERS-03 | MEDIUM | §3.3 order rows still contradict SPEC-03, PROFILE-artifact, the reference and one published vector; the origin-status stage is unstated | `RUNNERS.md:117,123,124,127`; `SPEC-03:178`; `seallink_verifier.py:4426,5459-7943` | `poc_runners_order_rows_d20.py` |
| RUNNERS-04 | HIGH | Documented runner defaults contradict published vectors (12 cases fail) | `RUNNERS.md:52,54,71,207`; `build_security_suite.py:738,874,1406`; `registry/actions.json` | `poc_runner_hidden_defaults.py` |
| RUNNERS-05 | HIGH | 104 gate verdicts depend on `JournalSeed` snapshot fields typed as bare objects; their format exists only in the reference | `runner-contract#/$defs/JournalSeed`; `RUNNERS.md:72` | `poc_opaque_journal_seeds.py` |
| RUNNERS-06 | MEDIUM | 17 input keys are named in no normative text; 12 verdicts depend on them; 6 are inert but frozen into the closed schema | `FederationPolicy`, `FederationPeerCtx`, `QuotaUsedEntry`, `ManifestHeadSeed`; `RUNNERS.md:72` | `poc_runner_undocumented_input_keys.py` |
| RUNNERS-07 | MEDIUM | ChainView ABI fields decide verdicts with no defined meaning or precedence (`witness_policy`: 1,546 verdicts) | `chainview.schema.json`; `SPEC-02:68,69,144`; `seallink_verifier.py:2812-2830,4174-4178` | `poc_chainview_abi_semantics.py` |
| RUNNERS-08 | LOW | `RUNNERS.md:40` names the input key `profile.max_name_history_entries`, but the runner reads `max_history_steps`; the reference crashes on a non-object `rebracket_tip` | `RUNNERS.md:40,156`; `build_security_suite.py:76` | — |

## 3. Details

**RUNNERS-01 (BLOCKER).** The doc-mode echo contains no protocol logic. It reproduces `security-conformance` (2,463 rows), `trace-01` and `trace-04` exactly. The 240 wrong rows break down as:
- **90 rows, matrix ids.** `:291` says `id = case["id"]`. `MatrixCase` is closed with `{code, expected_refusal, inputs, module, rule, runner}`, and none of the 90 cases has an `id`. The reference uses `case["code"]` (`speclint.py:680`); the §7.3 sample shows a third form, `rc-wire-member`.
- **59 rows, invented section names.** The reference emits pseudo-sections such as `artifact_and_log_primitives.<sub>` and `namecoin_prefix_scripts.positive|negative`, and pulls `negative_signaturesets` out of its parent object. It sorts by the text before `#` (`:2484-2490`), not by top-level key as §7.2 says.
- **20 rows, invented ids.** Object-valued sections get ids like `#0`, `#root`, `#proof-i`, `#init`, `#2of3_ab`, `#<height>` and `#entry_0x01`, plus a hard-coded order for `device_signature_algorithms`.
- **36 rows, constant codes.** Verdicts for true/false vectors are fixed strings in the emitter. Eight are `REFUSE` with an empty code, which contradicts `:274` ("exact observed registered refusal code … when refused").
- **17 rows, trace row sets.** The trace-02 and trace-03 rows (8 and 9) are defined only in `speclint.py:404-615`.
- **18 rows** are covered by RUNNERS-02.

Also: `cpfp_anchor` (`:233`) emits no row, and trace-01 step 3 is a seal observation even though §6.1 (`:255`) says every step runs `verify_invocation`.

Output: `document-only echo: 2791 rows … reference rows not reproduced: 240/2857` / `echo + speclint-only conventions: sha256=82ca338f… byte-identical=True` / `CONFIRMED: … §7.2 names an id the closed MatrixCase forbids, 2/3 'normative sample' rows are absent, and 8 REFUSE rows carry an empty refusal_code`.

Fix: replace §7.2 with a complete per-section table (id template, where the verdict and code come from, order), or give every vector item an explicit `id` and `expected_*`. Set matrix id = `code`. Regenerate §7.3 from the real file, and list each trace row.

**RUNNERS-02 (HIGH).** The 17 `negative_chainview_schema_fixtures` were added in draft.20 (commit `f0ee34a`). Each records `WIRE_MEMBER`, but the reference emits a constant `REFUSE/CHAIN_UNHEALTHY` with `ok=true` (`speclint.py:1405`). SPEC-02 assigns per-field codes instead (`:63` CHAIN_UNHEALTHY, `:64` CHAIN_CLOCK_ERROR, `:66` CHAIN_OBSERVATION_VOID). On the same 17 objects the reference's own `check_chain_observation` returns CHAIN_UNHEALTHY ×5, CLOCK_ERROR ×1, OBSERVATION_VOID ×2, MISMATCH ×1, **ADMIT ×7**, and crashes once with AttributeError. §5.3 never mentions this section.

Separately, `grant-terms-text-on-mechanical-mail` records `GRANT_TEXT_FORBIDDEN`, and §5.3 (`:243`) says this fixture "tests the Step 11c … check". Its row is `PASS/""` with `ok=true`.

Output: `17/17 rows: ok=true although refusal_code != vector expected_refusal` / `CONFIRMED: 18 gate NDJSON rows …`.

Fix: emit the vector's code and compute `ok` against it. Pick one meaning for "schema-invalid snapshot" and write it in §5.3 and SPEC-02. Either run Step 11c for the text-ban fixture or move it out of the negative list.

**RUNNERS-03 (MEDIUM).** Predictions were derived from the draft.20 row text; the draft.19 PoC hard-codes draft.19 rows.
- Probes A and B (owner_command) now agree: the row was reordered and `:117` now says the spec is authoritative.
- Still diverging:
  - C: a foreign, expired statement gives DEVICE_UNAUTHORIZED per the row, INVOKE_TIME_INVALID in the reference.
  - D: for a reused auth nonce the row says `INVOKE_REPLAY`. `SPEC-03:178` and the published matrix case `AUTH_CHALLENGE_INVALID` (seed `used: true`) require AUTH_CHALLENGE_INVALID, and `verify_auth_challenge` never returns INVOKE_REPLAY.
  - E and F: the row runs `check_chain_observation` right after the clock check, but SPEC-03 §5 never mentions it. The reference runs it only `if "name" in p`, after signature verification, at risk class 2 (`:4426`). So a provisional challenge on an unhealthy chain is admitted.
  - G and H: the row and PROFILE-artifact agree with each other, but the reference doesn't.
- `verify_origin_and_status` has no row and never checks chain observation. Seven published vectors depend on that. For example, `d14-b10-emancipation-majority-exact-time-boundary-admit` would fail as CHAIN_TIP_STALE but expects ADMIT_AUTONOMOUS.

Fix: rewrite the auth row from SPEC-03:178–180, split statement from owner_command, add an origin-status row, and add one double-fault vector per row.

**RUNNERS-04 (HIGH).**

| Default | Document says | Runner does | Published vectors affected |
|---|---|---|---|
| `require_writer` | `true` for every case (`:54`) | `False` for `tier2_name_history` (`:738`) | 6 ADMITs flip to `NAME_WRITER_UNVERIFIED`, e.g. `d20-dec9-tier2-legacy-firstupdate-no-witness-commit-admit` |
| Missing journal | "Zero hidden default journal" → JOURNAL_LOST (`:71`) | `session_lifecycle` substitutes a private journal (`:874`; also at `:411`, `:567`, `:1199`) | 3 cases expecting ADMIT. The reference's own `verify_session_open(journal=None)` raises AttributeError. |
| Absent `external_witness` | Not defined | A witness is synthesized (`:1406`) | `d8-g7-11-concurrent-writer-cas-fenced-journal-fenced` |
| Risk class | "1 for all other entrypoints" (`:52`) | Class from `registry/actions.json`; class 2 in named auth-challenge | `d20-fix23-risk-class2-agent-brief-4000s-tip-age-admit`, `d10-l1-bearer-reorged-anchor-and-missing-target-refuse` |

Fix: make the defaults table per-runner (or put the keys into the vectors), add `journal` to the 3 cases, define absent vs null for `external_witness`, and rewrite the risk-class row.

**RUNNERS-05 (HIGH).** Six snapshot fields (`closures`, `auth_nonces`, `sessions`, `log_heads`, `statement_heads`, `receipt_store`) are typed `{"type":"object"}`, and `:72` only names them. 182 cases populate them. Removing them changes **104 verdicts** (4 matrix + 100 security): auth_nonces 57, closures 18, log_heads 16, sessions 11, migrations 2. The key formats used (`role:CRED_ISSUER_CLOSED:…`, `guardian_slot:…`, `contract:<hex>`, `credential:<hex>`) and the `reason`/`cause` alias appear in no spec or schema.

Fix: give each snapshot a closed schema definition with its key format and defaults, or express seeds only as `initial_entries` and regenerate the vectors.

**RUNNERS-06 (MEDIUM).** Of 355 harness key names used, 17 appear in no normative text.
- Live keys, 12 verdicts in total: `reg_key` 6, `quota_key` 3, and 1 each for `account_upgraded`, `paired_statement` and `local_executor`. RUNNERS.md:72 calls the quota key `qkey`, but the closed `QuotaUsedEntry` requires `quota_key`.
- Read by no code at all: `federation_id`, `peer_min_tier`, `peer_policies` (vectors carry `allow_pii: false`, which nothing enforces), `pii_contour`, `require_contour_a` (33 cases), `peer_tier`.

Fix: document the 11 live keys and delete the 6 inert ones before the schema freezes.

**RUNNERS-07 (MEDIUM).**
- `ChainViewPrevInput.witness_policy` appears in no prose, yet 2,102 cases populate it and **1,546 verdicts** change without it. The rule is in `SPEC-02:144`, but nothing maps it onto this field.
- `ChainViewSnapshot.manifests`: 1,524 cases and 25 verdicts depend on it. Its lookup order (presented by hash, then by name, then the chain copy) exists only at `seallink_verifier.py:4174-4178`.
- `expired`, `expires_at_height` and `mempool` are accepted by the schema but never read and have no defined meaning. `d20-fix11-0x0b-log-seal-survives-name-expired-refuse` expresses "name expired" only through `expired: true`; by the height rule and in the reference that name is live, so the vector doesn't test the property it claims.

Fix: add a field-by-field ABI table to SPEC-02 §2.2, drop or define the unused fields, and make the D20-FIX-11 vector's name actually expired.

## 4. Verified clean

- **§7.1 encoding:** once ids and codes are right, the §7.1 encoding rules reproduce the sha exactly (`--mode resolved`).
- **Suite order:** equals `floor.json`, which is sorted.
- **Runner coverage:** all 15 matrix and 43 security runners have a §4 row, and every top-level input key used is allowed by the schema (`enum_keys.py`).
- **Runner wiring:** §2.1 module gating matches the runner; the `name_resolve` defaults match its vectors.
- **Owner-command row:** now matches SPEC-03:190.
- **ChainView fixtures:** all 2,230 runner `chain` fixtures validate against the ChainView schema, and the OP_RETURN precedence is now stated (`SPEC-02:68`).
- **Invocation order:** the invocation row is consistent with `d7-step2-inv-time-invalid-precedes-chain-unhealthy-refuse`.
- **Missing-journal cases:** the 7 owner_command/federation cases that omit `journal` all fail at an earlier stage or with JOURNAL_LOST, consistent with §2.2.

## 5. Draft.19 regression status

| Seed | Draft.20 run | Status |
|---|---|---|
| M-12 `docs/poc_validation_order…` | CONFIRMED, but uses stale draft.19 predictions | PARTIALLY FIXED: A and B now agree; C–H still diverge |
| M-12 `poc_auth_order_runners_vs_spec.py` | Crashes (`ValueError`, row text changed) | Ported to `poc_runners_order_rows_d20.py`: STILL OPEN |
| M-15 `poc_runner_hidden_defaults_and_inputs.py` | `AssertionError` (its 5 cases now carry `journal`) | PARTIALLY FIXED: `session_lifecycle` still uses a hidden journal; undocumented inputs remain; raw_wire object-mode not re-verified |
| M-15 `poc_runner_opaque_seeds.py` | CONFIRMED (104) | STILL OPEN (RUNNERS-05) |
| M-16 `poc_runner_chainview_abi_invalid_fixtures.py` | 0/2,230 invalid; crashes on a deleted case id | FIX INTRODUCES NEW DEFECT (RUNNERS-02) |
| M-18 risk class | — | PARTIALLY FIXED: session-open, verdict and standard tickets now stated; auth-challenge and registry-derived classes contradict the row |

## 6. Dropped hypotheses

- **Unchecked `expect_*` / `restart_before` assertions:** they are read by `build_security_suite.py`; the first grep missed that file.
- **Class-2 use elsewhere breaking vectors:** forcing class 1 changed only the 2 registry-derived cases plus 2 `chain_obs` cases that set `risk_class` explicitly.
- **`mempool: true` changing `d8-r2g01`:** it doesn't.
- **Draft.19 owner_command probes A/B:** consistent on draft.20.

## 7. Not covered

- §5 direct primitives and the trace internals (the trace-03 crash/replay parameters) were not implemented independently; only row identity and the step contract were checked.
- The raw_wire object-mode sub-item of M-15.
- The predecessor's double-fault data for 12 further runners is untriaged.
- M-13, M-14, M-17, M-19 and M-20 belong to other slices.
