# draft.28 Pre-Merge Red-Team Swarm — Final Report

- **Target:** `origin/draft28/unit1-architectural-closure` @ `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (tree `2366c0bf68ed587b0c711a8f2399659be95eb848`, PR #14).
- **Delivery branch:** `audit/draft28-premerge-redteam-swarm`.
  - Commit #1 `df438e8` (Round-1 `HYPOTHESES.md`), pushed before `tools/` / `vectors/` were unlocked.
  - Commit #2 = this report, tests and repro log.
- **Runtime:** CPython 3.12 with hash-pinned `tools/requirements-ci.txt` installed via `pip --require-hashes`. Strict Draft 2020-12 `jsonschema` is enabled in every test (`harness.setup()`).
- **Baseline reproduced:** `speclint.py --strict --require-jsonschema --emit-ndjson` passes with 0 errors.
  - **4,897** canonical rows across **11** suites; 0 rows with `ok:false`.
  - Per suite: constraints 135, ledger 109, matrix 90, sec-01 1,628, sec-02 1,503, sec-03 1,188, trace-01 4, trace-02 8, trace-03 9, trace-04 4, wire 219.
  - `canonical_ndjson_sha256 = 47e2f2655ba818a880fe7e3d3ea0c23bed0d731c7360ba0dd5ddbf82912d9d30`, matching the pinned baseline. The digest is identical with or without `--strict`.

## 1. Recommendation: **HOLD**

| Badge | Count | tier-1 | tier-2 | tier-3 |
| --- | ---: | ---: | ---: | ---: |
| **I** — confirmed gap (rulebook + implementation) | 19 | 0 | 9 | 10 |
| **II** — confirmed gap (rulebook-only / clean-room divergence) | 24 | 0 | 1 | 23 |
| **III** — `VERIFIED — NO GAP FOUND` | 54 | — | — | — |
| **Total scored** (91 Round-1 hypotheses + 6 new code-level findings) | 97 | **0** | **10** | **33** |

**GO iff 0 tier-1 and 0 tier-2.** There are **no tier-1 findings**: nothing lets a party exceed authority granted on-chain or by a signed object, and no published vector is wrong in outcome. There are **10 tier-2 findings**. Each is either:
- an unpinned *verdict-level* divergence between normative sources, or between the reference and unambiguous text (ADMIT vs REFUSE, closing vs non-closing, gate pass vs fail); or
- a reference defect (crash, fabricated input) against unambiguous text.

Each tier-2 fix is small and local (§3): a prose sentence and/or a short verifier change, plus one pinning vector. None needs redesign.

Every Badge I/II finding has a standalone counterexample test in `tests/`. Each test carries a DEMONSTRATION assertion and a paired CONTROL regression assertion. `run_all.sh` reproduces all 43 on unmodified `59b1cd4`; see `repro.log`.

## 2. Method and discipline

1. **Round 1 (blind):** six parallel readers, one per sector S1–S6, read only the Round-1 OPEN set and produced 91 hypotheses.
   - These were committed and pushed as Commit #1 (`HYPOTHESES.md`, `df438e8`) before anything locked was opened.
   - Disclosed deviations, all on allowed files only and none touching a locked path:
     - four read-only `python3 -I` JSON dumps;
     - two no-op `python3 -c "print()"`;
     - golden-digest recomputation with `sha256sum` and `ssh-keygen -Y verify` on text quoted in `CONFORMANCE.md`;
     - the coordinator's `pip install --require-hashes -r tools/requirements-ci.txt` into a scratch venv, without reading the file.
2. **Round 2 (white-box):** `tools/`, `vectors/*.json`, `.github/workflows/` and `conformance/` were unlocked.
   - Six sector triage agents tested every hypothesis against the unmodified reference and wrote counterexample tests.
   - The coordinator then re-ran all tests, re-read the spec text and code for every tier-2 claim, and recalibrated tiers (§2.2).
   - `CHANGELOG.md`, `decisions/`, `.externalReports/`, git history, `main` and other `audit/*` branches were never read.
3. **Public-API discipline (verified by grep over `tests/*.py`).** Tests call only:
   - public `seallink_verifier` classes and methods (`Tier1Verifier`, `FencedJournal`, `ChainView`, `ReadOnlyJournalOverlay`, `LedgerBindingProfile`, public module functions);
   - public `seallink_ref` functions;
   - public `verify_rc1_gate` / `speclint` / `build_site` functions;
   - `build_security_suite.execute_security_case`, the public vector-runner harness that `speclint.py:42` imports.

   There are zero `_private` calls, zero monkey-patching, zero mocks and zero `require_jsonschema=False`.
   - Inputs are deep copies of the closest published vector case with a minimal mutation, re-signed through public `seallink_ref` signing helpers and deterministic builder key labels.
   - Gate tests build a signed synthetic RC tree inside `tempfile.TemporaryDirectory()` with throwaway `ssh-keygen` keys.
   - No git tag was created anywhere. `harness.assert_pinned()` makes every test fail unless the tree outside this audit directory is byte-identical to `59b1cd4`.

### 2.1 Badge definitions (as applied)

- **Badge I:** the reference's observable outcome contradicts an unambiguous normative statement or a published vector. Or the rulebook contradicts itself and the reference picks a reading some normative text forbids.
- **Badge II:** the reference behaves sensibly, but the rulebook alone admits a different observable outcome for a constructible input, unresolved by any precedence sentence or published vector.
- **Badge III:** the apparent conflict dissolves on a careful reading (scoping sentence, explicit precedence, different input class, or the hypothesis misread the text), or a published vector pins the outcome, *and* the code agrees.

### 2.2 Tier calibration

- **tier-1 (blocks release gate):** fail-open with authority or release-gate-integrity impact (admits or accepts what the rulebook unambiguously forbids and grants a party more than its on-chain or signed authority), or a published vector is wrong.
- **tier-2 (must fix before `rc`):**
  - a verdict-level divergence (ADMIT vs REFUSE, closing vs non-closing, journal effect, gate PASS vs FAIL) between normative sources, or between the reference and unambiguous text, on a constructible input no published vector pins; or
  - a reference defect against unambiguous text (crash instead of a 3-tuple verdict per SL-ARCH-002; a public method fabricating required evidence).
- **tier-3 (track / polish):**
  - refusal-code-only splits where every reading refuses with identical journal effects;
  - contradictions whose outcome a published vector or an explicit precedence sentence already pins;
  - under-specification, editorial or non-operative text.

  These must still be fixed eventually (SL-ARCH-010 calls any disagreement a defective release), but they do not change any published canonical NDJSON row.

Calibration changes the coordinator made to triage proposals:
- **H-S3-03:** tier-2 → **tier-3**, because it is a refusal-code-only split.
- **H-S1-06:** a tier-1 case was considered and rejected; it stays **tier-2**, because only operator-local tightening is lost and no issuer authority is widened.

## 3. Badge I & II matrix — tier-2 (ranked)

`sv` = `tools/seallink_verifier.py`, `ref` = `tools/seallink_ref.py`, `gate` = `tools/verify_rc1_gate.py`, `bss` = `tools/build_security_suite.py`.

| # | ID | Badge | Finding | Rulebook citations | Code citations | Counterexample (DEMONSTRATION / CONTROL) | Minimal fix |
| ---: | --- | :---: | --- | --- | --- | --- | --- |
| 1 | **H-S4-03** | I | **Mode-3 fraud proof over-convicts at `delta >= 2`.** (3c) declares any in-range, validly signed `rec_b` "**valid!**" at `delta >= 2`, listing only the `state_seq` bound. SPEC-05:218 says adjacent `prev_record_id` MUST match. The reference convicts (durable `LOG_COMPROMISED`) whenever `rec_b.state_seq == rec_a.state_seq + 1` with a broken `prev_record_id`, at any delta. | SPEC-05:237 (3c), SPEC-05:218 | sv:14839-14843 `_supersedes_log_record`; sv:15688, 15699 (`broken_link`) | `test_h_s4_03_mode3_prev_record_id.py`. DEMO: published lawful delta=2 vector with `cp_b` re-committed to a broken-prev reinstatement → ADMIT (log closed); (3c) requires `CHAIN_FRAME_INVALID`. CONTROL: byte-identical honest twin → `CHAIN_FRAME_INVALID`. | Add to (3c) at `delta >= 2`: "OR (`rec_b.state_seq == rec_a.state_seq + 1` AND `rec_b.prev_record_id != content_addr(rec_a)`)", so the text matches :218 and the code. Publish a delta=2 adjacent-broken-prev vector. |
| 2 | **H-S5-16(a)** | I | **`executor_ref` grant admitted for a `quota_consuming` action.** A concrete executor is "MANDATORY" whenever any capability is `quota_consuming`, and `allows_executor_ref` is allowed only when `quota_consuming = false`. Step 10d checks only `external_mutation` / `allows_executor_ref`, so a schema-valid local profile `{quota_consuming:true, allows_executor_ref:true}` is admitted. | SPEC-06:30, SPEC-07:99; forbidden lists SPEC-06:31, :169 omit `quota_consuming` | sv:21861-21865 | `test_h_s5_16_executor_ref_quota_consuming.py`. DEMO → ADMIT. CONTROLs: `quota_consuming=false` admits; `external_mutation=true` / `allows_executor_ref=false` refuse `GRANT_EXECUTOR_REF_FORBIDDEN`. | Add `quota_consuming` to SPEC-06:31/:169 and to the sv:21864 predicate. Optionally add an `ActionProfileOverride` schema `if/then` forbidding `allows_executor_ref:true` with `quota_consuming:true`. Publish a vector. |
| 3 | **H-S3-14** | I | **Emancipation key-disjointness misses bare P2PK and hybrid keys.** The emancipated `owner_policy` "MUST share zero … x-coordinates" with every guardian-controlled policy. Refinement (1) hashes only the `02/03/04` encodings, and the reference does not catch reuse through bare P2PK (`02/03/04‖x`) or hybrid P2PKH (`06/07‖x‖y`). No authority beyond what a fresh guardian key already gives, hence not tier-1. | SPEC-04:195; SPEC-02:127 | sv:7062-7094, sv:8092-8103 | `test_h_s3_14_disjointness_p2pk_hybrid.py`. DEMO: 5 encodings → `ADMIT_AUTONOMOUS`. CONTROL: published P2PKH(04) and P2PKH(02/03/04) → `GUARDIAN_TRANSFER_PENDING`; an unrelated key admits. | Extend refinement (1) to hybrid `06/07` HASH160s and to keys pushed directly in bare P2PK / bare-multisig trailing scripts. Implement in the disjointness collector and publish vectors. |
| 4 | **H-S1-06** | I | **Local `ActionProfileOverride` fields are ignored for registered actions.** RUNNERS:122 says omitted fields inherit registry defaults "if registered", so supplied fields apply. SPEC-06:69/:199 and PROFILE-agent:108 rely on a local override of registered `agent/session`; SPEC-01:185 locks only the *type*. The reference uses `ACTION_PROFILES.get(a) or local.get(a)`, so operator tightening (`required_quotas`, `requires_contract`, `target_pattern`) is silently dropped. Its own self-test reaches the override path only by mutating the global registry (sv:33805). | RUNNERS:122; SPEC-01:185; SPEC-06:69, :199; PROFILE-agent:108 | sv:20220, :21863, :22301, :23168 | `test_h_s1_06_registered_profile_override_ignored.py`. DEMO: three tightening overrides on `mail/read` → still ADMIT. CONTROL: the same override on an unregistered action → `QUOTA_EXCEEDED`. | Choose one and publish a vector: (a) merge `{**registry, **override}` with type fields locked, per SPEC-01:185; or (b) state in RUNNERS:122 / SPEC-01 that overrides apply only to unregistered actions, and rewrite the SPEC-06:69/:199 and PROFILE-agent:108 halt-override wording. |
| 5 | **H-S2-10** | I | **Public `check_rebracket` fabricates missing tip evidence.** With `tip_header_time` and `tip_first_sight` absent, it sets `header_time = now-60`: a 10,005 s stale tip goes from `CHAIN_TIP_STALE` to ADMIT. An absent `clock_watermark` defaults to 0, and an absent `now` raises `KeyError`. SPEC-02:64 makes these fields REQUIRED (`CHAIN_CLOCK_ERROR`). Production paths call `check_chain_observation` first, hence not tier-1. The runner mode is published (RUNNERS:219). | SPEC-02:64; RUNNERS:219 | sv:3840-3844 (contrast sv:3746-3760) | `test_h_s2_10_rebracket_fabricated_tip_time.py`. DEMO: ADMIT, ADMIT, `KeyError`. CONTROL: published stale vector → `CHAIN_TIP_STALE`; the full observation path → `CHAIN_CLOCK_ERROR`. | In `check_rebracket`, refuse `CHAIN_CLOCK_ERROR` when a required time field is absent from both the rebracket and the snapshot (mirror sv:3746-3760), and use `rb["now"] if "now" in rb else chain.raw.get("now")`. Publish `chain_obs` rebracket vectors. |
| 6 | **N-S2-02** | I | **`guardian_slot_pending` owner authorship uses the wrong signature count.** Per-template counts cover only `either_of_2` / `both_of_2` / `arbiter_or_both`. For `guardian_slot_pending` the count falls back to `{1}`, so an honest `m = 2` SIGHASH_ALL self-update is refused `NAME_WRITER_UNVERIFIED` while an under-counted 1-byte summary is admitted. | SPEC-02:148, :154 ("exactly `m` for `m`-of-`n`") | sv:4214-4229 (`_witness_authorship`) | `test_n_s2_02_guardian_slot_owner_sig_count.py`. DEMO: 2 bytes → REFUSE, 1 byte → ADMIT. CONTROL: `arbiter_or_both` 2-of-2 behaves per text. | Add `guardian_slot_pending` (and any other branch template whose clause can be `m`-of-`n`) to the per-template count table. Publish a vector. |
| 7 | **H-S6-01** | I | **The gate's maturity rule contradicts itself.** CONFORMANCE.md:70 says the gate "mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag"; :76 says it "accepts `dual-impl` or `chain-tested`". The gate implements :76, so an RC with 10/11 `dual-impl` + 1 `chain-tested` passes. `chain-tested` is still blocked by open OQ-006 (see H-S6-02). The header regex also accepts TAB and free-form `(...)` suffixes not in the quoted line. | CONFORMANCE.md:70, :76; OPEN-QUESTIONS.md:16; SPEC-00:115 | gate:1263 (called :1575, :1381-1382), gate:68-71 (`MD_MATURITY_LINE_RE`) | `test_h_s6_01_gate_maturity_label_set.py` (+ `s6_rc_fixture.py`). DEMO: signed RC with SPEC-02 `chain-tested` → gate PASS. CONTROL: `vectors` → FAIL; 11/11 `dual-impl` → PASS. | Pick one rule. Recommended: accept only `dual-impl` while OQ-006 is open (reject `chain-tested`) and edit :76. Otherwise edit :70 to "`dual-impl` or `chain-tested`" and define the evidence. Pin the regex to the exact quoted line or document the suffix. |
| 8 | **H-S3-07** | II | **A `0x13` proposed while a `0x0c` `pending_rec` is open is not made inert by any rule.** The inertness filter lists `awaiting_activation` but not an open `pending_rec`. Frames passing it are "unconditionally" promoted, and `[h_13, h_13+D)` "ALWAYS" refuses `RECOVERY_FORBIDDEN`. The reference silently drops such a `0x13` (no event), so after the `0x0c` aborts `B_1` is ADMITted. A literal reading refuses `RECOVERY_FORBIDDEN`, then `ORIGIN_BINDING_INVALID`. | SPEC-04:243-249 (ii), :250, :252, :258, :260, :265; RUNNERS:241 | sv:9438-9444, sv:9830-9842 | `test_h_s3_07_rebind_during_pending_recovery.py`. DEMO: ADMIT at 749740 and at tip. CONTROL: the same `0x13` without recovery → `RECOVERY_FORBIDDEN` / `ORIGIN_BINDING_INVALID`; the published same-block vector still admits. | Add "an open `0x0c` `pending_rec`" to inertness condition (ii) at SPEC-04:245 (what the reference does). Name its event outcome (`rejected`) per RUNNERS:241. Publish a vector. |
| 9 | **H-S5-09** | I | **Close of an expired session after the grant cutoff.** SPEC-06:193 says a fresh close on an expired, recorded, non-closed session "MUST return `ADMIT` after authentication". SPEC-06:190 still runs full §4 for close, exempting only (a), and Step 10a refuses `GRANT_WINDOW_CLOSED` once `now >= not_after_unix`; :37 allows `exp == not_after_unix`. The reference refuses, so such a session can never be explicitly halted. | SPEC-06:193, :190, :164, :37 | sv:22413-22434 → sv:21780-21784 | `test_h_s5_09_close_after_grant_expiry.py`. DEMO: REFUSE `GRANT_WINDOW_CLOSED`, zero writes. CONTROL: close before the cutoff admits; published `d28-close-without-quotas` admits. | Recommended (fast-to-halt, SL-ARCH-003): exempt `op="close"` of a recorded session from the Step 10a calendar/height window and state it in :190. Otherwise reword :193 to "after full §4 verification". Publish a vector. |
| 10 | **N-S5-01** | I | **`journal=None` crashes three journal-required entrypoints.** RUNNERS:103(a) says journal-required entrypoints refuse `JOURNAL_LOST` on `journal = None`. `verify_invocation` / `admit_and_reserve`, `verify_bearer_session` and `verify_migration` (both modes) raise `AttributeError` instead of returning the SL-ARCH-002 3-tuple. `verify_owner_command`, `verify_federation_disclosure`, `auth_challenge` and `auth_upgrade` comply. | RUNNERS:103(a); SPEC-00:50 (SL-ARCH-002) | sv:2988-2990 (`_check_journal(None)` → no error), sv:2596-2598, deref at sv:20289, :23182, :23793 | `test_n_s5_01_journal_none_crash.py`. DEMO: 4 calls → `AttributeError`. CONTROL: 4 compliant entrypoints → `JOURNAL_LOST`; journal supplied → ADMIT. | Return `JOURNAL_LOST` for `journal is None` at entry of the three entrypoints (or in `_check_journal` for journal-required callers). Add a runner input for `journal: null` and publish vectors. |

## 4. Badge I & II matrix — tier-3

The minimal fix for each item is: state the chosen reading in the owning text (or align the minority text to the vector-pinned reading), and publish a vector where none pins the outcome.

| ID | Badge | Finding (one line) | Rulebook | Code | Test |
| --- | :---: | --- | --- | --- | --- |
| H-S1-01 | II | `https://localhost` FIDO2 origin: three texts gate only `http`, one requires the flag "even over HTTPS" (reference follows :203; partly pinned) | SPEC-01:93, :203; RUNNERS:85; SPEC-03:193 | ref:1565, :1627; sv:3166 | `test_h_s1_01_localhost_https_flag.py` |
| H-S1-02 | II | Invalid configured FIDO2 origin list: init fail-closed vs `WIRE_SIGNATURE` vs `ORIGIN_UNVERIFIED`; the top-level `owner_command` input raises `ValueError` in the runner | SPEC-01:92, :203; RUNNERS:218, :235 | sv:2931, :6646; bss:89 | `test_h_s1_02_invalid_origin_list_placement.py` |
| H-S1-04 | II | ClauseObject 65,536-byte cap measured on raw bytes; SPEC-05 says canonical JCS length (`WIRE_SIZE` vs `WIRE_NOT_CANONICAL`) | SPEC-05:30; SPEC-01:201 | sv:3011-3017 | `test_h_s1_04_clause_cap_measure.py` |
| H-S1-05 | I | Untyped integer argument coerced to `uint64_str` by registry match rules; prose requires a schema-typed uint53 (pinned by type-less `predicate_matches`) | SPEC-01:177, :182, :185; RUNNERS:101; registry/constraints.json:12, :20, :28, :52 | sv:20743; ref:3382-3401 | `test_h_s1_05_untyped_uint53_coercion.py` |
| H-S1-11 | II | SL-IDEN-003 subset search omits disclosed auth/device keys that the same paragraph's "every key disclosed" includes | SPEC-03:43 | sv:5869-5876, :4401-4434 | `test_h_s1_11_dormant_pin_auth_key_subset.py` |
| H-S1-12 | II | "Provisional revocations" listed as embedded ticket envelopes, but `ArtifactTicket` has no such member; a tampered veto is skipped (ADMIT) vs `WIRE_SIGNATURE` | SPEC-01:252; PROFILE-artifact:30; RUNNERS:257 | sv:16761-16764 | `test_h_s1_12_ticket_provisional_revocations_embedding.py` |
| N-S1-01 | II | Native-client origin with `rp_id = localhost` refused without the dev flag although branch (a) has no localhost condition | SPEC-01:74, :92-93 | ref:1627 (before :1631) | `test_n_s1_01_native_origin_localhost_rpid.py` |
| N-S1-02 | I | Untyped-clause LF allowed in `text` whatever the other keys; text requires a key subset (`WIRE_STRING` before Step 8; pinned `WIRE_MEMBER`) | RUNNERS:210; SPEC-05:30; SPEC-01:201, :217 | sv:3021-3030; ref:222 | `test_n_s1_02_untyped_clause_lf_key_subset.py` |
| N-S1-03 | I | `raw_wire` runner ignores `expected_type` for raw-byte inputs (18 published raw rows carry an unread `expected_type`; all happen to match) | RUNNERS:210; SPEC-01:219 | bss:403-417 | `test_n_s1_03_raw_wire_expected_type_ignored.py` |
| H-S2-01 | I | Malformed ChainView: prose `CHAIN_CLOCK_ERROR` / `CHAIN_OBSERVATION_VOID` vs RUNNERS schema-invalid → `CHAIN_UNHEALTHY` (the verifier never loads `chainview.schema.json`); `require_observation_bracket=false` admits a bracket-less snapshot that SPEC-02:66 says "ALWAYS" voids | SPEC-02:64, :66; RUNNERS:332; chainview.schema.json:266-270 | sv:3674, :3682, :3746-3760, :3812-3815 | `test_h_s2_01_chainview_malformed_codes.py` |
| H-S2-02 | I | Bare `opreturn_hex` beside non-empty `outputs{}` counted as a frame with value defaulting to 0; RUNNERS reserves bare hex for malformed-frame fixtures | RUNNERS:137; SPEC-02:274; chainview.schema.json:232, :238 | sv:3562-3564 (vs :3610-3611) | `test_h_s2_02_bare_opreturn_hex_default_zero.py` |
| H-S2-06 | II | Historical cursor past `at_height` without `at_height_snapshot`: reference `NAME_HISTORY_UNAVAILABLE`, text reserves that code for "no update ≤ at_height" (alternative `TICKET_PROOF_INVALID`) | PROFILE-artifact:68, :71(i) | sv:17888-17889 | `test_h_s2_06_cursor_without_snapshot.py` |
| H-S2-12 | II | 42-byte direct push beginning `SLNK` is not a recognised frame (ignored → ADMIT) while its PUSHDATA1 twin is `CHAIN_FRAME_INVALID` | SPEC-02:271, :274 | ref:3079-3093; sv:3604-3605 | `test_h_s2_12_slnk_prefixed_direct_push.py` |
| H-S2-14 | II | `expiry_height` / `expires_at_height` undefined; reference uses `H < h + D` and ignores the snapshot fields | RUNNERS:140; chainview.schema.json:162-163; SPEC-02:51 | sv:4640-4643 | `test_h_s2_14_anchor_at_expiry_height.py` |
| N-S2-01 | I | Seven published Tier-2 continuation vectors feed an unreachable `expected_cursor` (`entries_seen=2`, `tip_value_validated=true`) at `at_height=101`; verdicts unchanged | PROFILE-artifact:53, :68 | sv:17615-17617, :17841-17842 | `test_n_s2_01_unreachable_historical_cursor.py` |
| H-S3-01 | I | Status-seal spend outside Profile W: SPEC-04:49 `CHAIN_TX_CONSTRUCTION` vs :96 `ORIGIN_STATUS_INCOMPLETE` (four vectors pin the former; :96 is stale for status spends) | SPEC-04:49, :96, :56, :277 | sv:7907-7908; :10689-10695 | `test_h_s3_01_status_spend_profile_w_code.py` |
| H-S3-03 | I | W-valid binding spend with a legacy 42-byte `0x0c`: three codes (`CHAIN_FRAME_INVALID` / `CHAIN_TX_CONSTRUCTION` / `ORIGIN_BINDING_INVALID`); reference uses the last. Refusal-code-only (recalibrated from tier-2) | SPEC-02:245; SPEC-04:63, :96, :214 | sv:7764-7767, :3633-3639; ref:3036-3038 | `test_h_s3_03_binding_legacy_0x0c_frame.py` |
| H-S3-08 | II | Step-3 activation during a `0x0c` later cancelled by `0x10`: the procedure (Phase 1 gated, Phase 2b "just aborted", `awaiting_activation_since` undefined) refuses; the state rule and reference admit | SPEC-04:254, :259-264 | sv:9987-9994 | `test_h_s3_08_step3_after_cancelled_recovery.py` |
| H-S3-10 | II | `guardian_id` undefined (`id` vs `content_addr`; anchors use both); `content_addr` burns both slots, `id` retains (vectors pin `id`) | SPEC-04:159; guardian.schema.json:236, :241 | sv:10349, :10778-10791 | `test_h_s3_10_guardian_id_undefined.py` |
| H-S3-12 | II | Roster delay-floor shortfall: SPEC-04:96 `GUARDIAN_INACTIVE` / `ORIGIN_STATUS_INCOMPLETE` vs :162 list → `CHAIN_SCRIPT_UNSUPPORTED` (vectors pin each sub-case) | SPEC-04:96, :162, :163; SPEC-01:262 | sv:10701-10710; ref:3948-3955 | `test_h_s3_12_roster_delay_floor_code.py` |
| H-S4-01 | I | `0x07` anchor failure codes: step (4) `CHAIN_TX_CONSTRUCTION` / `CHAIN_DEPTH_INSUFFICIENT` vs :58 `CHAIN_FRAME_INVALID` (vectors pin the latter; step (4) stale) | SPEC-05:43, :58 | sv:18109-18139, :11321-11324 | `test_h_s4_01_contract_anchor_codes.py` |
| H-S4-02 | II | Rotated role + `0x0b`: "exact numbered order" (6e before 6g) vs preamble "evaluate `0x0b` before reporting the rotation" (reference follows the preamble) | SPEC-05:124, :131; RUNNERS:187, :223 | sv:5523-5547, :5581-5617 | `test_h_s4_02_rotated_role_0x0b_order.py` |
| H-S4-05 | I | RUNNERS says termination requires an explicit `arbiter_signing_policy`; the spec and registry allow the `moderator_key` fallback (the reference admits it) | RUNNERS:244; SPEC-05:78; registry/object-types.json `seallink-termination/1` | sv:18664-18686 | `test_h_s4_05_moderator_arbiter_fallback.py` |
| H-S4-11 | II | Gossip veto (`ARTIFACT_POLICY_DENIED`) is ordered first by RUNNERS, yet the reference lets an in-scan `LOG_COMPROMISED` win; the profile states no precedence | PROFILE-artifact:30, :36, :42; RUNNERS:178, :192 | sv:16759-16798, :17277-17286, :17009 | `test_h_s4_11_gossip_veto_vs_log_compromised.py` |
| H-S5-08 | II | Halt cap counts reservations by `op == "halt"`, but `op` is outside the binding tuple and optional; an `op:"start"` encoding changes `c(n)` (cap verdict pinned) | SPEC-06:69, :199; invocation.schema.json:608, :622 | sv:20660-20661 | `test_h_s5_08_reservation_op_field.py` |
| H-S5-10 | II | `session-terminate` on an unknown/closed session: ADMIT with no session-state close vs "MUST close durably" / `SESSION_INVALID`; close-entry `expires_at` filled two ways | SPEC-03:211; SPEC-06:187, :193 | sv:6840-6859, :6846, :22605 | `test_h_s5_10_session_terminate_close_entry.py` |
| H-S5-11 | II | Outer commit order: manifest-head-first (SPEC-03 (14), SPEC-06:190) vs session-state-first (SPEC-06:208, RUNNERS:185); the reference uses both orders in different flows | SPEC-03:209; SPEC-06:190, :208; RUNNERS:185 | sv:6830-6878, :22596-22638 | `test_h_s5_11_outer_commit_write_order.py` |
| H-S5-13(c) | II | `verify_migration(stage)` with wrong network and pin mismatch: SPEC-07 orders `CHAIN_MISMATCH` first for stage; the reference returns `GRANT_EXECUTOR_MISMATCH` (pin first, as for activation) | SPEC-07:36, :39; RUNNERS:178, :191 | sv:23770-23776 | `test_h_s5_13_stage_pin_vs_chain_order.py` |
| H-S5-14 | II | Self-hosted mailbox: PROFILE-mail requires `mailbox_bindings[target]` whenever bindings are configured; SPEC-06 exempts self-hosted (the reference follows the profile → `GRANT_TARGET_UNAUTHORIZED`) | PROFILE-mail:63; SPEC-06:30, :173 | sv:19686-19708 | `test_h_s5_14_self_hosted_mailbox_bindings.py` |
| H-S5-15 | II | Federation Phase 2 "one dedicated capability": the reference requires exactly one (2 disclosing caps → `FEDERATION_POLICY_DENIED`); `:70` permits a non-empty list | SPEC-07:70, :77 | sv:24952-24955 | `test_h_s5_15_phase2_one_capability.py` |
| H-S6-02 | II | `chain-tested` accepted by the gate but uncheckable (traces 05–09 outside the allowlist; no manifest or attestation field; OQ-006 open, "Blocks: chain-tested") | CONFORMANCE.md:69, :76, :82-84; SPEC-00:115, :120; OPEN-QUESTIONS.md:16 | gate:1263, :966-993 | `test_h_s6_02_chain_tested_unverifiable.py` |
| H-S6-04 | II | Core Wire Library role must pass two suites containing untagged rows outside its scope (8 SL-ORIG-015/016, 17 ChainView-schema rows, 1 `CAuxPow` `TICKET_PROOF_INVALID`); there is no SKIP verdict | CONFORMANCE.md:11, :15, :23, :26, :33; RUNNERS:392-394 | ref:3903 | `test_h_s6_04_core_wire_role_scope.py` |
| H-S6-08 | II | `implementer-signers` line with non-canonical base64 pad bits: the gate passes (lenient decode, re-encoded sanitized file), but stock OpenSSH rejects the file, so the documented `ssh-keygen -Y verify` fails | CONFORMANCE.md:68, :113, :124 | gate:950, :1085-1091 | `test_h_s6_08_signer_base64_pad_bits.py` |

## 5. Badge III inventory — `VERIFIED — NO GAP FOUND` (54)

### S1 — Wire / Crypto / Constraints / statement-head / SSRF / FIDO2
- **H-S1-03 `allow_untyped`:** the untyped path is taken only when `type` is absent (sv:3055-3072). SPEC-01:201 and RUNNERS:210 agree. Typed card → ADMIT; bogus type → `WIRE_TYPE`.
- **H-S1-07 opaque private hosts:** registry restrictions are applied to opaque schemes (ref:6033-6056). Every probe (`127.0.0.1`, `localhost`, `[fe80:0:…:1]`, `[::ffff:127.0.0.1]`, `169.254.169.254`, `metadata.google.internal`) → `WIRE_STRING`.
- **H-S1-08 `%2f`/`%5c`/`%00`:** scoped to paths (ref:5590-5594) plus a separate opaque ban (ref:6035). Pinned by `d28-endpoint-separator` and `d28-opaque-encoded-slash`; query encoding is legitimately allowed.
- **H-S1-09 statement-head:** sv:1101-1110 implements SPEC-03:102 verbatim, including missing-timestamp `MANIFEST_ROLLBACK`.
- **H-S1-10 transport scope key:** follows SPEC-03:95's explicit `{endpoint, transport}`. `key_hex` is indeed not hashed (sv:556-560). Design note: rotating an `age` / `npub` endpoint opens a new scope.
- **H-S1-13 FIDO2 partition:** SPEC-01:252 explicitly assigns `expected_*` checks to domain verifiers. The wire step enforces host ⊆ `rp_id` (ref:1637).
- **H-S1-14 empty port:** refused across `LocatorUri`, `RelayUri`, `HttpsUri` and transport endpoints (ref:5753, :1555).

### S2 — Ledger / OP_RETURN / Custody / Tier-2 SPV
- **H-S2-03 W prefix strip:** the two conditions compose (sv:3931-3936).
- **H-S2-04 immediate successor:** PROFILE-artifact:68 says "even with a trusted checkpoint" (sv:17648-17652). Residual observation: a mode-2 bridge page can never progress (see §6).
- **H-S2-05 Page-1 `entries_seen`:** :53/:68 scope :67 (sv:17615-17617, :17841-17842).
- **H-S2-07 Tier-2 custody latch:** PROFILE-artifact:71(iv) covers SIGHASH_ALL→P2PKH (sv:17741-17746). Pinned by `d26-fix12-hs206-p2s202-…-admit`.
- **H-S2-08 Check-7:** "may" is permissive; any-length non-template witness = break (ref:5112-5117).
- **H-S2-09 `0x04`/`0x09` batch anchors:** no schema or runner can carry them; exact commitment is enforced (sv:7653, :11721, :11986, :16593). Editorial: drop "0x04 and 0x09" from SPEC-02:292.
- **H-S2-11 lagging peer:** SPEC-02:67/185 veto only on a higher height or a hash mismatch (sv:3731-3744).
- **H-S2-13 owner-policy templates:** SPEC-02:137 and the schema classify all supported templates (sv:4388-4393).
- **H-S2-15 unseeded regtest header count:** vacuous by construction, acknowledged at sv:17480.

### S3 — Origin automaton / emancipation / guardianship
- **H-S3-02 late duplicate anchor:** SPEC-04:49 is an explicit carve-out. The status walk precedes the `h_fu` check (sv:7871-7992).
- **H-S3-04 guardian-less `capacity/1`:** SPEC-04:172 scopes the table row (sv:7953, :7994). Pinned by `d23-fix07f-f10a-…-refuse`.
- **H-S3-05 `B_2` margin:** :250 is a deliberate `0x13`-only margin, not a liveness redefinition (sv:7433 vs :7399, :8752). Pinned by `d28-rebind-last-usable-block` and `d28-recovery-registration-age-35999/36000`.
- **H-S3-06 immediate abort:** :258 governs pending proposals only (sv:9850-9854, :9902-9903).
- **H-S3-09 `0x0c` target frames:** promote, then forward-only `ORIGIN_STATUS_INCOMPLETE` (sv:9970-9974). Pinned by `d28-unspent-registration-critical-frame`.
- **H-S3-11 roster spine:** slot-local burn on spent carried outpoints; the schema offers only three actions (sv:10744-10758, :10792-10797).
- **H-S3-13 multisig guardian key:** wire `WIRE_MEMBER` (sv:3338-3344) or a contextual slot burn (sv:10326-10335).
- **H-S3-15 post-trigger P2WSH:** rule (3) is explicitly pre-trigger. The u_xfer spend reveals post-trigger keys (sv:7234-7237, :8235).
- **Minor items:**
  - `tip_median_time_past` scope (sv:8006);
  - absent-flag `halted`, pinned by `d25-d05-…-halted-admit`;
  - `retryable` metadata is non-operative;
  - missing `block_times[h_rec]` → `ORIGIN_STATUS_INCOMPLETE` (sv:9590);
  - `majority_commitment` schema is stricter than the prose, but not contradictory.

### S4 — Contracts / Logs / TEA / `0x0b` / Gatekeeper
- **H-S4-04:** SPEC-05:238 "include both endpoints … anywhere precludes conviction" resolves the comparand (sv:14884, :14935-14936).
- **H-S4-06:** the verdict neutrality defers to §2.3 item 3 and uses the shared `_neutral_at_height` (sv:18217, :18237). Pinned by dormant-pin vectors.
- **H-S4-07:** "whenever" is sufficient, not exclusive (sv:11636). Pinned by `d28-seal-arbiter-overlap`.
- **H-S4-08:** the `h_formation` order is deterministic (sv:18143-18156). Design note: the presenter chooses whether to supply the anchor.
- **H-S4-09:** `contract_id` / `rules_sha256` are bound (sv:18351). Pinned by `d7-vt-rules-mismatch-refuse` and `d19-mc4-verdict-contract-id-mismatch-refuse`.
- **H-S4-10:** the Mode-4 six codes = :240 minus `CRED_ISSUER_CLOSED`; the parenthetical lists the non-conclusive codes (sv:14829-14837, :15797).
- **H-S4-12:** the gossip match tuple ignores `log_id`, per the profile (sv:16759-16798). Pinned by the cross-epoch gossip vectors.
- **H-S4-13:** `tea_verified_at` is enforced (sv:12398-12415, :12902). Pinned by `d28-checkpoint-warm-no-descent`.
- **H-S4-14:** "subject to the independent terminal contradiction check" (sv:14306-14320).
- **H-S4-15:** SPEC-05:27 is an explicit rebind exception (sv:18072-18107).
- **H-S4-16:** the cold path checks `genesis_seal_outpoint` (sv:12821). Pinned by `d19-mc5-pred-hop-child-gen-op-mismatch-refuse`.
- **H-S4-17:** SPEC-05:80 is the termination spend path (sv:18557). Pinned by the admit vectors.
- **Minor items:** `Vout` vs `SealVout`; the `0x04` description; `CONTRACT_SEAL_MISSING` `retryable` is non-operative.

### S5 — Journal / Overlay / R8.5 / Sessions / Migration / Federation
- **H-S5-01:** the SPEC-06:210 list is explicitly "including", and the bearer `SEAL_SPENT` trigger is SPEC-06:194.
  - Census of the 26 entrypoints:
    - 8 wrap the whole pre-auth phase in the overlay;
    - 4 use it on a sub-path, plus statement for deferred closures;
    - 14 place every write after authentication.
  - A forced zero-write sweep over all 244 published pre-auth refusals with a journal found no writes.
- **H-S5-02:** witness catch-up of a one-entry `Pending` tail at Step 5 is §6 continuity (SPEC-06:147, :221), distinct from request writes (sv:1714-1720, :2406-2407).
- **H-S5-03:** a newer token is never success (SPEC-06:219-220).
- **H-S5-04:** `max()` advancement on recovery and boundary (sv:2303, :2326).
- **H-S5-05:** automatic `prior_store_lost` (sv:1789-1796). Chain authentication is for clearing entries only (sv:1846-1862).
- **H-S5-06:** SPEC-06:224 is general (sv:2309-2321, :1914-1920). Pinned by `d28-settlement-after-recovery`.
- **H-S5-07:** Pass-1 "reserved" = journal amount (sv:22068-22076). Pinned by `d8-r1-2-…-refuse`.
- **H-S5-12:** initial class 2, then min-class re-observation (sv:22295-22305). Pinned by `d28-session-open-risk-one`.
- **H-S5-13(a):** stage performs zero writes; the flush precondition is activation-only (sv:23789-23794).
- **H-S5-15 (nonce index):** the zero-based line offset matches SPEC-07:81 (sv:24531-24533).
- **H-S5-16(b), (c):** R8.5 runs after the anchors (sv:21847-21858). Unreachable Step-10d conditions are schema-blocked as `WIRE_MEMBER`.

### S6 — Supply chain / Promotion gate / Tooling
- **H-S6-03:** `relabel()` (gate:436) round-trips byte-exactly (rc1, rc.10, v2.3.4-rc7). It is line-anchored (gate:67), and promotion checks both directions (gate:1403).
- **H-S6-05:** `floor.json` suites = RUNNERS:400-410 = NDJSON enum = `PINNED_VECTOR_SUITES` (gate:180). NDJSON is ordered by suite name (speclint:3260-3268).
- **H-S6-06:** per-suite digests are raw (gate:578-602). A duplicate `SHA256SUMS` line is refused (gate:1296-1318, :1636-1638).
- **H-S6-07:** no rule ties a vector's `version` to the tag; the gate self-test carries rc1 vectors into final (gate:2217).
- **H-S6-09:** trusted-main staging (`release.yml:24-36`, `:108-158`; `deploy-site.yml:49-61`, `:153-201`). A key rotated after rc1 fails closed (gate:1518).
- **H-S6-10:** the corpus scan ignores `profiles/README.md` and drafts, and an extra `PROFILE-*.md` fails closed (gate:216-229, :272-343). "17" = 15 schemas + chainview + opreturn-actions.
- **H-S6-11:** uniform `repo_commit` (including `"a"*40`) is refused (gate:1688).
- **H-S6-12:** speclint rejects unregistered matrix codes (speclint:2472-2474), enforces 90/90 coverage (:764), and rejects duplicate rows (:3287).
- **H-S6-13:** the vectors contain no floats or duplicate keys; the maximum integer is 2^53.
- **H-S6-14:** the attestation payload is byte-equal to RFC 8785 for U+2028/2029, CR, NEL and friends (gate:966-993). Editorial: warn that Go `encoding/json` escapes U+2028.
- **HTML signature digest / archive policy (tool-only; no normative source):**
  - `build_site.markdown_to_html` preserves the §4.1 golden payload, and the signature verifies.
  - `--archive-tags auto` runs the trusted gate on rc/final archives (build_site:743-811, :844).
  - Explicit-list mode only checks signatures (build_site:848), but `deploy-site.yml` always uses `auto`.

## 6. Observations (not scored)

- **H-S2-04 residual:** a published mode-2 bridge page (`d14-b08-…-admit`) returns a `next_header_checkpoint` that no continuation page can ever use, because of the immediate-successor rule. The bridging feature (PROFILE-artifact:59-61) is currently non-operative.
- **H-S4-07 residual:** for a seal-only `arbiter_or_both` contract with `not_before_height: 0` and an unconfirmed seal, SPEC-05:72-74 defines no formation height. The reference refuses `CHAIN_FRAME_INVALID` (sv:18143-18156).
- **H-S3-07 editorial:** the dropped `0x13` leaves no event, so `expect_rebind_outcome: "rejected"` cannot be asserted. The comment at sv:3339 ("keys.a is always CompressedPubkey66") is wrong when the guardian key is the multisig.
- **Harness artifact, not a verifier defect:** with zero-write assertions forced on, `d8-mk-write-race-value-error-wire-size` writes one entry. This is because its runner monkeypatches `journal.append`, and `ReadOnlyJournalOverlay` deep-copies the patched function. The published vector does not assert zero writes.
- **Vector naming:** `d19-mc4-t2-unseeded-with-updates-and-nhc-short-headers-refuse` supplies a trusted checkpoint despite its name. `d26m-s8-t2-p2wsh-unk-and-sighash02-break-refuse` expects ADMIT.
- **Gate strictness beyond the text (fail-closed):** only root `README.md` / `CHANGELOG.md` may change at promotion, and a whitespace-only `toolchain` is refused although the schema allows it.

## 7. Reproduction

```bash
python3.12 -m venv venv && venv/bin/pip install --require-hashes -r tools/requirements-ci.txt
PYTHON=$PWD/venv/bin/python audit-artifacts/draft28-premerge-redteam-swarm/run_all.sh   # writes repro.log next to it
```

- Every test is standalone: `venv/bin/python -I -B audit-artifacts/draft28-premerge-redteam-swarm/tests/test_<id>.py`.
- Each prints `DEMONSTRATION`, `CONTROL` and `RESULT: CONFIRMED <ID>`, then exits 0.
- `harness.py` holds the shared pinned-tree and strict-schema guards. `s6_rc_fixture.py` builds the temp-dir signed RC tree for the gate tests and is not a test.
- Each test runs in roughly 0.4–6.5 s; the full run takes about 90 s.
- No file outside `audit-artifacts/draft28-premerge-redteam-swarm/` differs from `59b1cd4`.
