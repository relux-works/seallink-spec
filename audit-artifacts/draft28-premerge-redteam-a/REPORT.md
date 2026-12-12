# SealLink `v1.0.0-draft.28` pre-merge red-team audit (A): REPORT

**Target:** `relux-works/seallink-spec` @ `a44447f97031510dd9544755fee681aa3a399fed` (PR #14, `draft28/unit1-architectural-closure`, *not tagged*)
**Branch:** `audit/draft28-premerge-redteam-a`: commit #1 `bc1ca2c` (Phase-1 `HYPOTHESES.md`, blind), commit #2 (this report + 85 PoCs + `run_all.sh` + `repro.log`)
**Date:** 2026-12-12. **Auditor posture:** independent cold start, two-phase (blind spec-only, then white-box).

---

**Contents:**
- §0 Verdict
- §1 Executive summary
- §2 Scope, environment and baseline
- §3 Methodology
- §4 Master Disposition Matrix
- §5 BLOCKER and HIGH detail
- §6 MEDIUM
- §7 LOW
- §8 Class III (verified defences)
- §9 Root-cause themes
- §10 Remediation plan
- §11 Reproduction
- Appendix A: per-ID disposition (all lanes)
- Appendix B: lead verification log

## 0. Verdict: **HOLD**

| Gate (engagement) | Required | Found | Status |
| --- | --- | --- | --- |
| BLOCKER | 0 | **2** (S3-H02 Class I, S4-H01 Class II) | ❌ |
| CRITICAL | 0 | 0 (no separate tier in the engagement rubric; BLOCKER is the top tier) | ✅ |
| HIGH | 0 | **4** (S2-H06 ≡ S5-H06 Class I, S1-NEW-01 Class I, S4-H10 Class II, PC-16 Class II) | ❌ |
| MEDIUM / LOW | n/a | 20 MEDIUM / 53 LOW (de-duplicated; 79 findings in total) | (fix or track) |
| Baseline reproducibility | pinned corpus reproduces | 4,870 rows / 11 suites / `3a42474a…352e`, 0 errors | ✅ |

**Do not merge PR #14 or sign `v1.0.0-draft.28` as-is.**

The pinned 4,870-row corpus reproduces exactly and the candidate passes its own CI. Two BLOCKERs and four HIGHs lie outside what the corpus pins. Five of these six were **introduced by draft.28 itself**: S1-NEW-01 (Wave 1 `010b1ca`), S2-H06 (Wave 2 `3fc3368`), S3-H02 (Wave 3 `3b488b3`), S4-H01 (Wave 4 `e13331a`), and PC-16 (D28-FORK-4 added the `h_rec` rule without updating the older §4 sentence). S4-H10 is pre-existing, exposed by a positive fixture.

All six have **small, local fixes** (§10):
- a few lines of verifier code;
- one adapter fail-closed restored;
- four normative sentences;
- one field definition;
- new pinning vectors.

Re-audit scope after the fixes is narrow: S1 identity resolution, S2/S5 single-use seals, S3 promotion automaton, S4 log-fraud prose.

---

## 1. Executive summary

| # | ID | Class | Sev. | One-line | Introduced |
| --- | --- | --- | --- | --- | --- |
| 1 | **S3-H02** | I | **BLOCKER** | A never-spent (unrevealed) P2WSH on a *superseded childhood recovery binding* `B_k` makes the ward's origin `ORIGIN_STATUS_INCOMPLETE` **forever**. Hostile custodians can cause it with one rotation. Honest guardians who lose a rotated key and do the remedial `0x0c` recovery cause it with **no adversary at all**. | draft.28 Wave 3 `3b488b3`: spec Option B (SPEC-04:195) + reference applies it at *every* non-autonomous promotion (`seallink_verifier.py:8697-8711`) |
| 2 | **S4-H01** | II | **BLOCKER** (hard SL-ARCH-010) | draft.28 rewrote the `0x0b(role)` log-fraud guard from "counts ONLY if confirmed *strictly before* introduction … a same-block or later break MUST NEVER convict an honest log" to "a confirmed cutoff **at or before** introduction invalidates the signing policy". Under either reading this contradicts the pinned vectors and the reference: a literal clean-room build convicts honest logs (`LOG_COMPROMISED`). | draft.28 Wave 4 `e13331a` (SPEC-05:239) |
| 3 | **S2-H06 ≡ S5-H06** | I | **HIGH** | A consumed `single_use_1_of_2` grant used > 256 blocks (~43 h) after issuance is **permanently closed** (`GRANT_CLOSED`) when the first copy the executor sees has `use_txid` stripped, forged, or (as the spec allows) omitted. Keyless; also hits honest clients. | draft.28 Wave 2 `3fc3368` (removed the adapter's `SPENDER_SCAN_LIMIT_EXCEEDED` fail-closed) |
| 4 | **S1-NEW-01** | I | **HIGH** | Exponential CPU DoS. SL-IDEN-003 dormant-pin collision checking enumerates **every subset of the union of all key sets** (~n·2ⁿ SHA-256). Any name owner can present a 1-of-32 policy and a dormant pin; 19 keys already cost 5.4 s (control 0.005 s) and 32 keys cost about 33 h per verification. | draft.28 Wave 1 `010b1ca` (replaced the bounded per-set `_check_group`) |
| 5 | **S4-H10** | II | **HIGH** | `prev_record_id` is never defined (SPEC-05:218). Only Mode 3(3c) implies `content_addr(rec_a)`, while the corpus's own positive-vector log (d20-gk) uses `object_id`. Any third party can convict such a log permanently. | pre-existing text, exposed by a positive fixture |
| 6 | **PC-16** | II | **HIGH** (clean-room security) | Majority timing for Path-2 emancipation: SPEC-04:179 `block_times[h_promo] ≥ T` vs SPEC-04:195 `block_times[h_rec] ≥ T`. The reference follows :195, but **no vector pins the boundary**. A clean-room build following :179 passes 849/849 origin vectors (canonical NDJSON unchanged) while handing adult autonomy to a custodian-controlled childhood recovery target. | draft.28 `D28-FORK-4` added `h_rec` (:195) without updating `h_promo` (:179, pre-existing); unpinned |

**Strengths verified (Class III).** Many critical properties hold under direct attack (details in §8):
- the universal zero-pre-auth overlay (one LOW leak, S6-H14);
- R8.5 budgets (exact 4096/4097 cap, permutation-invariant);
- settlement and recovery accounting;
- set-entry Merkle proofs;
- key-alias and torsion rejection;
- CastToBool / high-S / witness malleation;
- OP_RETURN merge;
- Tier-2 cursor binding and fork splicing;
- the new D28-FORK-2 terminal-checkpoint rule;
- warm handovers;
- migration spend evidence;
- the dynamic session risk class;
- SSH attestation key aliasing;
- tag grammar and promotion allowlist;
- `floor.json` strict parsing;
- schema `$ref` isolation.

## 2. Scope, environment and baseline reproduction

| Item | Value |
| --- | --- |
| Repository | `relux-works/seallink-spec` |
| Audited commit | `a44447f97031510dd9544755fee681aa3a399fed`: tip of `origin/draft28/unit1-architectural-closure` (PR #14), `v1.0.0-draft.28` pre-merge candidate. Verified with `git rev-parse` before any reading. `main` (`v1.0.0-draft.27`, `bff3788`) was used only as the regression baseline in Phase 2. |
| Delivery branch | `audit/draft28-premerge-redteam-a`, branched directly off `a44447f9`. Commit #1 = `HYPOTHESES.md` (Phase 1, pushed before any `tools/` / `vectors/` access). Commit #2 = this report + PoCs. |
| Diff outside `audit-artifacts/draft28-premerge-redteam-a/` | **zero** (enforced by `run_all.sh`, which refuses to run on a modified tree) |
| Interpreter | CPython **3.14.4** in an isolated venv. Every script is run with `python -I -B`. |
| Dependencies | `tools/requirements-ci.txt`, installed with `pip --require-hashes`: `jsonschema 4.23.0`, `referencing 0.35.1`, `rpds-py 0.20.1`, `attrs 24.2.0`, `jsonschema-specifications 2024.10.1`. `rpds-py 0.20.1` has no cp314 wheel, so its **hash-pinned sdist** was compiled locally with `PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1` (same pinned source; PyO3 0.22 otherwise refuses 3.14). Strict Draft 2020-12 validation is asserted by `run_all.sh`. |
| `ssh-keygen` | OpenSSH 10.2p1 (used only to mint attestation-alias fixtures in temp dirs) |

**Pinned-baseline reproduction (unmodified `a44447f9`):**

| CI step (as in `.github/workflows/ci.yml`) | Result |
| --- | --- |
| `tools/speclint.py --strict --require-jsonschema --emit-ndjson` | `PASS: 0 errors`; **4,870 rows / 11 suites / 3 security shards**; `canonical_ndjson_sha256 = 3a42474a893058bd87a7cc1458fff6cf7617586d8c76a7c3d791ef3ce733352e`; 0 rows with `ok:false`; 557 crypto/logic checks, 4,409 live verifier checks, 27,426 Draft 2020-12 schema checks, 10/10 verifier meta-mutations killed (2 m 20 s) |
| `--vectors-only` re-emission | byte-identical NDJSON (`cmp` OK) |
| `tools/nc_rpc_adapter.py` offline self-test | PASS |
| `tools/verify_rc1_gate.py --self-test` | PASS |
| `conformance/traces-regtest/run_traces_regtest.py --self-check` | PASS |
| `sha256sum -c SHA256SUMS` (`traces-regtest`, `p2a-regtest`) | OK |
| `tools/build_bundle.py --check` | OK (deterministic, `ee485171…`) |

The audited candidate therefore matches its own pinned corpus exactly. Every finding below concerns behaviour **beyond** what the 4,870 pinned rows exercise, or a divergence between those rows and the normative text.

## 3. Methodology and evidence discipline

**Phase 1: strictly blind (commit #1, `bc1ca2c`, pushed before any code access).**
- **Allowed reading:** only the normative allowlist named in the engagement: `spec/SPEC-00..07`, the three decided profiles, `schemas/` + `conformance/schemas/`, `registry/`, `CONFORMANCE.md`, `vectors/RUNNERS.md`.
- **Work split:** six attack-surface readers (S1–S6) worked under written isolation rules, and the lead merged their output.
- **Output:** 149 falsifiable hypotheses (12 lead `L-xx` + 137 surface `Sk-Hnn`) and 20 lead-re-verified textual contradictions (`PC-01..PC-20`).
- **Mechanical checks:** refusal-code / closure-cause / schema-enum coherence, metaschema + `$ref` resolution of all 17 schemas, SLNK frame byte arithmetic, the `fsverity` empty-file golden.

**Phase 2: white-box (this commit).**
- **Code reviewed:** `tools/*.py` (incl. the 25k-line `seallink_verifier.py`), `vectors/*.json`, `.github/workflows/*.yml`, `CHANGELOG.md`, `OPEN-QUESTIONS.md`.
- **Regression diffing:** against `main` (`bff3788`, draft.27) to attribute regressions to specific draft.28 commits.
- **Coverage:** six white-box testers each dispositioned every ID of their surface and hunted for new bugs. The lead independently re-ran **every** PoC, statically linted every PoC, re-derived every BLOCKER/HIGH root cause from source and history, and reconciled conflicting lane results (e.g. S5-H20 vs S6-H14).

**PoC rules (all mandatory, all checked by the lead):**
1. Standalone script; `python -I -B pocs/<id>.py` from any directory; offline; deterministic; ends with exactly one `RESULT: CONFIRMED <ID>` line, exit 0.
2. **Public APIs only.** Callable surface: `Tier1Verifier` methods, `FencedJournal` / `ChainView`, `ColdNamecoinObserver` (with injected RPC callables), public `seallink_ref`, `verify_rc1_gate`, `speclint`, `build_site`, and the official vector runner `build_security_suite.execute_security_case`.
   - A static AST lint over all PoCs verified **0** `_private` attribute accesses, **0** `getattr(..., "_x")`, **0** assignments to attributes of imported tool modules/classes (no monkey-patching), and **0** `unittest.mock` imports. The lint's own self-test catches all five violation patterns.
3. **Strict Draft 2020-12 validation on** (`enforce_schemas=True, require_jsonschema=True`). Every input passes strict validation unless the PoC is explicitly about a wire/schema refusal.
4. Every PoC asserts **both** the defect/divergence **and** a paired honest/negative control on the same code path. A Class II PoC demonstrates the divergence concretely: strict-schema PASS vs reference refusal, a vector expectation vs a literal normative reading, or two normative readings.
5. Unmodified tree: `run_all.sh` refuses to run if the tree differs from `a44447f9` outside `audit-artifacts/`.

**Severity calibration (engagement rubric).**
- **BLOCKER:** cryptographic forgery, revocation erasure, budget double-spend, honest-actor/origin/log permanent bricking or false conviction, split-brain dual execution, or a hard `SL-ARCH-010` normative contradiction.
- **HIGH:** serious bypass, DoS, auth/closure leak, or clean-room *security* divergence.
- **MEDIUM / LOW:** bounded edge cases, ordering nits, editorial.

Priors from Phase 1 were deliberately pessimistic. Every Phase-2 severity was re-derived against real reachability: who must sign, what must be mined, what is operator-trusted.

## 4. Master Disposition Matrix (ranked)

Ranking: severity (BLOCKER → LOW), then Class I before Class II. `≡` marks Phase-1 IDs merged into one finding. PoC paths are relative to `pocs/`. Class III dispositions are in §8 and Appendix A.

| # | Sev. | Class | ID(s) | Finding | PoC(s) |
| --- | --- | --- | --- | --- | --- |
| 1 | BLOCKER | I | S3-H02 | Unrevealed P2WSH on a superseded childhood recovery binding B_k permanently bricks the ward origin (hostile rotation, or honest key loss + remedial 0x0c) | `S3_H02_childhood_binding_p2wsh_brick.py` |
| 2 | BLOCKER | II | S4-H01 | draft.28 SPEC-05:239 `0x0b` cutoff "at or before introduction" contradicts pinned vectors/reference (strict inclusion < h_intro); literal build falsely convicts honest logs | `S4_H01_0x0b_cutoff_boundary.py` |
| 3 | HIGH | I | S2-H06 ≡ S5-H06 | Stripped/forged/omitted `use_txid` ⇒ consumed single-use grant permanently `GRANT_CLOSED` when T_use > 256 blocks after seal (draft.28 `3fc3368` regression) | `S2_H06_use_txid_hint_closure.py`, `S5_H06_single_use_absence_closure.py` |
| 4 | HIGH | I | S1-NEW-01 | Exponential dormant-pin subset enumeration over the union of key sets ⇒ remote CPU DoS (5.4 s @19 keys, ~33 h @32) (draft.28 `010b1ca` regression) | `S1_NEW_01_dormant_pin_subset_explosion.py` |
| 5 | HIGH | II | S4-H10 | `prev_record_id` undefined (SPEC-05:218); corpus d20-gk log (object_id) convictable by any third party via Mode 3(3c) | `S4_H10_prev_record_id_convention.py` |
| 6 | HIGH | II | PC-16 ≡ S3-H03 | Majority timing SPEC-04:179 (`h_promo`) vs :195 (`h_rec`) unpinned: §4 build passes 849/849 origin vectors yet emancipates custodian-controlled childhood recovery targets | `PC_16_majority_timing.py` |
| 7 | MEDIUM | I | S1-H08 | Device-statement rollback after any devices-set republication (draft.28 `010b1ca`) | `S1_H08_device_watermark_reset.py` |
| 8 | MEDIUM | I | S3-H05 | B_2 invariant ignores pre-offer reserved / malformed frames ⇒ promote onto a forever-refused b2_reg (mode `none` loss) | `S3_H05_b2_frame_window_self_burn.py` |
| 9 | MEDIUM | I | S4-H24 | Quadratic authorship-interval CPU cost in `verify_log_fraud` | `S4_H24_authorship_interval_quadratic_dos.py` |
| 10 | MEDIUM | I | S6-H01 | Release/deploy gate defined by tag-resident workflow YAML (conditional on unseen repo rulesets) | `S6H01_release_gate_defined_by_tag_resident_yaml.py` |
| 11 | MEDIUM | I | S6-NEW-3 | Site archive deploys signed RC/final tags that never passed `verify_rc1_gate` | `NEW3_archive_republishes_ungated_rc_final_tags.py` |
| 12 | MEDIUM | II | S1-NEW-02 | Own-host statements verify for any issuer without `trust_root_pin`/`expected_policy` (vector uses that shape) | `S1_NEW_02_own_host_statement_unbound_issuer.py` |
| 13 | MEDIUM | II | S1-H01 | seq=2^53−1 role statement / manifest head freezes scope forever, surviving key rotation | `S1_H01_seq_max_freeze.py` |
| 14 | MEDIUM | II | PC-04 | statement-head rule SPEC-03:102 vs SPEC-06:218 (4 pinned vectors flip) | `PC_04_statement_head_spec03_vs_spec06.py` |
| 15 | MEDIUM | II | PC-15 ≡ S3-H07 | guardian.schema single-key `active_policy` vs m-of-n disposer (SPEC-04:73/96, OQ-007): no slot can activate | `PC_15_multisig_disposer_guardian_schema.py` |
| 16 | MEDIUM | II | PC-17 ≡ S3-H04 | b2_reg `0x10` veto during awaiting_activation: "strictly denied" (:259) vs permitted (:264); unpinned | `PC_17_b2_veto_awaiting_activation.py` |
| 17 | MEDIUM | II | S3-H06 | `retain_active` eligibility depends on observer mempool history ⇒ permanent split on same confirmed chain | `S3_H06_retain_active_observer_split.py` |
| 18 | MEDIUM | II | S3-H08 | Consented `0x13` during pending `0x0c` silently dropped; unspecified, unpinned | `S3_H08_rebind_during_pending_recovery.py` |
| 19 | MEDIUM | II | S3-H09 | Caller-supplied anchor/at (height, time) pair trusted without `0x07` anchor ⇒ erases durable halt / shifts majority | `S3_H09_unverified_anchor_pair.py` |
| 20 | MEDIUM | II | S3-H12 | Registrar-funded `link.origin` on b2_reg: inert (reference) vs abort (literal :240/:250); unpinned | `S3_H12_registrar_origin_on_b2.py` |
| 21 | MEDIUM | II | S4-H05 | `0x0b(log_seal)` freeze erases post-h_c revocations; "MUST re-revoke on a successor epoch" unsatisfiable | `S4_H05_freeze_erases_revocations.py` |
| 22 | MEDIUM | II | S4-H13 | Freeze ratchet over a persisted terminal head: SPEC-05:160 vs :117(c)/:214; unpinned | `S4_H13_freeze_ratchet_terminal_head.py` |
| 23 | MEDIUM | II | S4-H17 | "Handover successor at seq 1 cannot add a batch" unenforced, contradicted by >30 ADMIT vectors | `S4_H17_handover_seq1_batch.py` |
| 24 | MEDIUM | II | PC-06 ≡ S2-H09 ≡ S6-H09 | CONFORMANCE.md:53 `CHAIN_UNHEALTHY` vs SPEC-02:68 per-outpoint absence for state-carrying seals > 256 blocks | `PC_06_state_carrying_scan_window.py`, `S6H09_state_seal_scan_window_contradiction.py` |
| 25 | MEDIUM | II | PC-19 ≡ S2-H10 | Tier-2 post-registration bridge pages unusable (cursor immediate-successor rule) | `PC_19_tier2_post_registration_bridge_unusable.py` |
| 26 | MEDIUM | II | PC-07 | Truncation waiver: SPEC-04:211 (origin promotes) vs SPEC-02:158 (resolve_name refuses) | `PC_07_truncation_waiver_split.py` |
| 27 | LOW | I | S3-H01 | Custodian script copy blocks Path-2 (bounded; second recovery emancipates) | `S3_H01_custodian_script_copy_blocks_path2.py` |
| 28 | LOW | I | S3-H15 | Vetoed recovery intercepts exhaust the 16-proposal rebind budget | `S3_H15_intercepts_exhaust_rebind_budget.py` |
| 29 | LOW | I | S5-H13 | Reservation fits 65,536 B but settlement cannot ⇒ effect stuck UNCERTAIN (issuer self-inflicted) | `S5_H13_unsettleable_reservation.py` |
| 30 | LOW | I | S6-H14 (corrects S5-H20) | `verify_cert_entry_proof` persists truthful closures before statement authentication | `S6H14_cert_entry_proof_preauth_closure.py` |
| 31 | LOW | I | S1-H15 | `%2f` bypass of opaque-locator private-host filter; OS URI handlers in card links (+II) | `S1_H15_opaque_locator_private_host.py` |
| 32 | LOW | I | L-11 (+S6-NEW-2) | Unhandled exceptions on wrong JSON types in untrusted bundle/manifest/bearer inputs and non-dict `rebracket_tip` | `L_11_unhandled_exceptions.py`, `L_11_untrusted_bundle_type_exceptions.py`, `NEW2_check_chain_observation_rebracket_crash.py` |
| 33 | LOW | I | S6-NEW-1 | Archived release assets republished verbatim, not bound to the signed tag | `NEW1_archived_release_assets_not_bound_to_signed_tag.py` |
| 34 | LOW | II | PC-01 | Contract `not_before_height ≥ 1` (D28-FORK-1) missing from schema / SPEC-01 Step-8 list | `PC_01_contract_formation_height.py` |
| 35 | LOW | II | PC-02 | RUNNERS:277 stale migration `absent_from_utxo` wording | `PC_02_migration_absent_utxo.py` |
| 36 | LOW | II | PC-03 ≡ S1-H20 | FIDO2 `https://localhost` / `*.localhost` rules conflict (SPEC-01:93 vs :203; RpIdStr) | `PC_03_fido2_localhost.py` |
| 37 | LOW | II | PC-05 ≡ S4-H23 | Stale "8-code" Mode-4 conclusive allowlist (actual 6) | `PC_05_mode4_conclusive_allowlist.py` |
| 38 | LOW | II | PC-08 | `history_truncated` mandatory in prose, optional/default-false in schema+code | `PC_08_history_truncated_default.py` |
| 39 | LOW | II | PC-09 ≡ L-05 ≡ S6-H10 | Gate accepts `chain-tested` vs "11/11 dual-impl" | `PC_09_maturity_chain_tested_accepted.py` |
| 40 | LOW | II | PC-10 | Schema tag grammar accepts `rc01`/`rc0`/mixed tags that the gate refuses | `PC_10_rc_tag_grammar_schema_vs_gate.py` |
| 41 | LOW | II | PC-11 ≡ S4-H14 | Pre-TEA predecessor suffix: split (:162/:170) vs fail-closed (:172) | `PC_11_pre_tea_suffix.py` |
| 42 | LOW | II | PC-12 ≡ S2-H20 | `chain_patch` `outputs` map vs "lists replaced wholesale" | `PC_12_chain_patch_outputs_map.py` |
| 43 | LOW | II | PC-13 ≡ S2-H19 | `entries_seen ≥ 1` vs historical cursor `== 0` | `PC_13_tier2_entries_seen_zero_historical_cursor.py` |
| 44 | LOW | II | PC-14 | Stale `SPEC-05:189` line reference | `PC_14_stale_line_reference.py` |
| 45 | LOW | II | PC-18 ≡ S3-H23 | Disposer/arbiter overlap code CHAIN_SCRIPT_UNSUPPORTED vs ORIGIN_UNVERIFIED | `PC_18_disposer_arbiter_overlap_code.py` |
| 46 | LOW | II | PC-20 | RUNNERS §7.3 sample order vs §7.2 sort | `PC_20_runners_sample_order.py` |
| 47 | LOW | II | S1-H09 | Recovery epoch cutoff omits statements | `S1_H09_recovery_statement_rollback.py` |
| 48 | LOW | II | S1-H10 | Contract without machine clauses leaves bound grant unconstrained | `S1_H10_contract_without_machine_clauses.py` |
| 49 | LOW | II | S1-H12 | Local profile `arg_types`/`args_schema` mismatch widens authority | `S1_H12_local_profile_type_widening.py` |
| 50 | LOW | II | S1-H13 | `not_in`/`suffix` alias bypass | `S1_H13_not_in_alias_bypass.py` |
| 51 | LOW | II | S1-H23 | Untyped ClauseObject refusal-code ambiguity | `S1_H23_untyped_clause_refusal_codes.py` |
| 52 | LOW | II | S2-H02(iii) | Bare `opreturn_hex` honoured with implicit value 0 | `S2_H02_bare_opreturn_hex_default.py` |
| 53 | LOW | II | S2-H15 | SLNK detection predicate unspecified; mislabeled `0x15` vector | `S2_H15_slnk_predicate_ambiguity.py` |
| 54 | LOW | II | S2-MINOR | `NAME_HISTORY_UNAVAILABLE` retryable flag vs permanent cap | `S2_MINOR_name_history_retryable.py` |
| 55 | LOW | II | S3-H21 | Confirmed-halt `observed_height` convention unspecified | `S3_H21_confirmed_halt_observed_height.py` |
| 56 | LOW | II | S3-NEW-01 | Vacant slot absence ⇒ `contested_burned` vs INCOMPLETE | `S3_NEW_01_vacant_absent_from_utxo_burns_slot.py` |
| 57 | LOW | II | S4-H16 + N1 | Cross-lineage gossip `state_seq` comparison; vacuous vector | `S4_H16_gossip_cross_lineage_seq.py` |
| 58 | LOW | II | S4-H20 | `h_formation` depends on presenter-supplied anchor | `S4_H20_formation_evidence_presenter_choice.py` |
| 59 | LOW | II | S4-C3 | Act-kind target bindings / unique `claim_id` only in SPEC-05 | `S4_C3_step8_notary_bindings.py` |
| 60 | LOW | II | S4-C5 ≡ S4-H22 | Provisional gossip "embedded" vs closed ticket schema | `S4_C5_S4_H22_provisional_gossip_embedding.py` |
| 61 | LOW | II | S4-C6 | `0x07` authorship vs key-roles `grant` ban on chain transactions | `S4_C6_contract_anchor_key_roles.py` |
| 62 | LOW | II | S4-C9 | Schema-valid `LogHeadSeed` without `denials_root` crashes harness | `S4_C9_logheadseed_schema_crash.py` |
| 63 | LOW | II | S4-C10 | Anchor-before-activation rule names no refusal code | `S4_C10_anchor_before_activation_code.py` |
| 64 | LOW | II | S5-C3 | Runner-contract journal shorthand looser than canonical schema | `S5_C3_journal_shorthand_schema_looser.py` |
| 65 | LOW | II | S5-H09 + S5-H11(i/ii) + L-02 | Closure effects follow authentication, not the refusal code (SL-ARCH-002 tension) | `S5_H09_nonclosing_code_writes_closure.py`, `S5_H11_closing_code_without_closure.py`, `L_02_unauth_observed_revocation_resurrects.py` |
| 66 | LOW | II | S5-H11(iii) | Forged grant citing `0x0b` policy: WIRE_SIGNATURE vs CRED_ISSUER_CLOSED; unpinned | `S5_H11iii_forged_grant_0x0b_refusal_code.py` |
| 67 | LOW | II | S5-H12(.4) | Depth-1 R8.5 runs before required-quota presence check | `S5_H12_depth1_r85_before_required_quota.py` |
| 68 | LOW | II | S5-H19a | Federation "one dedicated capability" ambiguous | `S5_H19a_phase2_capability_cardinality.py` |
| 69 | LOW | II | S5-H19b | Federation metering sort collation unspecified | `S5_H19b_federation_sort_collation.py` |
| 70 | LOW | II | S5-H19f | Federation metering batch ignores byte cap | `S5_H19f_federation_batch_byte_cap.py` |
| 71 | LOW | II | S5-NEW-01 | Promised `multi_step_journal` step kinds unimplemented | `S5_NEW_01_msj_unimplemented_step_kinds.py` |
| 72 | LOW | II | S6-H05 | Attestation not bound to RC commit/tree (RC re-pointing) | `S6H05_rc_tree_not_bound_by_attestation.py` |
| 73 | LOW | II | S6-H06 | No principal ↔ language binding | `S6H06_no_principal_language_binding.py` |
| 74 | LOW | II | S6-H17 | Schema `repo_commit` admits uniform values | `S6H17_repo_commit_uniform_schema_gap.py` |
| 75 | LOW | II | S6-H18 | Trace self-check provenance misses run-time registries | `S6H18_trace_provenance_registry_coverage.py` |
| 76 | LOW | II | S6-H22 | ChainView refusal precedence: vectors vs SPEC-02/runtime | `S6H22_chainview_refusal_precedence.py` |
| 77 | LOW | II | S6-H23 | `journal_cas_fence` default witness: two documented behaviours | `S6H23_journal_cas_fence_default_witness.py` |
| 78 | LOW | II | S6-H24 | RUNNERS prose vs runner-contract schema (C4–C6) | `S6H24_runners_prose_vs_runner_contract_schema.py` |
| 79 | LOW | II | L-12 ≡ S6-H08(1) | Canonical NDJSON derivable from vectors alone (claim, not execution) | `L12_ndjson_derivable_from_vectors.py` |

**Totals (de-duplicated):** 79 open findings: Class I = 15 (BLOCKER 1, HIGH 2, MEDIUM 5, LOW 7); Class II = 64 (BLOCKER 1, HIGH 2, MEDIUM 15, LOW 46). Every Phase-1 ID (149 hypotheses + 20 PC) not listed here is **Class III**, see §8 and Appendix A.

## 5. BLOCKER and HIGH findings (detail)

### 5.1 S3-H02 (Class I, **BLOCKER**): an unrevealed P2WSH on a superseded *childhood recovery* binding permanently bricks the ward's origin

**Normative root cause.** SPEC-04 §5.1 rule (3) (`spec/SPEC-04-origin-and-guardianship.md:195`) exempts Path-2 emancipation from failing closed on an unspent pre-trigger P2WSH `unknown_unspent_spk` only on superseded **`B_1`**. Its stated purpose is "so a malicious guardian cannot permanently brick court-ordered `0x0c` emancipation by locking `B_1` to a burn P2WSH".

For every other superseded childhood binding `B_k` (k ≥ 2), "Option B" applies instead: "retain the committed binding JSON for each superseded childhood `0x0c` binding whose unspent pre-trigger P2WSH has `kind = unknown_unspent_spk` … Missing proof returns `ORIGIN_STATUS_INCOMPLETE`". The committed binding JSON can only describe `B_k`'s **own** owner script. Once `B_k` is rotated to another P2WSH, that output's witness script is unprovable until it is spent, so Option B can never succeed. This contradicts `SPEC-04:39` ("guardian key loss or refusal at majority can never permanently lock a ward's identity").

**Introduced.** The Option-B text and the reference check below were both added in draft.28 Wave 3 (`3b488b3`, D28-FIX-08..10); neither exists in draft.27 `bff3788`.

**Reference amplification.** `_promote_pending_rec` runs the Option-B loop at **every** non-autonomous promotion out of a recovery-mode binding (`tools/seallink_verifier.py:8697-8711`), not only when emancipation is decided:
- `post_trigger` is computed at `:8694-8696` but not consulted there.
- Phase 2 propagates the error for the whole origin (`:9553-9556`).
- The automaton replays from history on every call, so every `eval_h ≥ h_promo` refuses.

**Exploit / failure scenarios (both permanent, at every verifier):**
- **(A) hostile custodians.** One owner-authored `SIGHASH_ALL` rotation of `B_k` to a never-spent P2WSH, at any height up to the adult's `h_promo` (it even works reactively, inside the Path-2 window). The court-ordered emancipation, and every later verification of the origin, then return `ORIGIN_STATUS_INCOMPLETE`.
- **(B) no adversary.** Guardians routinely rotate `B_k` to a fresh P2WSH multisig and lose its keys before the first spend. The institution performs the remedial childhood `0x0c` that the recovery mechanism exists for. From that promotion on, the *ward* origin is `ORIGIN_STATUS_INCOMPLETE` forever.

**PoC** `pocs/S3_H02_childhood_binding_p2wsh_brick.py`. Base: pinned vector `d28-childhood-p2wsh-retained` (ADMIT_AUTONOMOUS). Every mutated ChainView passes strict `chainview.schema.json` validation (lead-verified: 0 errors).

| Scenario | Result |
| --- | --- |
| (A) B_2 rotated to an unspent P2WSH at 749300 | `ORIGIN_STATUS_INCOMPLETE` |
| (A) same rotation at 749700 (inside the window) | `ORIGIN_STATUS_INCOMPLETE` |
| (A) historical evaluation at 749900 | `ORIGIN_STATUS_INCOMPLETE` |
| (B) remedial childhood recovery after key loss | `ORIGIN_STATUS_INCOMPLETE`, where the unrotated control is `ADMIT_WARD` |
| Control: rotation to a revealed multisig | `ADMIT_AUTONOMOUS` |
| Control: rotation to an unspent P2WPKH | `ADMIT_AUTONOMOUS` |
| Control: same burn applied to `B_1` (`d10-h5-…`) | `ADMIT_AUTONOMOUS` (the B_1 exemption works) |

**Minimal fix.**
- **Spec:** extend the Path-2 exemption from "superseded `B_1`" to **every superseded guardian-held binding**, treating its unknown P2WSH only as a forbidden compiled script, exactly as for `B_1`.
- **Spec + code:** evaluate any residual Option-B disclosure **only** when an emancipation predicate is being decided (`post_trigger`), never at a childhood→childhood promotion. The code change is to gate the loop at `:8703-8711` on `post_trigger` / emancipation evaluation.
- **Vectors:** add vectors for (A) and (B).

### 5.2 S4-H01 (Class II, **BLOCKER**: hard SL-ARCH-010 contradiction): draft.28 rewrote the log-fraud `0x0b` guard so that it convicts honest logs

**Root cause.** The guard changed between releases.
- **draft.27** (`bff3788:spec/SPEC-05-contracts-and-credentials.md:230(iii)`): "a `0x0b(role)` compromise break … counts as a conclusive failure in Mode 2c / Mode 3 **ONLY** if the `0x0b` transaction itself was confirmed strictly BEFORE introduction (`inclusion_height < h_intro` …). A same-block (`inclusion_height == h_intro`) or later … emergency `0x0b(role)` break MUST NEVER convict an honest log".
- **draft.28** (Wave 4 `e13331a`, now `spec/SPEC-05-contracts-and-credentials.md:239`): "A confirmed `0x0b(role)` cutoff **at or before** introduction invalidates the affected signing policy, including at genesis and for adjacent sequences. Without inclusion, use the confirmed target height and evaluate the cutoff for each eligible policy segment."

**Why it is a hard contradiction.** The pinned vectors and the reference still implement the draft.27 rule:
- `d25-d03-0x0b-same-block-at-h-intro-refuse` expects `REFUSE/CHAIN_FRAME_INVALID`.
- `d25-d03-0x0b-prior-block-at-h-intro-minus1-admit` expects conviction.
- `d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse` expects `REFUSE`.
- The reference keeps the strict guard: `tools/seallink_verifier.py:5118-5122` (`inc_h >= h_intro → skip`, commented "prevents same-block 0x0b false conviction").

Both readings of the new sentence contradict a pinned vector:
- **Reading "cutoff" as the break's confirmation height:** the same-block vector convicts.
- **Reading "cutoff" as `h_c`:** both the same-block vector (`h_c` 749993 < `h_intro` 749998) and the back-dated vector convict. This reading is exactly the Phase-1 S4-H01 attack: after an issuer's routine back-dated compromise break, any third party submits a public Mode 3 proof and permanently closes the honest log (`LOG_COMPROMISED`, 100% of acts/credentials/releases refused).

A conviction rule in the normative prose that contradicts the vectors is a defective release under SL-ARCH-010 (`spec/SPEC-00-architecture.md:113`).

**PoC** `pocs/S4_H01_0x0b_cutoff_boundary.py`:
- On the pinned fixtures, it evaluates both prose readings and shows each convicts where the reference and vector say `REFUSE`.
- Control: a break one block earlier gives conviction with the `LOG_COMPROMISED` closure persisted.

**Minimal fix.** Restore the draft.27 wording in SPEC-05:239:
- the break counts only if its inclusion height is strictly less than `h_intro`, or strictly less than each candidate segment height when no inclusion is supplied;
- same-block or later breaks never convict;
- `h_c` itself is not compared.

### 5.3 S2-H06 ≡ S5-H06 (Class I, **HIGH**): a stripped, forged or omitted `use_txid` permanently closes a legitimately consumed single-use grant (draft.28 regression)

**Root cause chain.** Four facts combine:
1. `use_txid` is unsigned transport data and may be omitted, with the verifier expected to auto-derive it (`spec/SPEC-06-grants-and-delegation.md:61-64`).
2. The cold observer finds a seal's spender only through:
   - the hint, if the hinted tx really spends the outpoint (`tools/nc_rpc_adapter.py:1162-1168`);
   - the mempool;
   - cached bodies;
   - a scan bounded to 256 blocks **from seal creation** (`:1225-1245`).
3. **draft.28 Wave 2 (`3fc3368`) removed** the draft.27 fail-closed (`bff3788:tools/nc_rpc_adapter.py:1222-1225`: `raise RuntimeError("SPENDER_SCAN_LIMIT_EXCEEDED …")` when `require_spender_tx`). It replaced it with a comment ("The consumer must still demand the spend body", `:1243-1245`) and a bare `absent_from_utxo = true`, leaving `node_reachable` true.
4. The consumer does **not** demand the body. `Tier1Verifier.evaluate_single_use_seal` (`tools/seallink_verifier.py:4094-4117`) maps "absent with unknown branch" (SPEC-02:315) to a **closing** `SEAL_SPENT` and records `closure(grant)`, which `verify_invocation` persists post-auth (`:21674-21681`).

**Preconditions.**
- The grantee's `T_use` confirms more than 256 blocks (~43 h) after the seal: routine for single-use grants issued in advance.
- The first copy of the genuine grantee-signed invocation that the executor processes carries no usable `use_txid`. This happens with a stripping/rewriting relay, or with any party holding a copy, or with an honest client relying on spec-sanctioned auto-derivation.
- No key, no mining and no executor access are needed.

**PoC** `pocs/S2_H06_use_txid_hint_closure.py`. Part A uses the real `ColdNamecoinObserver` over an injected nc28-shaped read-only node, plus the verifier. Part B uses the official fixture `d8-g7-05-foreign-0x11-does-not-close-single-use-grant` through `verify_invocation`.

| Case | Result |
| --- | --- |
| Gap 300, bogus or no hint | `absent_from_utxo`, healthy observation → `revoked/SEAL_SPENT` + 1 closure |
| Honest retry after that | `REFUSE/GRANT_CLOSED` forever (also after journal restart: `pocs/S5_H06_single_use_absence_closure.py`) |
| Control: honest hint | `ready_once` |
| Control: gap 200 with bogus hint | non-closing |
| Control: honest request alone | `ADMIT` |

**Minimal fix.**
- **Verifier:** an *unwitnessed* single-use spend (`absent_from_utxo`, or `spent_by_txid` without a body) must refuse **without** a durable closure (`SEAL_UNAVAILABLE`, or a non-closing `SEAL_SPENT`). Close only on a witnessed branch-1 spend, or a witnessed branch-0 spend lacking a valid `0x11`.
- **Adapter:** restore fail-closed for `require_spender_tx` outpoints, or scan single-use seals up to the grant's `not_after_height`.
- **Spec:** make the SPEC-02:315 "unknown branch" row non-closing for single-use seals.

### 5.4 S1-NEW-01 (Class I, **HIGH**): exponential SL-IDEN-003 dormant-pin subset enumeration, a remote CPU DoS (draft.28 regression)

**Root cause.** SPEC-03:43 bounds the dormant-pin check per key set `R`: "all subsets of size `2..|R|-1` when `|R| <= 8`, and all size-`2` and size-`(|R|-1)` subsets for all `|R| >= 9`, up to `ThresholdPolicy` max `32`". draft.27 implemented exactly that (`bff3788` `_dormant_pin_collides._check_group`).

draft.28 Wave 1 (`010b1ca`) replaced it with `itertools.combinations(encoded, size)` over the **union of all key sets** for **every** size `1..32`, with a SHA-256 per threshold (`tools/seallink_verifier.py:4355-4377`, "Never sample just the edge sizes"). The cost is about n·2ⁿ⁻¹ hashes. The large key set does not have to fit the 520-byte name value: it comes from the disclosed role policy (`manifest.role_policies` / `signatures.policy`, `ThresholdPolicy` ≤ 32 keys each), and several roles can be revealed at once, so the union is effectively unbounded.

Reachable from:
- `resolve_role_policy` (`:4968`): default `verify_statement` branch and every `verify_issuer_role_at_height`;
- `resolve_manifest` (`:5968`): auth-challenge/upgrade, owner commands, set entries, device statements, invocations, migration;
- name-value parsing (`:4431`).

**Preconditions.** Any name owner registers `link.grant = {"p": H(1-of-n)}` plus any second dormant pin, then presents one statement it signs itself (or a login/manifest) to a target verifier. The verdict is eventually `ADMIT`: the configuration is legal.

**PoC** `pocs/S1_NEW_01_dormant_pin_subset_explosion.py` (public `verify_statement` and `resolve_manifest`). Timings for `verify_statement`:

| Keys | Dormant pin | Time |
| --- | --- | --- |
| 12 | yes | 0.07 s |
| 15 | yes | 0.25 s |
| 17 | yes | 1.15 s |
| 19 | yes | **5.35 s** |
| 19 | no (control) | 0.005 s |

- That is about 2.16× per key, extrapolated to **~33 h at 32 keys**.
- `resolve_manifest` with 18 revealed keys takes 2.47 s, against 0.001 s without the pin.
- **Side effect (verdict divergence, also S1-H11(b)):** a 9-key set whose dormant pin equals H(2-of-3 subset) is refused `NAME_VALUE_INVALID`, which the normative bound does not require.

**Minimal fix.** Restore the normative per-set bounded enumeration (the draft.27 `_check_group` plus explicit BranchKeySpec sub-clauses), and add a timing/pinning vector at |R| = 9..32.

### 5.5 S4-H10 (Class II, **HIGH**): `prev_record_id` is undefined, and the corpus's own positive log can be convicted by anyone

**Root cause.**
- `spec/SPEC-05-contracts-and-credentials.md:218` requires `prev_record_id` iff `state_seq ≥ 2` but never defines its value.
- Only Mode 3(3c) (`:237`) implies it: "at `delta == 1`: … `rec_b.prev_record_id != content_addr(rec_a)`" ⇒ `LOG_COMPROMISED`.
- Sibling chains in the same spec use `object_id` (`prev_verdict_id == object_id(prev.payload)`, `:92`).
- `schemas/log.schema.json` gives the field no description.
- Normal item verification never checks the field. A non-conforming issuer is therefore invisible until someone submits a fraud proof, and the proof is then a permanent closure.
- **Pre-existing:** the same wording is in draft.27, so this is not a draft.28 regression.

**Evidence inside the normative corpus.** The d20-gk log fixture behind positive ADMIT vectors (the `d20-fix15 … catch-up` family) builds its reinstatement with `prev_record_id = object_id(rev1.payload)` (`tools/build_draft20_suite.py:1700`).

**PoC** `pocs/S4_H10_prev_record_id_convention.py`:
1. Re-derives the fixture's cp2 and rev1 bit-exactly.
2. Submits a public Mode 3 (`delta == 1`) proof: the reference convicts the d20-gk log and persists `LOG_COMPROMISED`.
3. The ticket the corpus otherwise admits is then refused `LOG_COMPROMISED`.
4. Control: the same log rebuilt with `content_addr` gives `CHAIN_FRAME_INVALID` and 0 closures.

**Minimal fix.**
- Define `prev_record_id := content_addr(previous record envelope)` normatively in SPEC-05:218 and in the schema description.
- Check it during item verification.
- Regenerate the d20-gk fixture.

### 5.6 PC-16 ≡ S3-H03 (Class II, **HIGH**: clean-room security divergence): unpinned majority-timing rule for Path-2 emancipation

**Root cause.**
- `spec/SPEC-04-origin-and-guardianship.md:179`: "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`".
- `:195` (D28-FORK-4): "BIP-113 `block_times[h_rec] >= T` (… a childhood `0x0c` confirmed before the trigger, even if it matures at or after the trigger, MUST NEVER auto-emancipate …)".
- The reference follows :195 (`tools/seallink_verifier.py:8692-8696`).
- **Introduced:** the `h_rec` sentence at :195 is new in draft.28 (D28-FORK-4); the `h_promo` sentence at :179 is unchanged from draft.27, so the contradiction is an incomplete draft.28 edit.

**Why HIGH.** The lead mutated a scratch copy of the reference so that only `post_trigger` uses `block_times[h_promo]` (falling back to `h_r` where the fixture lacks that height). Result: **0 of 849** origin-bearing security cases change verdict, and the full speclint canonical NDJSON stays **byte-identical** (`3a42474a…352e`).

A Go/Rust build following :179 therefore passes the dual-impl gate while granting adult autonomy to a childhood recovery target. That target is typically custodian-controlled, and :195 explicitly says it MUST NEVER auto-emancipate. A strictly literal mutation without the fallback flips 8 vectors only because the fixtures omit `block_times[h_promo]`, which is data availability, not semantic pinning.

**PoC** `pocs/PC_16_majority_timing.py`:
- MTP(`h_rec`) = T − 1 makes the §4 predicate true and the §5.1 predicate false; the reference gives `GUARDIAN_TRANSFER_PENDING`.
- Control: MTP(`h_rec`) = T gives `ADMIT_AUTONOMOUS` (`emancipated_by_majority`).

**Minimal fix.** Correct SPEC-04:179 to the `h_rec` rule, and add a vector at `MTP(h_rec) < T ≤ MTP(h_promo)` expecting `GUARDIAN_TRANSFER_PENDING`.

## 6. MEDIUM findings

Each card gives the class, the root cause with anchors, the preconditions, the PoC result (`pocs/<file>`; every PoC has a paired control) and the minimal fix.

### Class I (spec + reference / tooling bugs)

**M-01: S1-H08 (I): device-statement rollback after any devices-set republication (draft.28 `010b1ca`).**
- **Root cause.** SPEC-03:102: "A newer authenticated set starts a fresh device watermark". `_statement_advance` implements it with `if epoch > prior_epoch: device = None` (`tools/seallink_verifier.py:1104-1105`). Nothing inside a statement binds it to a set epoch.
- **Preconditions.**
  - The owner republishes `sets.devices` (e.g. enrolls a phone) while the old signer stays enrolled.
  - A superseded device statement is still inside its `[not_before, not_after)` window.
  - Any relay can replay it to the owner's own host.
- **PoC** `S1_H08_device_watermark_reset.py`.
  - Defect: once set 2 is published, replaying seq 5 under set 2 is `ADMIT` and the head regresses 7 → 5.
  - Control: seq 7 is admitted, then replaying seq 5 under set 1 gives `MANIFEST_ROLLBACK`.
- **Fix.** On a new epoch keep a floor (`incoming.not_before > prior_device.not_before`), or sign the devices-set seq into device statements. Reduce SPEC-06:218 to a cross-reference (see PC-04).

**M-02: S3-H05 (I, +II): the `B_2` invariant ignores pre-offer reserved frames and all malformed frames, so a mode-`none` origin is lost forever.**
- **Root cause.** The SPEC-04:250 window `[h_offer, H]` covers reserved `0x15..0x1f` frames only. Malformed frames on `b2_reg` are never checked (`tools/seallink_verifier.py:7307-7375`, `:9600-9602`, `:9780-9784`). Live admission then refuses (`:9900-9904`).
- **Preconditions.** Any owner-authored reserved or malformed frame on the `B_2` name before or inside the window. This can be planted by a previous owner/seller of the name.
- **PoC** `S3_H05_b2_frame_window_self_burn.py`.
  - Defect: a pre-offer `0x15` gives promote, then `ORIGIN_STATUS_INCOMPLETE`. Malformed frames give promote, then `CHAIN_FRAME_INVALID`.
  - Control: a `0x15` at `h_offer` gives `aborted_b2_invalid`.
- **Fix.** Abort on any owner-authored malformed or reserved frame on `b2_reg` at any height ≤ H.

**M-03: S4-H24 (I): quadratic CPU cost in `verify_log_fraud` authorship evaluation.**
- **Root cause.** `_check_log_authorship` re-resolves the name and re-verifies per update height in the window (`tools/seallink_verifier.py:14782-14828`), with no segment budget. SPEC-05:238 requires every policy segment to be tested.
- **Preconditions.** The attacker owns an issuer name, performs one `NAME_UPDATE` per block (rate-limited by blocks), runs its own log, then submits fraud proofs.
- **PoC** `S4_H24_authorship_interval_quadratic_dos.py`.
  - Defect: 30 / 60 / 120 in-window updates take 1.15 / 4.26 / 15.8 s (exponent ≈ 1.9; about 82 CPU-h per proof at 16,384).
  - Control: a lawful `rec_b` takes 0.38 s.
- **Fix.** Resolve the history once, verify each distinct policy once, evaluate the cutoff arithmetically, and add a segment budget.

**M-04: S6-H01 (I, conditional): release/deploy protections live in workflow YAML taken from the pushed tag.**
- **Root cause.**
  - `.github/workflows/release.yml:3-6` runs on `push: tags: v*`, so GitHub executes the tag commit's own `release.yml`.
  - Trusted-main pinning, `git tag -v`, the ancestry check and the gate are all steps inside that same file (`:24-160`).
  - `publish` (`:350-358`, `contents: write`, no environment) and `deploy_site` (`:429-439`, `uses: ./…`, `secrets: inherit`) are also defined by the tag.
  - Only the final Cloudflare job is bound to `environment: production` (`deploy-site.yml:244-264`).
- **Preconditions.** Permission to push a `v*` tag (repo write). Repository rulesets and environment reviewers are not visible from the tree. This is MEDIUM; it becomes HIGH if neither a tag ruleset nor production reviewers exist.
- **PoC** `S6H01_release_gate_defined_by_tag_resident_yaml.py` (static workflow model).
  - Defect: removing the gate steps leaves publish/deploy unchanged.
  - Control: `workflow_run` / SHA-pinned reusable workflows are classified as anchored.
- **Fix.** Drive publish/deploy from `workflow_run` or a SHA-pinned reusable workflow on `main`. Add a `v*` tag ruleset and production reviewers. Restrict `workflow_dispatch`.

**M-05: S6-NEW-3 (I): the site archive deploys signed RC/final tags that never passed `verify_rc1_gate`.**
- **Root cause.** `tools/build_site.py:706-777` archives every `v*` tag signed by `ALLOWED_SIGNERS` without requiring gate passage for non-draft tags. `deploy-site.yml` always runs `--archive-tags auto`.
- **Preconditions.** A maintainer-signed RC/final tag whose release run failed or never ran (e.g. an abandoned RC), followed by any later deploy.
- **PoC** `NEW3_archive_republishes_ungated_rc_final_tags.py`.
  - Defect: the gate refuses the RC tree (0/11 maturity), yet a later draft deploy publishes its schemas under `/releases/v1.0.0-rc1/`.
  - Controls: a non-`ALLOWED_SIGNERS` signature is not archived; the signed draft is archived.
- **Fix.** Apply the gate to non-draft archive tags, or archive only tags on a signed list of published releases.

### Class II (normative / clean-room divergences; the reference defends or picks one reading)

**M-06: S1-NEW-02: own-host statements verify for any issuer when `trust_root_pin` / `expected_policy` are omitted.**
- **Anchors.** SPEC-03:107/212 bind own-host statements to the pinned trust root / old `pinned_grant_policy`. RUNNERS:227 makes the pin mandatory only with `device_proof`. The reference checks the pin only if supplied (`tools/seallink_verifier.py:18922-18951`) and otherwise authenticates against the statement issuer's own `link.grant` (`:19246-19306`). Vector `d23-fix14-m23-root-rotate-link-grant-admit` uses exactly that call shape.
- **PoC** `S1_NEW_02_own_host_statement_unbound_issuer.py`.
  - Defect: unrelated `id/mallory` root-rotate and config-section for `id/station-a` give `ADMIT`.
  - Control: with `trust_root_pin` → `NAME_OWNER_MISMATCH`; with `expected_policy` → `WIRE_SIGNATURE`.
- **Fix.** Make `trust_root_pin` mandatory for config-section/root-rotate/root-cancel and the pinned policy mandatory for root-rotate/root-cancel; update the vector. Integrations copying the vector's call shape are at HIGH risk.

**M-07: S1-H01: a role statement or manifest at `seq = 2⁵³−1` freezes its scope forever, surviving `link.grant` rotation.**
- **Anchors.** SPEC-03:93/102/152: heads are monotonic per (name, registration, scope, class) with no policy epoch (`tools/seallink_verifier.py:1091-1122`, `:5995-5997`).
- **PoC** `S1_H01_seq_max_freeze.py`.
  - Defect: a stolen K1 signs at MAX (`ADMIT`). After rotation to K2, K2 at seq 1 or MAX gives `MANIFEST_ROLLBACK`; seq 2⁵³ gives `WIRE_NUMBER`.
  - Control: a fresh journal admits.
- **Fix.** Scope role heads to the signing-policy epoch, or discard heads authored by a policy later retired by rotation/`0x0b`.

**M-08: PC-04: statement-head rule, SPEC-03:102 (per-set fresh device watermark + role supersession) vs SPEC-06:218 (`device ≥ max(prev_device, prev_role)`).**
- **PoC** `PC_04_statement_head_spec03_vs_spec06.py`.
  - Defect: SPEC-06's rule flips 4 pinned vectors (`d28-head-newer-set`, `d28-head-owner-equal-time`, `d28-head-earlier-set`, `d28-statement-device-new-set`).
  - Control: 3 vectors agree under both rules.
- **Fix.** Make SPEC-06:218 a pure cross-reference, after fixing M-01.

**M-09: PC-15 (≡ S3-H07): the guardian schema forbids the multisig disposer that SPEC-04 and OQ-007 require, so no slot can ever activate under an m-of-n disposer.**
- **Anchors.** `schemas/guardian.schema.json:133,179` require `active_policy.keys.{a,b}` to be `CompressedPubkey66`. SPEC-04:73/96 (and OQ-007) allow an m-of-n `disposer_pk` inside `either_of_2(guardian_seal_pk, disposer_pk)`.
- **PoC** `PC_15_multisig_disposer_guardian_schema.py`.
  - Defect: the prose-conformant record gives `WIRE_MEMBER`; the schema-valid record leaves the slot `contested_burned`.
  - Control: a single-key disposer gives `active`.
- **Fix.** Allow a `BranchKeySpec` on the disposer side, or forbid m-of-n disposers normatively.

**M-10: PC-17 (≡ S3-H04): `0x10` veto by the matured `b2_reg` owner during `awaiting_activation`: "strictly denied" (SPEC-04:259) vs "permitted" (:264/:256/:219/:229).**
- **Reference.** Honours the veto (`tools/seallink_verifier.py:9148-9187`, `:9686-9696`). Not pinned: forcing the literal :259 reading changed 0 of 258 corpus cases.
- **Risk under the literal reading.** The recovery pair gets an un-vetoable `0x0c` window between maturity and Step 3.
- **PoC** `PC_17_b2_veto_awaiting_activation.py`.
- **Fix.** Reword :259 to cover only `0x10(cand_id)`, and pin the case.

**M-11: S3-H06: `retain_active` eligibility depends on what each observer saw in its own mempool.**
- **Anchors.** SPEC-04:132 vs :159; SL-ARCH-003. The reference follows :159 (`tools/seallink_verifier.py:10466-10486`, `:10673-10722`).
- **Effect.** Two verifiers on the same confirmed chain end permanently with `contested_burned` vs `vacant`.
- **PoC** `S3_H06_retain_active_observer_split.py`.
  - Defect: V1 → `contested_burned`, V2 → `vacant`.
  - Control: a halt confirmed ≤ `eff_h` gives `contested_burned` on both.
- **Fix.** Adopt :132: burn only when no confirmed clean spend exists.

**M-12: S3-H08: a consented `0x13` confirmed while a `0x0c` is pending is silently dropped** (no event, no cap charge, never revisited).
- **Anchors.** No normative rule exists (SPEC-04:243-249/260/265). Reference: `tools/seallink_verifier.py:9367-9373`, `:9759-9768`.
- **PoC** `S3_H08_rebind_during_pending_recovery.py`.
  - Defect: the `0x13` is dropped whether the recovery aborts or promotes.
  - Control: the same `0x13` after the window supersedes `B_1`.
- **Fix.** Specify the behaviour normatively and pin it.

**M-13: S3-H09: a caller-supplied `(anchor_height, anchor_time)` / `(at_height, at_time)` is trusted when no `contract_anchor_txid` is supplied.**
- **Anchors.** SPEC-05:45/58, SPEC-04:180. Reference: `tools/seallink_verifier.py:11249-11303`, `:7580-7589`, `:10881-10889`.
- **Effect.** It can erase a durable guardian halt (`GUARDIAN_INACTIVE` → `ADMIT`) and move majority either way. Vector `d26m-s5-wa-hist-before-exp-admit` *requires* this trust.
- **PoC** `S3_H09_unverified_anchor_pair.py`.
  - Defect: as above.
  - Control: on the txid path, a mismatching time gives `CHAIN_FRAME_INVALID`.
- **Fix.** Require `anchor_time == block_times[anchor_height]` and bind the height to a presented confirmed anchor; update the vectors.

**M-14: S3-H12: registrar-funded `link.origin` on `b2_reg`.** The literal SPEC-04:240/250 aborts the rebind; SPEC-04:64 / SPEC-02:156 inertness promotes it (the reference does this, at `tools/seallink_verifier.py:7350-7363`).
- **Effect.** Not pinned (0 of 258 changed), so implementations split on the active binding.
- **PoC** `S3_H12_registrar_origin_on_b2.py`.
- **Fix.** Reword :240/:250 to "owner-authored".

**M-15: S4-H05: a `0x0b(log_seal)` freeze erases revocations recorded at or after `h_c`, and the mandated re-revocation is impossible.**
- **Anchors.** SPEC-05:114/117(a) freeze every descendant at ≥ `h_c`. Items are bound to their lineage (:129/:179). SPEC-05:160 "Operators MUST re-revoke on a successor epoch" is therefore unsatisfiable.
- **PoC** `S4_H05_freeze_erases_revocations.py`.
  - Defect: a post-`h_c` revocation of `act:X` vanishes when the frozen cp3 is admitted.
  - Controls: unfrozen → revoked; successor epoch → `CRED_ISSUER_CLOSED`.
- **Fix.** Define a post-freeze re-revocation channel, or drop the MUST and document the rollback.

**M-16: S4-H13: freeze ratchet over a persisted *terminal* head.** SPEC-05:160 ("may ratchet a nonterminal head … cannot resolve a contradiction about termination") vs :117(c)/:214 ("MUST ratchet").
- **Reference.** Ratchets regardless (`tools/seallink_verifier.py:14226-14251`). Not pinned.
- **PoC** `S4_H13_freeze_ratchet_terminal_head.py`.
- **Fix.** Reword :160 and add a vector.

**M-17: S4-H17: "A handover successor at sequence 1 cannot add a batch"** (SPEC-05:239, added in `e13331a`) is enforced nowhere and is contradicted by more than 30 ADMIT vectors (e.g. `d26-fix05-pre-tea-nonroot-seq1-valid-admit`).
- **PoC** `S4_H17_handover_seq1_batch.py`.
  - Defect: a raw Mode 4 proof against an L2 seq 1 with a batch gives `CHAIN_FRAME_INVALID`, but a literal reading must convict.
  - Control: a changed `denials_root` convicts.
- **Fix.** Restate the rule as "no `0x02`/`0x03` state records, `denials_root` = predecessor terminal".

**M-18: PC-06 (≡ S2-H09 ≡ S6-H09): state-carrying seals spent beyond the 256-block scan window.** CONFORMANCE.md:53 says `CHAIN_UNHEALTHY`. SPEC-02:68/305, SPEC-04:130/148, the adapter (`tools/nc_rpc_adapter.py:2301-2324`) and the verifier emit per-outpoint absence: `halted` + durable closure, or `ORIGIN_STATUS_INCOMPLETE`.
- **Introduced.** By the same `3fc3368` that edited SPEC-02 but not CONFORMANCE.md.
- **PoCs** `PC_06_state_carrying_scan_window.py`, `S6H09_state_seal_scan_window_contradiction.py`.
- **Fix.** Align CONFORMANCE.md:53.

**M-19: PC-19 (≡ S2-H10): the Tier-2 post-registration bridge is unusable.** PROFILE-artifact:59/61 bridge semantics vs :68 immediate-successor cursor rule.
- **PoC** `PC_19_tier2_post_registration_bridge_unusable.py` (real trace-07 AuxPoW data).
  - Defect: page 3 seeded at the bridge checkpoint gives `TICKET_PROOF_INVALID`.
  - Control: the same update with re-sent headers gives `ADMIT`.
- **Effect.** Liveness only (Tier-1 fallback exists).
- **Fix.** Carry a verifier-computed bridge anchor in the cursor, or delete bridge mode 2.

**M-20: PC-07: truncation waiver.** SPEC-04:211 (`first_error_height > h_promo` suffices) vs SPEC-02:150/158 (a custody break is required). The origin automaton follows SPEC-04 (`_binding_history_ok_until`, `tools/seallink_verifier.py:7292-7305`); `resolve_name` follows SPEC-02 (`:4555-4578`).
- **Effect.** For the same truncated lineage at the same height, the origin promotes while `resolve_name` refuses.
- **PoC** `PC_07_truncation_waiver_split.py`.
- **Fix.** State one rule.

## 7. LOW findings

All PoCs are in `pocs/`, and each has a paired control. `sv` = `tools/seallink_verifier.py`, `ref` = `tools/seallink_ref.py`.

### Class I (7)

| ID | Finding | Root cause / anchors | PoC | Minimal fix |
| --- | --- | --- | --- | --- |
| S3-H01 | A custodian copying the Path-2 target's script onto `B_1` inside `[h_rec, h_promo)` gives `GUARDIAN_TRANSFER_PENDING`. Bounded: a second recovery to a fresh key emancipates. | SPEC-04:195 rule (1); `sv:8697-8702`, `:7120-7129` | `S3_H01_custodian_script_copy_blocks_path2.py` | Ignore h20 matches on scripts that guardian bindings merely *received* after `h_rec`, or document. |
| S3-H15 | 16 recovery intercepts that the subject *vetoed* still exhaust the 16-proposal rebind budget, so voluntary rebind of `B_k` is permanently inert. | SPEC-04:244/264; `sv:9698-9713` | `S3_H15_intercepts_exhaust_rebind_budget.py` | Don't charge vetoed intercepts. |
| S5-H13 | A 64-line reservation fits under 65,536 B (65,056 B) but its settlement cannot (66,064 B), so the executed effect stays `UNCERTAIN` forever. Self-inflicted by the issuer. | SPEC-06:210 (65,536 B); `sv:20481-20512` | `S5_H13_unsettleable_reservation.py` | Check the worst-case settlement/receipt size at Phase 1. |
| S6-H14 (corrects S5-H20) | `verify_cert_entry_proof` runs `verify_set_entry(..., _persist_closures=True)` *before* `verify_statement`. A replayed genuine (statement, cert proof) pair with a forged `device_proof` forces a durable, truthful closure plus a witness advance. The other 17 enumerated entrypoints and 8 extra writers were clean. | SPEC-06:210 (zero pre-auth mutation); `sv:18745-18779`, `:2536-2546` | `S6H14_cert_entry_proof_preauth_closure.py` | Pass `_persist_closures=False` at `sv:18759` (flush only after statement authentication). |
| S1-H15 | The opaque-locator private-host filter splits on a raw `/` before percent-decoding: `custom:169.254.169.254%2flatest` and `custom:localhost%2f` are admitted (literal-`/` forms are refused). The scheme denylist also admits OS URI handlers (`ms-msdt:`, `search-ms:`, `ms-officecmd:`, `jar:`) in card links. Also Class II: no host-extraction rule for opaque URIs. | SPEC-01:203/241; `ref:6009-6029`; `registry/locator-schemes.json` | `S1_H15_opaque_locator_private_host.py` | Reject encoded delimiters in opaque parts; specify opaque host extraction; allowlist link schemes. |
| L-11 (incl. S6-NEW-2) | Unhandled `TypeError` / `ValueError` / `AttributeError` instead of refusals on wrong JSON types in untrusted inputs: `bundle`, `bundle.grants`, `bundle.contract_assents`, `bundle.member_proofs`, `bundle.notary_anchor_txid`, presented manifests (auth-challenge, owner-command, statement, bearer, migration), and a non-dict `rebracket_tip` in `check_chain_observation`. Zero journal writes. The wire pipeline never raised in about 1.53 M fuzz executions. | `sv:20011-20014`, `:11495`, `:21582`, `:2768`, `:5936`, `:6650`, `:19122`, `:19214`, `:22121`, `:3633` | `L_11_unhandled_exceptions.py`, `L_11_untrusted_bundle_type_exceptions.py`, `NEW2_check_chain_observation_rebracket_crash.py` | Validate container shapes up front (`WIRE_MEMBER`) plus a catch-all mapping to a fixed refusal with zero writes. |
| S6-NEW-1 | Archived GitHub Release assets are republished verbatim on the site, checked only against their own `.sha256` sidecar and never bound to the signed tag (needs `contents:write`; immutable releases unknown). | `deploy-site.yml:204-219`; `tools/build_site.py:839-860` | `NEW1_archived_release_assets_not_bound_to_signed_tag.py` | Re-render from the verified tag, or hash-check assets against data in the signed tree. |

### Class II (46)

| ID | Divergence (reference behaviour → literal normative reading) | PoC | Fix |
| --- | --- | --- | --- |
| PC-01 | Contracts with `moderation`/`arbiter_signing_policy` must have `window.not_before_height ≥ 1` "at Step 8" (SPEC-05:71, D28-FORK-1). The schema and the SPEC-01 Step-8 list don't say so; the reference enforces it in a private hook (`sv:3197-3198`). | `PC_01_contract_formation_height.py` | Add an `if/then` to `contract.schema.json` and list it in SPEC-01 §7 Step 8. |
| PC-02 (≡ S5-H05 text) | RUNNERS:277 still accepts "confirmed `absent_from_utxo`" for migration activation. SPEC-07:40, the vectors and the reference refuse bare absence. | `PC_02_migration_absent_utxo.py` | Edit RUNNERS:277. |
| PC-03 (≡ S1-H20, C-1/C-3) | FIDO2 localhost. SPEC-01:93/SPEC-03:190/RUNNERS:85 gate only `http://localhost`. SPEC-01:203 (new) gates HTTPS too and bans `*.localhost`, which `RpIdStr` accepts. The reference follows :203 with `WIRE_SIGNATURE`. | `PC_03_fido2_localhost.py` | Unify the rules; add `*.localhost` rejection to `RpIdStr`; name the code. |
| PC-05 (≡ S4-H23, S4-C4) | The "8-code Mode-4 conclusive allowlist" (SPEC-05:248, RUNNERS:256) is the stale draft.27 count; the Mode-4 set is 6. | `PC_05_mode4_conclusive_allowlist.py` | List the 6 codes explicitly. |
| PC-08 | `history_truncated` is mandatory in prose (SPEC-02:56/69) but optional in the schema. The adapter omits it unless true; the verifier defaults it to `false`. A literal verifier would refuse all reference-adapter output (all 32 `name_resolve` ADMIT vectors omit it). | `PC_08_history_truncated_default.py` | Make it required, or document "omitted ⇒ false". |
| PC-09 (≡ L-05, S6-H10) | The gate accepts `chain-tested` (CONFORMANCE.md:76) although :70 says `11/11 dual-impl`; the manifest has no `chain-tested` evidence field. | `PC_09_maturity_chain_tested_accepted.py` | Choose one rule. |
| PC-10 (≡ S6-H12 schema, L-06 schema) | `SemverTagStr` and runner-contract `version` accept `rc01`, `rc0`, `rc.0`, `-rc9-draft.1`, `-draft.1.rc2`; the gate (correctly) refuses them. | `PC_10_rc_tag_grammar_schema_vs_gate.py` | Tighten the schema regexes to the gate's grammar. |
| PC-11 (≡ S4-H14, S4-C1) | Pre-TEA `predecessor_chain` suffix: SPEC-05:162/170 split and use it, :172 fails closed on trailing entries. The reference and vectors split (`_split_predecessor_chain_at_tea`). | `PC_11_pre_tea_suffix.py` | Amend :172. |
| PC-12 (≡ S2-H20) | RUNNERS:347 says "`outputs` … replaced wholesale"; `outputs` is a map, and the reference merges it recursively (RFC 7396). | `PC_12_chain_patch_outputs_map.py` | "Arrays replaced; objects (incl. `outputs`) merge." |
| PC-13 (≡ S2-H19) | PROFILE-artifact:53 says `entries_seen ≥ 1`; :68 and the schema allow 0 for a historical cursor. | `PC_13_tier2_entries_seen_zero_historical_cursor.py` | Amend :53. |
| PC-14 (≡ S4-C8) | RUNNERS:190 (and `sv:15175`) cite `SPEC-05:189` for same-seq equivocation, but the rule is at :204. | `PC_14_stale_line_reference.py` | Use section anchors, not line numbers. |
| PC-18 (≡ S3-H23) | A shared disposer/arbiter x-coordinate gives `CHAIN_SCRIPT_UNSUPPORTED` (Step 9b.6), not the promised `ORIGIN_UNVERIFIED` (Step 10). Unpinned. | `PC_18_disposer_arbiter_overlap_code.py` | Order Step 10 first for origin/roster objects, or amend. |
| PC-20 (≡ S6-H21(f)) | The RUNNERS §7.3 sample row order contradicts the §7.2 sort and real output. | `PC_20_runners_sample_order.py` | Swap the two sample rows. |
| S1-H09 | The recovery epoch cutoff (SPEC-06:224) covers invocations/sessions/owner-commands only, so superseded pre-loss statements are re-admitted after `prior_store_lost` and root-cancel markers are lost. | `S1_H09_recovery_statement_rollback.py` | Extend the cutoff to statements. |
| S1-H10 | A contract with no machine clauses leaves its bound grant unconstrained (pinned ADMIT) vs SPEC-05:36(a), which requires every capability to narrow a clause. | `S1_H10_contract_without_machine_clauses.py` | State "no clauses ⇒ no ceiling" or refuse. |
| S1-H12 | A local action profile whose `arg_types` disagree with `args_schema` lets a child `eq` "narrow" a parent `prefix` and widen authority. | `S1_H12_local_profile_type_widening.py` | Derive types from `args_schema`, or reject inconsistent profiles. |
| S1-H13 | `not_in`/`suffix` deny-lists are bypassed by aliases (`inbox` vs `INBOX`, `CEO@`, `ceo+x@`, `evilcorp.example`). | `S1_H13_not_in_alias_bypass.py` | Allow-lists only for such args, or canonicalize; label-boundary DNS `suffix`. |
| S1-H23 | Untyped `ClauseObject` refusal codes: SL-WIRE-005/RUNNERS:210 vs SPEC-01:201 (`WIRE_STRING` vs `WIRE_MEMBER`; a typed object under `allow_untyped` is admitted). | `S1_H23_untyped_clause_refusal_codes.py` | Amend and pin. |
| S2-H02(iii) | A bare `opreturn_hex` is honoured with an implicit `value_sat = 0` even when authoritative `outputs{}` has no OP_RETURN (`sv:3523-3525`); RUNNERS:137 and the schema say negative fixtures only. Not reachable via the reference adapter. | `S2_H02_bare_opreturn_hex_default.py` | Never create a frame from bare `opreturn_hex`. |
| S2-H15 | The SLNK detection predicate is unspecified; `ref:3071-3085` matches neither literal reading. Vector `d25-fix12-b03-…-0x15-admit` encodes a non-SLNK script, so the post-`at_height` `0x15` skip (`sv:17677-17681`) is never positively tested. | `S2_H15_slnk_predicate_ambiguity.py` | Define the predicate; re-encode the vector. |
| S2-MINOR | `NAME_HISTORY_UNAVAILABLE` is registered `retryable:true` but the over-cap refusal is permanent (SPEC-02:38). | `S2_MINOR_name_history_retryable.py` | Split the code, or annotate. |
| S3-H21 | The `observed_height` of a *confirmed* halt's closure is unspecified (the reference uses the observer tip), so historical verdicts after a reorg depend on the convention. | `S3_H21_confirmed_halt_observed_height.py` | Specify confirmation height. |
| S3-NEW-01 | A vacant or initial-vacant slot UTXO reported `absent_from_utxo` becomes `contested_burned` (origin `ADMIT_WARD`); the same spend reported via an unmaterialized `spent_by_txid` gives `ORIGIN_STATUS_INCOMPLETE`. SPEC-04:130 says such slots are "never silenced as `contested_burned`" (`sv:10148-10156`). | `S3_NEW_01_vacant_absent_from_utxo_burns_slot.py` | Map absence to INCOMPLETE. |
| S4-H16 + N1 | Gossip veto clearing compares `state_seq` across unrelated lineages (PROFILE-artifact:30; `sv:17162-17167`). Vector `d28-newer-reinstatement-across-epochs` is vacuous: its gossip never authenticates. | `S4_H16_gossip_cross_lineage_seq.py` | Require same-lineage; fix the vector. |
| S4-H20 | `h_formation` depends on whether the presenter supplies `contract_anchor_txid` (SPEC-05:71-73), so the same verdict is `ADMIT` or `WIRE_SIGNATURE`. | `S4_H20_formation_evidence_presenter_choice.py` | Make formation evidence deterministic. |
| S4-C3 | Four act-kind `target_sha256` bindings and unique `claim_id` exist only in SPEC-05 (not in the schema / SPEC-01 Step-8 list); the reference enforces them. | `S4_C3_step8_notary_bindings.py` | Add them to SPEC-01 §7 Step 8. |
| S4-C5 (≡ S4-H22) | SPEC-01:252 calls provisional gossip "embedded" in tickets; the closed ticket schema cannot carry it; the reference ignores bad gossip. | `S4_C5_S4_H22_provisional_gossip_embedding.py` | Amend SPEC-01:252. |
| S4-C6 | `0x07` party-authored input requires reusing the `grant` key on-chain, which `registry/key-roles.json` forbids (`chain_transactions`); the vectors do it anyway. | `S4_C6_contract_anchor_key_roles.py` | Add an allowed operation or a dedicated key role. |
| S4-C9 | A schema-valid `LogHeadSeed` without `denials_root` crashes the reference harness (`KeyError`, `sv:12789`). | `S4_C9_logheadseed_schema_crash.py` | Require the field in `LogHeadSeed`. |
| S4-C10 | SPEC-05:124's anchor-height rule names no refusal code; vectors pin `CRED_ANCHOR_MISSING`. | `S4_C10_anchor_before_activation_code.py` | Name the code. |
| S5-C3 | `runner-contract` `JournalEntryShorthand` uses free strings where the canonical `JournalEntry` has enums, so a seed passes the contract and replays as `JOURNAL_LOST`. | `S5_C3_journal_shorthand_schema_looser.py` | Reference the canonical enums. |
| S5-H09 + S5-H11(i/ii) + L-02 | Journal effects are tied to the refusal code in SL-ARCH-002 and the registry `creates_closure` flag, but SPEC-06 scopes them to authentication: a closing `SEAL_SPENT` is returned with zero writes on forged requests, `SESSION_INVALID` (non-closing) writes a closure, and an unauthenticated mempool observation is not persisted. | `S5_H09_…`, `S5_H11_closing_code_without_closure.py`, `L_02_unauth_observed_revocation_resurrects.py` | State that effects follow cause plus authentication; update SPEC-00:50/133, SPEC-02:305/322 and the registry text. |
| S5-H11(iii) | A forged grant citing a `0x0b`-compromised policy gets `WIRE_SIGNATURE`; literal SPEC-06:160 Step-7c order gives `CRED_ISSUER_CLOSED`. Unpinned. | `S5_H11iii_forged_grant_0x0b_refusal_code.py` | Specify the authenticated-only order; add a vector. |
| S5-H12(.4) | `admit_and_reserve` runs depth-1 R8.5 *before* the required-quota presence check (`sv:20317-20364`), contrary to SPEC-06:69/175 (`GRANT_CHILD_WIDER` vs `QUOTA_EXCEEDED`). | `S5_H12_depth1_r85_before_required_quota.py` | Reorder or amend; pin. |
| S5-H19a | Federation "one dedicated capability" is ambiguous; the reference requires exactly one. | `S5_H19a_phase2_capability_cardinality.py` | Say "exactly one". |
| S5-H19b | Federation metering sort collation is unspecified; non-BMP resources change journal heads (`0874ac1c…` vs `c558c461…`). | `S5_H19b_federation_sort_collation.py` | Specify UTF-8 byte order. |
| S5-H19f | Federation metering batches 64 lines regardless of size, so a wire-valid 62,963 B grant is refused `WIRE_SIZE` (`sv:24369`) despite SPEC-07:79. | `S5_H19f_federation_batch_byte_cap.py` | Size-aware batching. |
| S5-NEW-01 | `multi_step_journal` step kinds `recovery`, `session_open`, `bearer_session` are promised by RUNNERS:270 and the schema enum but unimplemented by the reference runner (`build_security_suite.py:1558`). | `S5_NEW_01_msj_unimplemented_step_kinds.py` | Implement or drop. |
| S6-H05 | The signed attestation binds tag + digests but not the RC commit/tree, and RC tags are fetched `--force`; a re-pointed RC with changed tools/floor still qualifies and promotes. | `S6H05_rc_tree_not_bound_by_attestation.py` | Sign the RC commit / whole-tree digest; forbid tag moves. |
| S6-H06 | No principal↔language binding: two Go principals, or swapped principals, pass. | `S6H06_no_principal_language_binding.py` | Per-language namespace / principal rule. |
| S6-H17 | `GitCommitSha40` admits uniform values (`f`×40) that CONFORMANCE.md:74 forbids (the gate refuses). | `S6H17_repo_commit_uniform_schema_gap.py` | Add a `not` pattern. |
| S6-H18 | The `run_traces_regtest --self-check` provenance set misses registries loaded at run time (`actions.json` etc.). | `S6H18_trace_provenance_registry_coverage.py` | Cover every file the traces load. |
| S6-H22 | Same ChainView: the vectors expect `CHAIN_UNHEALTHY`, SPEC-02:64/66 and the reference runtime give `CHAIN_CLOCK_ERROR` / `CHAIN_OBSERVATION_VOID`. | `S6H22_chainview_refusal_precedence.py` | One precedence rule. |
| S6-H23 | An omitted `journal_cas_fence.external_witness` (implicit replica-B takeover, RUNNERS:273) vs the §2.0 default written out explicitly: `JOURNAL_FENCED` vs `ADMIT`. | `S6H23_journal_cas_fence_default_witness.py` | Reconcile. |
| S6-H24 (C4–C6) | RUNNERS prose vs `runner-contract.schema.json`: null handling, a Matrix `notary_act.require_custody_chain`, and fields missing from the "verbatim" lists. | `S6H24_runners_prose_vs_runner_contract_schema.py` | Reconcile. |
| L-12 (≡ S6-H08 part 1) | The canonical NDJSON digest is a pure function of the vectors (the PoC rebuilds `3a42474a…352e` from vectors alone in about 3 s), so "byte-identical NDJSON" proves a *signed claim* of 100% pass, not independent execution. | `L12_ndjson_derivable_from_vectors.py` | State normatively, or emit computed values in rows. |

## 8. Class III: verified secure (no exploit found)

Each Phase-1 hypothesis below was attacked in Phase 2 and refuted. The defending code is cited so nothing stays ambiguous. `sv` = `tools/seallink_verifier.py`, `ref` = `tools/seallink_ref.py`, `nra` = `tools/nc_rpc_adapter.py`, `gate` = `tools/verify_rc1_gate.py`.

### S1: wire, crypto, constraints, identity

| ID | Verified defence |
| --- | --- |
| S1-H02 | Cross-role statement signing is refused (`WIRE_SIGNATURE`) for all four probes: receipt-key-signed transport-binding/profile-section/identity-link/root-rotate, `link.grant`-signed migration-accept, cross-role log reinstatement. `sv:19211-19306`, `:18942-18949`, `:13348-13393` |
| S1-H03 | The set-entry proof recomputes the leaf from the entry, requires `proof.root == head.merkle_root` (head pinned by `content_addr` + seq), exact depth, and entry type. `sv:5631-5667`. Forged-entry/honest-path, self-consistent attacker tree and wrong-depth attempts all give `MANIFEST_MISMATCH`/`WIRE_MEMBER`/`WIRE_TYPE`. |
| S1-H04 | Ed25519 ±A and A+T8, and P-256 02X/03X, are rejected in all policies, including nested and unused ones: `ref:968-1012`, `:1985-1988`, `sv:745-757`. A 2-of-2 over [A, −A] signed with one secret → `WIRE_SIGNATURE`. |
| S1-H05 | Embedded ticket/export-bundle envelopes are bound to the role at anchor height by the domain verifiers (`sv:16730-16767`, `:16486`, `:5443-5453`, `:23848-23941`). An attacker-signed release inside a ticket → `TICKET_PROOF_INVALID`. |
| S1-H06 | SSHSIG namespace binding is correct (`ref:1302-1325`). The agent-forwarding raw-sign oracle is a custody concern that no verifier can detect. |
| S1-H07 | Mode 2b uses `content_addr` consistently with 3b (`sv:15370-15372`). Conviction requires the log itself to publish two content-distinct records at one `state_seq`. |
| S1-H11(a,c) | Transport-binding keys are outside SL-IDEN-003 by spec, and foreign policies are never injected into a victim's disjointness set (`sv:4939`, `:5567-5601`). (b) is folded into S1-NEW-01. |
| S1-H14 | Adopting the older manifest after a reorg is spec-mandated, `removed_sets` is enforced, and entry seals are the hard revocation (`sv:5979-6002`). |
| S1-H16 | There is no fetcher in the reference. Single-decode path checks match the spec (`ref:5566-5577`). Fetches are HTTPS-only. |
| S1-H17 | Only owner-authored history values are checked; inert updates are ignored (`sv:4621-4655`). |
| S1-H18 | All listed `subject_scope_key` canonicalizations are implemented (`sv:504-583`). |
| S1-H19 | `snapshot_id` is provider-local and has no reference logic. A profile-level note is recommended. |
| S1-H21 | CBOR and clientDataJSON are strict and deterministic: `crossOrigin is not False`, exact number checks before float conversion (`ref:1364-1503`, `:1663-1719`, `:1797-1800`). |
| S1-H22 | JCS keys and `in`/`not_in` operands use UTF-16 order; the depth pre-scan is string-aware (`ref:272-273`, `:405-429`, `:3345-3358`). |

### S2: ledger, observer, Tier-2 SPV

| ID | Verified defence |
| --- | --- |
| S2-H01 | Consensus CastToBool is used for every selector and authorship path, and high-S is accepted (`ref:2116-2124`, `:2339-2347`, `:2441-2514`, `:4472-4506`; `sv:3919-4002`). |
| S2-H02(i/ii) | A frame in `opreturns: []` cannot shadow `txs.outputs`. One physical output reported four ways counts once. Two outputs → `CHAIN_FRAME_INVALID`. Omitted `value_sat` → `CHAIN_FRAME_INVALID`. |
| S2-H03 | Every `next_cursor` field must equal the computed value, and `owner_policy` is compile-bound to the output (`sv:17830-17866`, `:17443-17448`). |
| S2-H04 | Cross-fork splicing is refused (cursor `last_block_hash` linkage, snapshot checks; `sv:17526-17570`, `:17588`; vector `d28-tier2-continuation-splice`). |
| S2-H05 | Tail withholding is the documented SPV boundary (k ≥ 2); the Gatekeeper never consumes Tier-2 pages. |
| S2-H07 | The authorship gate runs before envelope parsing; hostile frames on registrar/transfer updates are inert (`sv:4690-4692`, `:5194-5195`, `:8346-8347`, `:17664-17667`). |
| S2-H11 | The 16,384 cap is exact (FIRSTUPDATE counts). Historical counts are `≤ at_height`. Post-cap `0x0b` is still scanned. `0x10` eligibility is by `u_idx` (`sv:4526-4740`, `:8440-8441`, `:17574-17583`). |
| S2-H12 | A chained mempool transfer + self-update is judged against the baseline spk → non-closing `NAME_OWNER_MISMATCH` (`sv:4863-4930`). |
| S2-H13 | Exact `sighash_bytes` count; degenerate templates fail compile; non-template P2WSH → `unsupported_script` (`sv:4165-4183`, `ref:2223-2244`, `nra:1723-1725`). |
| S2-H14 | A future-dated tip → `CHAIN_CLOCK_ERROR` by design (hardening note: one forward host-clock jump persists in the watermark). |
| S2-H16, S2-H17, S2-H18, S2-H21 | Unsigned BIP-68/CSV checks (`sv:7214-7223`); `h_c` parsed as unsigned LE64 (`sv:4714-4724`); expiry from the profile's D only (`sv:4583-4586`); W causality needs materialized confirmed parents (`sv:22594-22617`). |
| L-10 | No transient or non-structured RPC failure becomes absence; absence needs dual `gettxout` null plus a race-free scan (`nra:240-260`, `:918-933`, `:1110-1136`, `:1246-1254`, `:2312-2314`). |

### S3: origin automaton and guardianship

| ID | Verified defence |
| --- | --- |
| S3-H10 | Event class comes only from `registry/actions.json`; overrides are ignored; unknown actions → `contract_assent` (`ref:3816-3828`, `:3964-3990`; `sv:11161-11165`). |
| S3-H11 | An emancipated adult returns before the roster walk (`sv:9977-9989`). |
| S3-H13 | A final pass re-derives Step 3 through `eval_h`; abort and cancel both admit (`sv:9909-9925`). |
| S3-H14 | `retain_vacant` turns `initial_vacant` into `vacant`; a later `0x12` → deterministic `contested_burned` (`sv:10723-10730`, `:10181-10184`). |
| S3-H16 | The incoming assent is bound to the guardian record id, `target_id`, `party_name` and network (`sv:6844-6863`). |
| S3-H17 | An omitted self-funded flag is non-owner-authored per spec and reference; the reference adapter always sets it (`sv:4295-4310`, `nra:1823`). |
| S3-H18, S3-H19, S3-H20, S3-H22, S3-H24 | Hop cap deterministic and pinned; delay floor is by design; hybrid keys are non-standard and break custody; shallow/mempool `end/1` writes no closure (`sv:7834-7887`); nested origins need trusted pins, depth ≤ 8. |

### S4: contracts, logs, TEA, Gatekeeper

| ID | Verified defence |
| --- | --- |
| S4-H02 | An honest L2 seq 1 is never convicted by raw/structured/genesis Mode 4 (`sv:15737-15775`, `:15004-15030`). |
| **S4-H03** | The new D28-FORK-2 "terminal below persisted `max_seq` ⇒ `LOG_COMPROMISED`" rule fires only after active-chain `0x14` layout/spend (`sv:2922-2935`, `:13796`), `link.<role>` signature (`:13824`), `log_id` recompute (`:13918`) and spine walk (`:14082`). Forged, orphaned, unanchored and mempool payloads write 0 closures. |
| S4-H04 | `peaks[]` length must equal popcount, else the peaks are ignored (`ref:4211`, `:4226`; `sv:15733`, `:15820`). |
| S4-H06 | Custody is evaluated only up to `h_target`; a later break does not block conviction (`sv:14782`, `:15658`, `:5288-5318`). |
| S4-H07 | A warm handover binds the predecessor's terminal `denials_root` (`sv:12789`, `:14026`, `:13918-13927`). |
| S4-H08 | An absent-notary proof must be in the pinned lineage (`sv:17048-17078`, `:13969`). |
| S4-H09 | None of the five authorship edge cases convicts honest logs (`sv:14787-14792`, `:14757-14765`, `:15444-15460`). |
| S4-H11 | The `CRED_ISSUER_CLOSED` closure is role/policy-scoped with a cutoff; a late re-anchor cannot poison (`sv:5530-5560`). |
| S4-H12 | Party continuity follows only promoted `0x13` events (`sv:17951-17986`). |
| S4-H15, S4-H18, S4-H19, S4-H21 | By-design boundaries (TEA trust root; deep-reorg re-anchor; live unanchored contracts at tip; burn after key compromise), all fail-closed. |

### S5: journal, overlay, R8.5, sessions, migration, federation

| ID | Verified defence |
| --- | --- |
| S5-H01 | No double reservation: optimistic snapshot check in the overlay commit (`sv:2481-2533`). 155 × 16 threaded trials → exactly 1 ADMIT / 1 reservation per trial. (Hardening: put the witness CAS at the commit point.) |
| S5-H02, L-01 | Both `recovery` and `boundary` raise the height cutoff via `max` (`sv:2294-2298`, `:2317-2322`). Unauthenticated non-clearing heights and a stale `fenced_at` are accepted, but only the operator can append these entries; no verifier entrypoint does (LOW hardening). |
| S5-H03 | Settlement lines copy `bucket_id`/`grant_id` from the stored reservation; append enforces the 8-field equality (`sv:21945-21946`, `:1906-1944`). |
| S5-H04 | Closing an expired session is admitted live and replays cleanly (`sv:1883-1886`, `:22109-22115`). A restart inserted after every step of every session/journal case showed no live/replay divergence. |
| S5-H05 | `verify_migration(activate)` requires an explicit confirmed Profile-W spender at depth. Bare absence, orphan/mempool/shallow/wrong-outpoint/conflicting hints and more than 256 hints are refused (`sv:23885-23925`). The text conflict is PC-02. |
| S5-H07, S5-H08 | No indeterminate CAS in the in-process witness (fails closed by self-fencing); a crash-left tail is fully replayed once (`sv:1665-1711`). |
| S5-H10 | For `executor_ref` grants the Step-10c closure commits only when the binding resolves to this executor (`sv:21057-21086` → `:19603-19676`). |
| S5-H14, S5-H15, S5-H16, S5-H17, S5-H18, S5-H21 | Receipt-signed `recorded_at`; no burn without a recovery entry; first-redeemer is the documented bearer boundary; store loss is attended; identical row-cap rule for invocation and bearer; session/migration authority edges hold (`sv:22212-22229`, `:23637-23684`). |
| S5-H20 | 17 of 18 enumerated entrypoints and 8 extra writers wrote 0 entries/closures on forged credentials. **Exception:** `verify_cert_entry_proof` (→ S6-H14, Class I LOW). |
| **L-03 / S5-H12 (DP)** | R8.5 admits exactly when the literal SPEC-06 item-4 search needs ≤ 4096 expansions; 4097 → `GRANT_CHILD_WIDER`; budget exhaustion refuses; shuffling groups/capabilities never changes the verdict (`ref:3640-3641`, `:3722-3760`). |
| **L-04** | `verify_session_open` applies the minimum risk class of the proof path, with contract or unknown action → Class 1 (`sv:22142-22150`). `agent/tool` at 3601 s → `CHAIN_TIP_STALE`; `mail/read` at 5400 s → `ADMIT`. |

### S6: supply chain and release gate

| ID | Verified defence |
| --- | --- |
| **L-07 / S6-H07** | Every SSH key alias is rejected by canonical key-material comparison: ed25519 vs sk-ed25519, sk application strings, ecdsa vs sk-ecdsa, release key reused as sk alias, non-canonical base64. Compressed SEC1 keys are rejected by both OpenSSH and the gate (`gate:629-711`, `:892`, `:1532-1537`, `:1607-1627`). |
| **L-06 / S6-H12 (gate)** | `rc01`/`rc0`/`rc.0`/`rc9-draft.1` refused, `rc1` + `rc.1` duplicates fail closed, `rc.10 > rc9`, anchored draft detection, exact relabel round-trip, cross-version promotion blocked (`gate:57-60`, `:728-729`, `:774-787`, `:1232-1235`, `:1433-1434`). |
| **L-08 / S6-H11** | The strict `floor.json` loader rejects duplicate keys, NaN, ±Infinity, bools, floats, negatives, strings and missing/extra keys (`tools/mutation_audit.py:159-323`, `tools/speclint.py:3412-3454`). The weaker inline aggregate (`ci.yml:183-203`, `release.yml:326-346`) is unreachable with a bad floor because the strict loader runs on the same bytes upstream (hardening: reuse the strict loader). |
| L-09 / S6-H02 | No tag-resident Python or pip runs before the trusted gate (`release.yml:18-160`, `deploy-site.yml:43-202`). (The YAML-trust issue is S6-H01.) |
| S6-H03, S6-H16, S6-H19, S6-H20 | `build_site` refuses symlinks; RC/final symlinks rejected; README/CHANGELOG exception is exact-path and 100644-only; literal and escaped placeholders refused; extra normative files fail closed; no `.gitattributes` (`gate:113`, `:1097-1125`, `:1363-1366`, `:353-361`, `:471-477`, `:212-339`, `:520-533`, `:1062-1137`). |
| S6-H04 | The real `refs/seallink/trusted-main` is created in the same `bash -e` step, and git resolves it before a shadow tag. |
| S6-H08 (part 2) | An `ok:false` row makes speclint exit 1 before the gate (hardening: validate rows in the gate). |
| S6-H13, S6-H15 | Observer credentials are separated and the chain/txindex/peer checks hold; schema `$ref`s resolve only from a local registry with no `retrieve` (`gate:952-963`, `sv:174-180`). |

## 9. Root-cause themes

1. **Spec rewrites in draft.28 dropped guards that the vectors still pin** (S4-H01, S4-H17, PC-05, PC-06, PC-02).
   - Prose was shortened ("unify", "remove duplicate …") while the vectors and the reference kept the older, safer rule.
   - Because the dual-impl gate compares only vector outcomes, an unpinned prose change is invisible to CI (see also PC-16, PC-17, S3-H08, S3-H12, S3-H06: 0 corpus verdicts change under the alternative readings).
   - **Recommendation:** add a "prose-diff ⇒ vector" rule. Every changed normative sentence that alters a verdict must come with a pinning vector.
2. **Fail-closed fallbacks were turned into closing outcomes** (S2-H06/S5-H06, PC-06).
   - draft.28 removed `SPENDER_SCAN_LIMIT_EXCEEDED` so a bounded scan miss became per-outpoint *absence*. That is reasonable for simple revocation seals, but the consumer side was not updated for single-use seals, where absence is a *permanent* closure.
3. **Unbounded work in the new strictness checks** (S1-NEW-01, S4-H24, S3-H24 note).
   - The new code enumerates every subset or every history segment where the spec (and draft.27) used bounded rules.
4. **Option B / emancipation over-application** (S3-H02).
   - A rule written for "superseded `B_1` at emancipation" is enforced too broadly, both in prose (`B_k`) and in code (every non-autonomous promotion).
5. **Zero-pre-auth discipline is excellent overall** (25 of 26 writers clean). The one leak is a call-order slip (S6-H14).

## 10. Remediation plan (minimal, ordered)

| Pri | Fix | Files | Closes |
| --- | --- | --- | --- |
| P0 | Restore draft.27 SPEC-05 `0x0b` guard text ("inclusion strictly before `h_intro`; same-block or later never convicts") | `spec/SPEC-05…md:239` | S4-H01 |
| P0 | Extend the Path-2 burn-P2WSH exemption to every superseded guardian-held binding (spec); gate the Option-B loop on emancipation evaluation (`post_trigger`) (code); add vectors for (A) hostile rotation and (B) honest remedial recovery | `spec/SPEC-04…md:195`; `tools/seallink_verifier.py:8703-8711` | S3-H02 |
| P1 | Single-use: unwitnessed spend ⇒ non-closing (`SEAL_UNAVAILABLE`) in `evaluate_single_use_seal`; restore adapter fail-closed for `require_spender_tx` (or scan to `not_after_height`); amend SPEC-02:315; add a > 256-block vector | `tools/seallink_verifier.py:4094-4117`; `tools/nc_rpc_adapter.py:1225-1254`; `spec/SPEC-02…md:315` | S2-H06/S5-H06 |
| P1 | Restore bounded per-set dormant-pin enumeration (draft.27 `_check_group`); add a 32-key timing vector | `tools/seallink_verifier.py:4355-4377` | S1-NEW-01, S1-H11(b) |
| P1 | Define `prev_record_id := content_addr(prev record)`; check it at item verification; regenerate the d20-gk fixture | `spec/SPEC-05…md:218`; `schemas/log.schema.json`; `tools/build_draft20_suite.py:1700` | S4-H10 |
| P1 | Correct SPEC-04:179 to `block_times[h_rec]`; add the boundary vector | `spec/SPEC-04…md:179`; vectors | PC-16 |
| P2 | Device-statement epoch floor; seq-MAX epoch scoping; own-host pin mandatory | `tools/seallink_verifier.py:1091-1122`, `:18922-18951`; SPEC-03 §3.1/§6; RUNNERS:227 | S1-H08, S1-H01, S1-NEW-02, PC-04 |
| P2 | B_2 frame window, `retain_active`, rebind-during-recovery, anchor-pair binding, registrar `link.origin`, multisig disposer schema, `0x10` veto wording | SPEC-04 §3/§5/§6; `schemas/guardian.schema.json`; `tools/seallink_verifier.py` (see cards M-02, M-09…M-14) | S3-H05, PC-15, PC-17, S3-H06, S3-H08, S3-H09, S3-H12 |
| P2 | Log-freeze re-revocation channel; terminal-head ratchet wording; seq-1 batch rule; authorship segment budget | SPEC-05 §6; `tools/seallink_verifier.py:14782-14828` | S4-H05, S4-H13, S4-H17, S4-H24 |
| P2 | CONFORMANCE.md:53 alignment; Tier-2 bridge anchor; one truncation-waiver rule | CONFORMANCE.md; PROFILE-artifact §3; SPEC-02/04 | PC-06, PC-19, PC-07 |
| P2 | Anchor publish/deploy outside tag-resident YAML; archive only gated releases | `.github/workflows/*.yml`; `tools/build_site.py:706-777` | S6-H01, S6-NEW-3 |
| P3 | All LOW items in §7 (each row carries its one-line fix) | various | 53 LOW |

**Re-audit scope after fixes:**
- S3 promotion automaton (Option B gating);
- S2/S5 single-use seal evaluation, plus the adapter scan contract;
- S1 `resolve_role_policy` / `resolve_manifest` performance;
- SPEC-05 §6 prose diff vs vectors;
- regenerated vectors and a new pinned `canonical_ndjson_sha256`.

## 11. Reproduction

- **Command:** `PYTHON=/path/to/venv/python bash audit-artifacts/draft28-premerge-redteam-a/run_all.sh [--baseline]`
- **What `run_all.sh` does:**
  - asserts the strict Draft 2020-12 stack;
  - asserts zero diff vs `a44447f9` outside `audit-artifacts/`;
  - optionally re-runs the full speclint baseline and checks `3a42474a…352e` / 4,870 rows;
  - runs every `pocs/*.py` with `-I -B` from a neutral working directory;
  - requires exit 0 plus `RESULT: CONFIRMED <ID>` for each.
- **`repro.log`:** the complete transcript of `run_all.sh --baseline` on the audited tree: **85/85 PoCs confirmed**, baseline OK.

Every PoC is standalone, offline and deterministic. It uses public APIs only (lint-verified: 0 private attribute accesses, 0 monkey-patches, 0 mocks) and asserts both the defect and a paired control.

## Appendix A: Complete per-ID disposition (all Phase-1 IDs)

These are the six white-box lanes' disposition tables, reproduced verbatim. Every ID was re-checked by the lead: all PoCs were re-run, BLOCKER/HIGH root causes were re-derived, and conflicting lanes were reconciled. **Lead adjustments that supersede the lane tables:**

- **S5-H20**: lane S5 says III. The lead says **I-LOW**, because of S6-H14 (`verify_cert_entry_proof` persists closures before statement authentication).
- **Merged IDs** (`≡` in §4): S2-H06 ≡ S5-H06; PC-06 ≡ S2-H09 ≡ S6-H09; PC-16 ≡ S3-H03; PC-17 ≡ S3-H04; PC-15 ≡ S3-H07; PC-18 ≡ S3-H23; PC-19 ≡ S2-H10; PC-12 ≡ S2-H20; PC-13 ≡ S2-H19; PC-11 ≡ S4-H14 ≡ S4-C1; PC-05 ≡ S4-H23 ≡ S4-C4; S4-C5 ≡ S4-H22; PC-14 ≡ S4-C8; PC-09 ≡ L-05 ≡ S6-H10; PC-10 ≡ S6-H12 (schema part) ≡ L-06 (schema part); PC-20 ≡ S6-H21(f); L-12 ≡ S6-H08(1); PC-03 ≡ S1-H20 ≡ S1 C-1/C-3; PC-04 ≡ S1 C-2.
- **Severity**:
  - S4-H01 is BLOCKER under the engagement's "hard SL-ARCH-010 contradiction" rule (the reference and vectors are safe).
  - S6-H01 is MEDIUM; it becomes HIGH only if neither a `v*` tag ruleset nor production-environment reviewers exist (not visible from the tree).
  - S6-NEW-1 is LOW.
  - PC-07 is MEDIUM; PC-08 is LOW.
- **L-11 and S6-NEW-2** are merged into a single LOW finding.
- **IDs that appear in no lane table** (L-02, L-12, S1-H20/C-1/C-2/C-3 and similar) are dispositioned through their merged counterparts above.
- **Shorthand:** `:N` = `tools/seallink_verifier.py:N` unless another file is named. The lanes' `III` rows give the defending code.

### A.1 S1: wire, crypto, constraints, identity, FIDO2

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| S1-H01 | II | MEDIUM | One role statement at seq 2^53−1 freezes its scope permanently, at every journaled verifier that saw it. The freeze survives `link.grant` rotation. A manifest at seq MAX freezes manifests the same way. The spec has no epoch reset; draft.28 added recovery only for *device* MAX heads. | `seallink_verifier.py:1091-1122`, `5995-5997`; PoC `S1_H01_seq_max_freeze.py` |
| S1-H02 | III | — | All four cross-role signings are refused. | `seallink_verifier.py:19211-19245`, `19246-19306`, `18942-18949`, `13348-13358`, `13380-13393`; tested: receipt key signing transport-binding, profile-section, identity-link or root-rotate gives `WIRE_SIGNATURE`; `link.grant` signing migration-accept gives `WIRE_SIGNATURE` |
| S1-H03 | III | — | The leaf is recomputed from the entry. `proof.root` must equal the pinned `head.merkle_root`, depth is exact, and the entry type is checked. | `seallink_verifier.py:5631-5667`; vectors `d19-mc2-set-proof-leaf-mismatch`, `d19-mc2-set-proof-root-mismatch`, `d13-c2-auth-proof-cross-set-device-entry-refuse`; forgery experiments all give `MANIFEST_MISMATCH` |
| S1-H04 | III | — | ±A, A+T8 and 02X/03X are all rejected, including in nested or unused policies. | `seallink_ref.py:968-978`, `981-1012`, `1985-1988`; `seallink_verifier.py:745-757` |
| S1-H05 | III | — | Step 9b.4 only checks self-consistency, but the domain verifiers bind each embedded object to its role at the anchor height. | `seallink_verifier.py:3134-3153`, `16730-16767`, `16486`, `5443-5453`; `23848-23869`, `23929-23941`, `24055-24100` |
| S1-H06 | III | design note | The signing-oracle risk sits on the custody side (agent forwarding, raw-sign wallet APIs); no verifier check can detect it. SSHSIG namespace binding is correct. | `seallink_ref.py:1302-1325`; editorial tension between SPEC-01:64 and SPEC-01:268 |
| S1-H07 | III | — | Mode 2b uses `content_addr`, consistently with Mode 3b. A conviction requires the log itself to publish two content-distinct records at one `state_seq`. | `seallink_verifier.py:15370-15372`; SPEC-05:227, :237 |
| S1-H08 | I | MEDIUM | A device statement superseded under devices set N is admitted again once set N+1 is published. | PoC `S1_H08_device_watermark_reset.py`; `seallink_verifier.py:1104-1105` |
| S1-H09 | II | LOW | The recovery cutoff does not cover statements, so superseded pre-loss statements are admitted after recovery and root-cancel markers are lost. | PoC `S1_H09_recovery_statement_rollback.py` |
| S1-H10 | II | LOW | (ii) A contract with no machine clauses leaves the bound grant unconstrained (a vector pins ADMIT); a literal reading refuses. (i) is defended; (iii) is spec-consistent. | PoC `S1_H10_contract_without_machine_clauses.py` |
| S1-H11 | II (b), III (a, c) | see S1-NEW-01 | (b) The reference enumerates every subset, beyond the SPEC-03:43 bound: verdicts diverge and cost is exponential. (a) Transport-binding keys are outside SL-IDEN-003 by spec. (c) Foreign policies are never injected. | PoC `S1_NEW_01` assertion (e); `seallink_verifier.py:4939`, `5567-5601` |
| S1-H12 | II | LOW | A local profile whose `arg_types` disagree with `args_schema` (or that has no schema) lets a child `eq` widen a parent `prefix`. | PoC `S1_H12_local_profile_type_widening.py` |
| S1-H13 | II | LOW | `not_in` deny-lists are bypassed by `inbox` for `INBOX`, upper-case or `+tag` addresses; DNS `suffix` has no label boundary. | PoC `S1_H13_not_in_alias_bypass.py` |
| S1-H14 | III | — | Adopting an older manifest after a reorg is spec-mandated; `removed_sets` marks are enforced; entry seals are the hard revocation. | `seallink_verifier.py:5979-6002`; SPEC-03:152-154 |
| S1-H15 | I + II | LOW | A `%2f` after the host bypasses the opaque private-host rule. The scheme denylist admits OS URI handlers in card links. | PoC `S1_H15_opaque_locator_private_host.py` |
| S1-H16 | III | — | The reference has no fetcher; the fetch-time MUSTs exist. Single-decode path checks match the spec. 168.63.129.16 passes, but fetches are HTTPS-only. | `seallink_ref.py:5566-5577`; `registry/locator-schemes.json` SSRF rules |
| S1-H17 | III | — | Only owner-authored history is checked; inert updates are ignored. Permanent poisoning by an owner-authored value is explicit spec design. | `seallink_verifier.py:4621-4655` |
| S1-H18 | III | LOW note | The listed canonicalizations are implemented. npub vs nprofile and an empty query stay distinct; the spec's "equivalent spellings share one watermark" is broader than its rule list. | `seallink_verifier.py:504-583` |
| S1-H19 | III | — | The reference has no snapshot logic (it is provider-local). The profile should bind `snapshot_id` to (grant, where). | `PROFILE-mail-v1.md:94-97` |
| S1-H20 | II | LOW | Same as PC-03. | `PC_03_fido2_localhost.py` |
| S1-H21 | III | — | CBOR and clientDataJSON parsing is strict and deterministic; `crossOrigin` uses `is not False`; numbers are checked exactly before float conversion. Only CBOR tag-content validity is unspecified (LOW note). | `seallink_ref.py:1364-1503`, `1663-1719`, `1797-1800` |
| S1-H22 | III | — | JCS keys and `in`/`not_in` operands use UTF-16 order; the depth scan is string-aware; depth bombs give `WIRE_SIZE`. | `seallink_ref.py:272-273`, `405-429`, `3345-3358` |
| S1-H23 | II | LOW | SL-WIRE-005 and RUNNERS:210 conflict with SPEC-01:201 on the refusal code and on typed objects under `allow_untyped`. | PoC `S1_H23_untyped_clause_refusal_codes.py` |
| C-1 / C-3 | II | LOW | Same as PC-03. | `PC_03_fido2_localhost.py` |
| C-2 | II | MEDIUM | Same as PC-04. | `PC_04_statement_head_spec03_vs_spec06.py` |
| L-11 | I | LOW | 10 distinct crash lines, 9 of them reachable from attacker-supplied containers. The wire pipeline never raised. | PoC `L_11_unhandled_exceptions.py` |
| PC-03 | II | LOW | The reference follows SPEC-01:203: `https://localhost` without the flag and `*.localhost` (even with the flag) are refused `WIRE_SIGNATURE`. | `PC_03_fido2_localhost.py`; `seallink_ref.py:1561`, `1623` |
| PC-04 | II | MEDIUM | The reference and vectors follow SPEC-03:102; SPEC-06:218 gives the opposite verdict in 4 corpus cases. | `PC_04_statement_head_spec03_vs_spec06.py` |
| S1-NEW-01 | I | HIGH | Exponential dormant-pin subset enumeration: remote CPU DoS, introduced in draft.28 (commit `010b1ca`). | `S1_NEW_01_dormant_pin_subset_explosion.py` |
| S1-NEW-02 | II | MEDIUM | Own-host-only statements verify for **any** issuer when `trust_root_pin` and `expected_policy` are omitted, and a corpus vector uses exactly that call shape. | `S1_NEW_02_own_host_statement_unbound_issuer.py` |

### A.2 S2: ledger, observer, Tier-2 SPV

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| S2-H01 | III | — | Every selector and authorship path uses consensus CastToBool; high-S is accepted; a miner cannot change the sighash byte. Branch, single-use attribution, custody and W are unchanged by re-encoding. | `seallink_ref.py:2116-2124, 2339-2347, 2441-2514, 4472-4506`; `seallink_verifier.py:3919-3971, 3976-4002`; vectors `d20-dec4-cast-to-bool-*`, `d11-tier2-spv-p2wpkh-consensus-high-s-admit` |
| S2-H02 | II (part iii only; i and ii are III) | LOW | No frame is shadowed or double-counted. However, a bare `opreturn_hex` is honored with an implicit `value_sat=0`, even when the authoritative `outputs{}` has no OP_RETURN. | `S2_H02_bare_opreturn_hex_default.py`; `seallink_verifier.py:3523-3525` |
| S2-H03 | III | — | Every `next_cursor` field must equal the computed value; `owner_policy` is bound to the output by compile equality. | `:17830-17866`, `:17443-17448` |
| S2-H04 | III | — | The splice is refused: the cursor block hash must link (immediate successor or header at cursor height), and a missing or mismatched snapshot is refused. | `:17526-17533`, `:17588`, `:17535-17570`; vector `d28-tier2-continuation-splice` |
| S2-H05 | III | — | Tail withholding is the documented SPV boundary (PROFILE:102/164, k≥2). The reference Gatekeeper never consumes Tier-2 pages. | `verify_artifact_ticket` `:16529` uses the Tier-1 ChainView |
| S2-H06 | **I** | **HIGH** | A rewritten or stripped `use_txid` on a single-use spend made more than 256 blocks after the seal becomes `absent_from_utxo`. That produces a durable grant closure, so the honest retry is `GRANT_CLOSED` forever. This is a draft.28 regression. | `S2_H06_use_txid_hint_closure.py` |
| S2-H07 | III | — | The authorship gate runs before envelope parsing. Hostile frames on a registrar-funded FIRSTUPDATE are inert. | `:4690-4692`, `:5194-5195`, `:8346-8347`, `:17664-17667` |
| S2-H08 | II | LOW–MED | Same as PC-07 (a) and PC-08 (b). | see those rows |
| S2-H09 | II | MEDIUM | Same as PC-06. | `PC_06_state_carrying_scan_window.py` |
| S2-H10 | II | MEDIUM (liveness) | Same as PC-19. | `PC_19_tier2_post_registration_bridge_unusable.py` |
| S2-H11 | III | — | The cap is exact and FIRSTUPDATE counts, in both tiers. Historical queries count only updates at or below `at_height`. Post-cap `0x0b` frames are still scanned. 0x10 eligibility is by `u_idx`. Scan cost is linear. | `:4526`, `:4541-4547`, `:4677-4740`, `:8440-8441`, `:17574-17583` |
| S2-H12 | III | — | A mempool [P1→P2 transfer, then P2 self-update] is judged against the baseline spk and gives non-closing `NAME_OWNER_MISMATCH`. | `:4863-4866`, `:4910-4911`, `:4927-4930` |
| S2-H13 | III | — | The number of `sighash_bytes` must match exactly; degenerate templates fail to compile; non-template P2WSH maps to `unsupported_script`, which breaks custody. | `:4165-4183`; `seallink_ref.py:2223-2244`; `nc_rpc_adapter.py:1723-1725` |
| S2-H14 | III | LOW (hardening) | A future-dated tip giving `CHAIN_CLOCK_ERROR` is by design. Watermark ratchet: one forward clock jump is persisted, even by a refused observation, which stalls the verifier (`CHAIN_CLOCK_ERROR`) until real time catches up. Exploiting it needs host-clock control. | `seallink_verifier.py:3719-3722, 3814-3818`; `nc_rpc_adapter.py:797-804` |
| S2-H15 | II | LOW | The SLNK predicate is under-specified. The reference matches neither literal reading, and the corpus's own `0x15` vector is not an SLNK frame. | `S2_H15_slnk_predicate_ambiguity.py` |
| S2-H16 | III | — | Matches Bitcoin Core's unsigned-nVersion BIP-68/CSV checks. | `:7214-7223`; mutations of vector `d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit` |
| S2-H17 | III | — | `h_c` is parsed as unsigned LE64, and `h_c > uh` refuses. Tier-1 and Tier-2 skip identically after `at_height`. | `:4714-4724`, `:17685-17687` |
| S2-H18 | III | — | Expiry is computed only from the profile's D; snapshot `expired` / `expires_at_height` are never read. Editorial: RUNNERS:140 uses an undefined `expiry_height`. | `:4583-4586` |
| S2-H19 | II | LOW | Same as PC-13. | `PC_13_tier2_entries_seen_zero_historical_cursor.py` |
| S2-H20 | II | LOW | Same as PC-12. | `PC_12_chain_patch_outputs_map.py` |
| S2-H21 | III | — | Anchor A and seal-creation T require materialized, confirmed parents; a parent listed in `absent_txids` fails W. | `:22594-22617`, `:3878-3879` |
| C1 / C2 / C3 / C4 / C5 / C6 | II | — | Aliases of PC-06 / PC-19 / PC-07 / PC-08 / PC-13 / PC-12. | — |
| L-10 | III | — (INFO) | No transient or non-structured failure produces absence; absence needs dual `gettxout` null plus a race-free scan. | `nc_rpc_adapter.py:240-260, 918-933, 1110-1136, 1246-1254, 2312-2314` |
| PC-06 | II | MEDIUM | CONFORMANCE.md:53 still says `CHAIN_UNHEALTHY`. SPEC-02, SPEC-04, the adapter, the verifier and the vectors give per-outpoint absence instead. | `PC_06_state_carrying_scan_window.py` |
| PC-07 | II | LOW–MED | For the same truncated lineage at the same height, the origin layer waives truncation (SPEC-04:211) while `resolve_name` refuses (SPEC-02:158). | `PC_07_truncation_waiver_split.py` |
| PC-08 | II | LOW–MED | The prose makes `history_truncated` mandatory. The reference adapter omits it, and the verifier defaults it to false. | `PC_08_history_truncated_default.py` |
| PC-12 | II | LOW | RUNNERS:346 (recursive merge) and :347 ("`outputs` list, replaced wholesale") give different trace states and verdicts. | `PC_12_chain_patch_outputs_map.py` |
| PC-13 | II | LOW | PROFILE:53 requires `entries_seen ≥ 1`. The reference and schema allow 0 for a historical cursor (PROFILE:68); only the refusal stage and code differ. | `PC_13_tier2_entries_seen_zero_historical_cursor.py` |
| PC-19 | II | MEDIUM (liveness) | A post-registration bridge page can never be continued from its checkpoint. | `PC_19_tier2_post_registration_bridge_unusable.py` |
| S2-MINOR (§6 metadata item) | II | LOW | `NAME_HISTORY_UNAVAILABLE` is registered `retryable:true`, but over the cap the refusal is permanent. | `S2_MINOR_name_history_retryable.py` |

### A.3 S3: origin automaton and guardianship

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| PC-15 (=S3-H07) | II | MEDIUM | `origin.schema` accepts an m-of-n `disposer_pk`. Under it, a guardian record that follows the prose fails Step 8 (`WIRE_MEMBER`), and any record the schema accepts burns the slot. No slot can ever become active. | `guardian.schema.json:133,179` vs `SPEC-04:73,96,276`; `seallink_verifier.py:10254-10266`, `:10347-10365`; vector `d19-mc3-0x0e-multisig-disposer-empty-wit0-burned`; `pocs/PC_15_multisig_disposer_guardian_schema.py` |
| PC-16 (=S3-H03) | II | HIGH for a clean-room build that follows §4; LOW for the reference | The reference checks `block_times[h_rec] >= T` (§5.1) and returns `GUARDIAN_TRANSFER_PENDING`. The §4 sentence (`h_promo`) would emancipate a childhood recovery target. No vector pins this boundary. | `SPEC-04:179` vs `:195`; `seallink_verifier.py:8692-8696`, `:8715-8716`, `:7108-7114`; `pocs/PC_16_majority_timing.py` |
| PC-17 (=S3-H04) | II | MEDIUM | The reference honours a `0x10(H_rec)` from the matured `b2_reg` owner during `awaiting_activation` ("D28-FIX-08"). SPEC-04:259 says such a `0x10` is "strictly denied". No vector pins either reading. | `SPEC-04:259` vs `:264/:256/:219/:229`; `seallink_verifier.py:9148-9187`, `:9686-9696`; `pocs/PC_17_b2_veto_awaiting_activation.py` |
| PC-18 (=S3-H23) | II | LOW | A disposer/arbiter pair `02‖X` / `03‖X` returns `CHAIN_SCRIPT_UNSUPPORTED` (Step 9b.6), not the promised `ORIGIN_UNVERIFIED`. Which code you get depends on an unrelated seal policy. No vector pins it. | `SPEC-01:205,258,262`, `SPEC-04:73,96`; `seallink_verifier.py:3444-3445`; `seallink_ref.py:3895-3898`; `pocs/PC_18_disposer_arbiter_overlap_code.py` |
| S3-H01 | I | LOW | One custodian transfer of `B_1` to the Path-2 target's script inside `[h_rec, h_promo)` produces `GUARDIAN_TRANSFER_PENDING`. It is bounded: a second recovery to a fresh key emancipates. The "permanent" claim is refuted. | `seallink_verifier.py:8697-8702`, `:8018-8020`, `:7120-7129`; `pocs/S3_H01_custodian_script_copy_blocks_path2.py` |
| S3-H02 | I | **BLOCKER** | An unspent, rotated P2WSH on a superseded childhood recovery binding `B_k` makes the origin `ORIGIN_STATUS_INCOMPLETE` forever. Triggers: hostile custodians, or honest key loss followed by a remedial recovery. The burn-P2WSH exemption covers `B_1` only. | `SPEC-04:39,195,213`; `seallink_verifier.py:8697-8711`, `:8152-8166`, `:9553-9556`; `pocs/S3_H02_childhood_binding_p2wsh_brick.py` |
| S3-H03 | → PC-16 | | | |
| S3-H04 | → PC-17 | | | |
| S3-H05 | I (+II) | MEDIUM | The `B_2` invariant ignores reserved frames written before `h_offer` and all malformed frames. The rebind promotes onto a `b2_reg` that is then refused forever, so a mode-`none` origin is lost. | `SPEC-04:250-252`, `SPEC-02:274,276`; `seallink_verifier.py:7307-7375`, `:9600-9602`, `:9780-9784`, `:9900-9904`; `pocs/S3_H05_b2_frame_window_self_burn.py` |
| S3-H06 | II | MEDIUM | `retain_active` eligibility depends on what each verifier saw in its own mempool. Two verifiers on the same confirmed chain end with `contested_burned` vs `vacant` permanently. The reference follows :159; :132 says the opposite. Not pinned. | `SPEC-04:132` vs `:159`, `SPEC-00:51`; `seallink_verifier.py:10466-10486`, `:10673-10688`, `:10708-10722`; `pocs/S3_H06_retain_active_observer_split.py` |
| S3-H07 | → PC-15 | | | |
| S3-H08 | II | MEDIUM | A consented `0x13` confirmed while a `0x0c` is pending is silently dropped: no event, no cap charge, never revisited. No normative rule says so, and no vector pins it. | `SPEC-04:243-249,260,265`; `seallink_verifier.py:9367-9373`, `:9759-9768`, `:8408-8413`; `pocs/S3_H08_rebind_during_pending_recovery.py` |
| S3-H09 | II | MEDIUM | Without `contract_anchor_txid`, the caller's `(anchor_height, anchor_time)` / `(at_height, at_time)` is trusted unverified. This erases a durable guardian halt and can move majority in either direction. Pinned vectors require the trust. | `SPEC-05:45,58`, `SPEC-04:180`; `seallink_verifier.py:11249-11258`, `:11275-11303`, `:7580-7589`, `:10881-10889`; `pocs/S3_H09_unverified_anchor_pair.py` |
| S3-H10 | III | — | Event class comes only from `registry/actions.json`; executor overrides are never consulted. | `seallink_ref.py:3816-3828`, `:3964-3990` (unknown actions map to `contract_assent`); `seallink_verifier.py:11161-11165` (single derivation point) |
| S3-H11 | III | — | Autonomous origins return before the roster walk. | `seallink_verifier.py:9977-9989` (return precedes the walk at `:10027`); experiment below |
| S3-H12 | II | MEDIUM | A registrar-funded FIRSTUPDATE `link.origin` is treated as inert and the rebind promotes. The literal text of SPEC-04:240/250 would abort. Not pinned. | `SPEC-04:240,250` vs `:64`, `SPEC-02:156`; `seallink_verifier.py:7350-7363`, `:4295-4310`; `pocs/S3_H12_registrar_origin_on_b2.py` |
| S3-H13 | III | — | A final pass re-derives Step 3 through `eval_h`, so both the abort and the cancel paths admit (5 orderings tested). | `seallink_verifier.py:9909-9925` |
| S3-H14 | III | — | `retain_vacant` turns `initial_vacant` into `vacant`, and a later `0x12` deterministically gives `contested_burned`. Commitments are not used after revision 1. | `seallink_verifier.py:10723-10730`, `:10181-10184` |
| S3-H15 | I | LOW | Sixteen intercepts by the disposer+arbiter pair exhaust the 16-proposal cap even though the subject vetoed all 16 recoveries. Voluntary rebind of that binding is then permanently inert. | `SPEC-04:244,264`; `seallink_verifier.py:9698-9713`, `:9367-9373`; `pocs/S3_H15_intercepts_exhaust_rebind_budget.py` |
| S3-H16 | III | — | The incoming assent is bound to the guardian record id (lookup key plus explicit `target_id`, `party_name` and network checks). | `seallink_verifier.py:6844-6863` |
| S3-H17 | III | — | An omitted self-funded flag is treated as not owner-authored by both spec (`SPEC-02:154`) and reference. The ChainView is operator-trusted and the reference adapter always sets the flag. | `seallink_verifier.py:4295-4310`; `nc_rpc_adapter.py:1823` |
| S3-H18 | III | — | The hop cap is deterministic and pinned. Registrations enter `seen` only at promotion. The `>256` check runs only on the `0x13` path. | `seallink_verifier.py:8176-8180`, `:8805-8806`, `:9393-9395`; vector `d19-mc3-rec-seal-257-hops-burns-admit` |
| S3-H19 | III | — | The delay-floor ratchet is by design and requires disposer+arbiter+issuer. | `seallink_verifier.py:10634-10640`, `:10697` |
| S3-H20 | III | — | Hybrid 06/07 encodings are not hashed, but the reuse check cannot stop fresh-key deception anyway. Hybrid keys are non-standard, and a P2PKH hop breaks custody. | `seallink_verifier.py:7017-7034` |
| S3-H21 | II | LOW | A confirmed halt's closure gets `observed_height` = observer tip (not specified). After a reorg, historical verdicts in `[h_halt, tip)` depend on that convention. | `SPEC-04:130`; `seallink_verifier.py:10500-10508`, `:10464-10467`; `pocs/S3_H21_confirmed_halt_observed_height.py` |
| S3-H22 | III | — | A shallow end returns `CHAIN_DEPTH_INSUFFICIENT`, a mempool end returns `ORIGIN_STATUS_INCOMPLETE`, and no closure is written before depth. | `seallink_verifier.py:7834-7851`, `:7929`; closure only at `:7877-7887` |
| S3-H23 | → PC-18 | | | |
| S3-H24 | III | — | Every nested origin needs a trusted issuer pin, and depth is capped at 8 per branch. | `seallink_verifier.py:7601`, `:7609-7611` |

### A.4 S4: contracts, logs, TEA, Gatekeeper

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| S4-H01 | II | **BLOCKER** (rubric; reference safe) | Draft.28 SPEC-05:239 "0x0b cutoff at or before introduction" contradicts the strict-inclusion guard in the vectors and the reference. Read literally, it convicts honest logs. | `S4_H01_0x0b_cutoff_boundary.py`; :5118-5122; vectors `d25-d03-0x0b-same-block-at-h-intro-refuse`, `d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse` |
| S4-H02 | III | n/a | An honest L2 seq 1 is never convicted (raw, structured or genesis Mode 4). | :15737-15745, :15004-15030, :15758-15775; vectors `d20-dec1-…-cannot-close-l1-refuse`, `d23-fix05-fraud-mode4-handover-wrong-l2-logid-refuse`; experiment |
| S4-H03 | III | n/a | The terminal-below-max_seq closure fires only after active-chain 0x14, signature, log_id and spine checks. | :13796 (+:2922-2935), :13824, :13918, :14082, then the rule at :14237-14248; vector `d28-historical-terminal-below-head` |
| S4-H04 | III | n/a | The `peaks[]` length must equal popcount, otherwise the peaks are ignored. | `seallink_ref.py:4211`, `:4226`; :15733, :15820; experiment |
| S4-H05 | II | MEDIUM | A freeze erases revocations recorded at or after h_c. "MUST re-revoke on a successor epoch" is impossible. | `S4_H05_freeze_erases_revocations.py` |
| S4-H06 | III | n/a | Custody is evaluated only up to h_target. A later break does not block conviction. | :14782, :15658, :5288-5318; experiment covering Modes 2, 3a, 3d, 4c and raw |
| S4-H07 | III | n/a | A warm handover binds the predecessor's terminal `denials_root`. | :12789, :14026, :13918-13927; experiment returns CHAIN_FRAME_INVALID |
| S4-H08 | III | n/a | An absent-notary proof must lie in the pinned log's lineage. | :17048-17078, :13969; vector `d21-fix26-gatekeeper-absent-notary-log-id-mismatch-refuse` |
| S4-H09 | III | n/a | None of the five authorship edge cases convicts an honest log. | :14787-14792, :14757-14765, :15444-15460; vector `d16-h03-mode3-queued-rotation-…`; experiment |
| S4-H10 | II | HIGH | `prev_record_id` is undefined. The spec's own fixture log uses the object_id convention and any third party can convict it. | `S4_H10_prev_record_id_convention.py` |
| S4-H11 | III | n/a | The CRED_ISSUER_CLOSED closure is role/policy-scoped with a cutoff, so a late re-anchor cannot poison the credential. | :5530-5560; experiment: early anchor still ADMIT |
| S4-H12 | III | n/a | Party continuity follows only promoted 0x13 events. | :17951-17986 (`prior_ids` :17978) |
| S4-H13 | II | MEDIUM | SPEC-05:160 ("ratchet a nonterminal head") conflicts with :117(c)/:214. The reference ratchets over a persisted terminal head; no vector pins this. | `S4_H13_freeze_ratchet_terminal_head.py` |
| S4-H14 | II | LOW | Same finding as PC-11. The suffix walk shares the step budget and the 64-hop cap. | `PC_11_pre_tea_suffix.py`; :12443, :12504 |
| S4-H15 | III | n/a | By design: a cp_a below the TEA in the same epoch authenticates via genesis; pre-TEA epochs sit under the TEA trust root. | :15114-15120; vector `d21-fix28-bnd-fraud-tea-seq-eq-cp-a-admit` |
| S4-H16 | II | LOW | Gossip state_seq is compared across unrelated lineages. The vector meant to test this is vacuous (N1). | `S4_H16_gossip_cross_lineage_seq.py` |
| S4-H17 | II | MEDIUM | "A handover successor at sequence 1 cannot add a batch" contradicts more than 30 ADMIT vectors and is enforced nowhere. | `S4_H17_handover_seq1_batch.py` |
| S4-H18 | III | n/a | By design and fail-closed: needs a deep reorg plus a fee-input change; a TEA is re-pinned by the verifier. | SPEC-05:182/213 |
| S4-H19 | III | n/a | By design: live unanchored contracts are evaluated at tip; the 0x07 anchor is the remedy. | SPEC-05:45/53/59 |
| S4-H20 | II | LOW | h_formation depends on whether the presenter supplies the anchor. The same verdict is ADMIT or WIRE_SIGNATURE. | `S4_H20_formation_evidence_presenter_choice.py` |
| S4-H21 | III | n/a | Fail-closed DoS that needs log_seal key compromise; no false admission. | SPEC-05:112/191 |
| S4-H22 | II | LOW | Same as S4-C5. | `S4_C5_S4_H22_provisional_gossip_embedding.py` |
| S4-H23 | II | LOW | Same as PC-05. | `PC_05_mode4_conclusive_allowlist.py` |
| S4-H24 | **I** | MEDIUM | `_check_log_authorship` costs O(N²) in the issuer's name updates. | `S4_H24_authorship_interval_quadratic_dos.py` |
| S4-C1 | II | LOW | Same as PC-11. | as PC-11 |
| S4-C2 | II | MEDIUM | Same as S4-H13. | as S4-H13 |
| S4-C3 | II | LOW | Four act-kind target bindings and unique `claim_id` exist only in SPEC-05, not in the schema or the SPEC-01 Step-8 list. | `S4_C3_step8_notary_bindings.py`; :3204-3219 |
| S4-C4 | II | LOW | Same as PC-05. | as PC-05 |
| S4-C5 | II | LOW | SPEC-01:252 says gossip is "embedded" in tickets; the closed schema cannot carry it, and the reference discards bad gossip. | `S4_C5_S4_H22_provisional_gossip_embedding.py` |
| S4-C6 | II | LOW | 0x07 authorship requires reusing the grant key, which `key-roles.json` forbids for chain transactions; the vectors do it anyway. | `S4_C6_contract_anchor_key_roles.py` |
| S4-C7 | II | MEDIUM | Same as S4-H05. | as S4-H05 |
| S4-C8 | II | LOW | Same as PC-14. | as PC-14 |
| S4-C9 | II | LOW | A `LogHeadSeed` without `denials_root` is schema-valid and crashes the reference (KeyError). | `S4_C9_logheadseed_schema_crash.py` |
| S4-C10 | II | LOW | SPEC-05:124's anchor-height rule names no refusal code; vectors pin CRED_ANCHOR_MISSING. | `S4_C10_anchor_before_activation_code.py` |
| PC-01 | II | LOW | `not_before_height >= 1` is enforced only in the reference's Step-8 hook, not in the schema or the SPEC-01 list. | `PC_01_contract_formation_height.py`; :3197-3198 |
| PC-05 | II | LOW | "8-code" is the stale draft.27 count; the actual Mode-4 set is 6. | `PC_05_mode4_conclusive_allowlist.py` |
| PC-11 | II | LOW | SPEC-05:172 (strict stop) conflicts with :162/:170(ii) (pre-TEA suffix); reference and vectors admit. | `PC_11_pre_tea_suffix.py` |
| PC-14 | II | LOW | RUNNERS.md:190 cites "SPEC-05:189"; the same-seq rule is at :204. | `PC_14_stale_line_reference.py` |
| N1 (new) | II (vector quality) | LOW | `d28-newer-reinstatement-across-epochs` never authenticates its gossip. | `S4_H16_gossip_cross_lineage_seq.py` |

### A.5 S5: journal, overlay, R8.5, sessions, migration, federation

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| S5-H01 | III | — | No double reservation found. Concurrent decisions go through an optimistic snapshot check; the losers get `JOURNAL_FENCED` or `UNCERTAIN` and write nothing. A replica sharing a stale witness is fenced. | `sv:2481-2533` (checks at :2491 and :2520), Step 5.6 `sv:20136-20153`. Threads: 155 trials × 16 at a 1 µs switch interval (2,480 requests) gave exactly 1 ADMIT and 1 reservation per trial. Shared-witness replica → `JOURNAL_FENCED`. |
| S5-H02 | III | — (LOW hardening) | (a) Both `recovery` and `boundary` raise the height cutoff via `max`, so grants with not_before in (H1, H2] are exhausted. (b)/(c) Unauthenticated non-clearing heights, a fence time in milliseconds, and `prev_write_token=0` are accepted, but only the operator can append these entries. | `sv:2294-2298`, `:2317-2322`, `:1826-1850` (only clearing appends are chain-checked), `:1787-1789`, `:1679-1684`. No verifier entrypoint appends `recovery`/`boundary`. |
| S5-H03 | III | — | Settlement lines copy `bucket_id` and `grant_id` from the stored reservation, and append enforces equality of the 8-field line key. | `sv:21945-21946`, `:1906-1944`. A recomputed `sec:` bucket is refused `WIRE_MEMBER`. |
| S5-H04 | III | — | Closing an expired session is admitted live and replays cleanly. | `sv:1883-1886`, `:22109-22115`, `:22238-22245`. Vectors `d24-fix12-m10-session-close-after-expiry-plus3600-admit` and `d28-close-without-quotas` with a restart added → ADMIT. A restart inserted after every step of all session/journal cases: no live-versus-replay divergence apart from seed-only state. |
| S5-H05 | III (reference) | — | `verify_migration` requires an explicit, confirmed Profile W spender. Bare absence, orphan-block hints, mempool spenders, shallow spends, wrong-outpoint or conflicting hints, and more than 256 hints are all refused. | `sv:23885-23925`. Vectors `d28-migration-bare-absence`, `d28-migration-inconsistent-hint`, `d28-migration-full-hint-map`, `d26m-s7-mig-*`, `d10-l1-migration-*`. The text contradiction is PC-02. |
| PC-02 | II | LOW | RUNNERS.md:277 still says confirmed `absent_from_utxo` is enough, which is stale draft.27 wording. SPEC-07:40, the vector and the reference refuse bare absence. | `PC_02_migration_absent_utxo.py` |
| **S5-H06** | **I** | **HIGH** | Draft.28 regression: a single-use grant used legitimately is permanently closed when the first copy to arrive has no usable `use_txid`. | `S5_H06_single_use_absence_closure.py` |
| S5-H07 | III | — | Not reachable in the reference: its in-process witness has no indeterminate CAS outcome. If its own delayed write lands, the journal fences itself (fails closed, liveness only). The witness wire protocol is still open (OQ-003). | `sv:1956-1974` (experiment) |
| S5-H08 | III | — | Completing a crash-left tail is a full semantic replay and applies the entry once. A store two entries ahead → `JOURNAL_LOST`. Boundary blocks are checked only on live append. `JOURNAL_LOST` after disabling a module is spec-mandated (CL-4). | `sv:1665-1677`, `:1703-1711`, `:1838-1850` |
| S5-H09 | II | LOW | `SESSION_INVALID` (registered non-closing) is returned together with a durable `SEAL_SPENT` closure, as SPEC-06 §5 requires. The closure survives mempool eviction. | `S5_H09_nonclosing_code_writes_closure.py` |
| S5-H10 | III | — | For `executor_ref` grants the Step 10c closure is committed only if the reference resolves the executor binding to this executor (checked out of order, read-only). `SEAL_SPENT` is returned in every case. | `sv:21057-21086` → `:19603-19676`; vectors `d26m-s7-grant-eref-*` |
| S5-H11 | II | LOW | (i)/(ii) Forged-issuer or foreign-executor requests write nothing, as SPEC-06 §6 requires, yet the closing code `SEAL_SPENT` is returned with no closure, against SL-ARCH-002, SPEC-02:322 and SPEC-06:150/161-162. (iii) A forged grant citing a 0x0b-compromised policy gets `WIRE_SIGNATURE`; the literal Step 7c order gives `CRED_ISSUER_CLOSED`. | `S5_H11_closing_code_without_closure.py`, `S5_H11iii_forged_grant_0x0b_refusal_code.py` |
| S5-H12 | II | LOW | The search, the cap and `matched_js` match a prose-only implementation. Only the depth-1 R8.5 check runs before the required-quota presence check, contrary to SPEC-06:69/175. | `S5_H12_depth1_r85_before_required_quota.py`; `ref:3710-3760` |
| S5-H13 | I | LOW | A 64-line reservation fits (65,056 B) but its settlement entry cannot (66,064 B), so the executed effect stays UNCERTAIN forever. | `S5_H13_unsettleable_reservation.py` |
| S5-H14 | III | — (LOW hardening) | `recorded_at` comes only from a receipt signed by the executor's own key. The per-quota-key watermark is spec-mandated (SPEC-06:227(c)). | `sv:21959`, `:2091-2095` |
| S5-H15 | III | — | (a) A restart without a recovery entry burns nothing, and a late receipt still settles. (b) Append and replay have no uniqueness rule for reservations, but the verifier blocks duplicates (hardening item). (c) Nothing refunds by `expires_at`. | `sv:2301-2315`, `:20136-20176`, `:2040-2090` |
| S5-H16 | III | — | First-redeemer behaviour is the documented bearer boundary (SPEC-06:200). A duplicate open → `INVOKE_REPLAY`; token reuse → `SESSION_INVALID` with zero writes. | `sv:22134`, `:22425-22436`, `:1889-1902`; vectors `d23-fix07c-*` |
| S5-H17 | III | — | By design: store loss is an attended, operator-handled event. For never-confirmed revocations, a verifier that lost its store is no weaker than a fresh one. | SPEC-06:223 |
| S5-H18 | III | — | Invocations and bearer uses apply the same rule: the maximum over the template capabilities the child capability narrows. | `sv:20343-20350`, `:23351-23358` |
| S5-H19 | II | LOW | (a) "one dedicated capability" is ambiguous; the reference requires exactly one. (b) The sort collation is unspecified, which changes journal heads. (c)/(d)/(e) are Class III. (f) is new, see §4. | `S5_H19a_…`, `S5_H19b_…`, `S5_H19f_…` |
| S5-H20 | III | — | For all 18 listed entrypoints and 8 extra writers, a forged caller credential produced 0 entries and 0 closures. | `_journal_decision`/`_publish_journal_decision` `sv:2536-2560`; vectors `d26m-s12c-preauth-*-zero-mut` |
| S5-H21 | III | — | (a) A close must verify under the root issuer's live `link.grant`, and ward roots are refused. (b) The written entry is deterministic. (c) `_mig_refuse` checks the destination acceptance before flushing. (d) The source-position lockout is spec-mandated and the operator can work around it by advancing the source journal past the old position. (e) Admission authority comes from grants and manifests, not from `migration-applied`. | `sv:22212-22229`, `:22282`, `:23637-23684`; a forged close → `WIRE_SIGNATURE` |
| L-01 | III | — (LOW hardening) | The fence time and boundary are operator inputs. A stale fence time of 1 clears at once and re-admits an already-executed invocation — but a new `journal_id` with no recovery entry at all does the same, so the operator is the trust anchor. | `sv:1826-1850`; experiment: stale → ADMIT, honest → `JOURNAL_FENCED` |
| L-02 | II | LOW | Authenticated observations are durable. A mempool revocation seen only during an unauthenticated request is not persisted and comes back after eviction, against SL-ARCH-011 and SPEC-02:305. | `L_02_unauth_observed_revocation_resurrects.py` |
| L-03 | III | — | The reference admits exactly when the literal search needs ≤ 4096 expansions; 4097 is refused, and running out of budget is a refusal. Shuffling groups or template capabilities never changes the verdict. | `ref:3640-3641`, `:3722-3760` |
| L-04 | III | — | The minimum risk class over the proof path (contract or unknown action → Class 1) is applied before authentication for open, extend and close. | `sv:22142-22150`, `:3766-3767`. `agent/tool` at 3601 s → `CHAIN_TIP_STALE`; `mail/read` at 5400 s → ADMIT. Vector `d26-fix16-fork6-session-open-risk-class2-4000s-admit`. |
| L-11 (S5) | I | LOW | Wrong JSON types in untrusted bundle, manifest or bearer fields raise exceptions instead of refusals (zero writes). | `L_11_untrusted_bundle_type_exceptions.py` |
| S5 contradiction #3 (S5-C3) | II | LOW | The runner-contract journal shorthand schema is looser than the canonical `JournalEntry`. | `S5_C3_journal_shorthand_schema_looser.py` |
| S5-NEW-01 | II | LOW | `multi_step_journal` step kinds that RUNNERS promises are not implemented by the reference runner. | `S5_NEW_01_msj_unimplemented_step_kinds.py` |

### A.6 S6: supply chain and release gate

| ID | Class | Severity | One-line verdict | Evidence |
|---|---|---|---|---|
| S6-H01 | I (CI config, depends on repo settings) | MEDIUM (HIGH if no `v*` tag ruleset and no reviewers on `production`) | Every protection (trusted-main pinning, `git tag -v`, ancestry check, gate) is a `run:` step inside the tag's own `release.yml`. The publish → deploy chain (local `uses: ./…`, `secrets: inherit`) is also defined only by files in the tag. | release.yml:3-6, 24-60, 350-358, 429-439; deploy-site.yml:15-31, 244-264; `S6H01_release_gate_defined_by_tag_resident_yaml.py` |
| S6-H02 | III | – | The trusted process never imports code from the tag (details in §3). The traces self-check is circular, but it runs only after the gate on a signed, main-ancestor tag. | speclint.py:36-46; nc_rpc_adapter.py:56-58; build_site.py:58-69; release.yml:31-36, 211-212 |
| S6-H03 | III | – | The site builder refuses symlinks; RC/final tags reject any symlink; the README/CHANGELOG promotion exception is exact-path and 100644-only. | build_bundle.py:104-132 (called at build_site.py:980); verify_rc1_gate.py:113, 1097-1125, 1363-1366 |
| S6-H04 | III | – | The real ref is created in the same `bash -e` step, and git resolves `$GIT_DIR/refs/seallink/trusted-main` before a shadow tag (tested: "ambiguous" warning, real ref wins). | release.yml:30; deploy-site.yml:55 |
| S6-H05 | II | LOW | The signed attestation does not bind the RC commit or tree. The same manifest qualifies a re-pointed RC with changed tools/floor files, and the final then promotes from it. | `S6H05_rc_tree_not_bound_by_attestation.py` |
| S6-H06 | II | LOW | Nothing binds a principal to a language: two Go principals, or swapped principals, pass the gate. | `S6H06_no_principal_language_binding.py` |
| S6-H07 | III | – | Every SSH key alias is rejected by comparing canonical key material. | §3 |
| S6-H08 | II (part 1) / III (part 2) | LOW | Part 1: the NDJSON can be rebuilt from the vectors alone (= L-12). Part 2: an `ok:false` row never reaches the gate, because speclint exits 1 first. | `L12_ndjson_derivable_from_vectors.py`; §3 |
| S6-H09 / C1 | II | MEDIUM | CONFORMANCE.md:53 and SPEC-02:68 contradict. The reference cold observer follows SPEC-02: no CHAIN_UNHEALTHY for a state-carrying seal spent beyond the 256-block window. | `S6H09_state_seal_scan_window_contradiction.py` (S2's independent `PC_06_…` agrees) |
| S6-H10 / C2 | II | LOW | Same finding as PC-09. | `PC_09_maturity_chain_tested_accepted.py` |
| S6-H11 | III | – | Strict floor loader; the weaker inline CI aggregate parser cannot be reached with a bad floor. | §3 |
| S6-H12 / C3 | II (schema) / III (gate) | LOW | Same finding as PC-10. Cross-version promotion and misclassified tags all fail closed. | `PC_10_rc_tag_grammar_schema_vs_gate.py` |
| S6-H13 | III (bounded review) | INFO | Observer credentials are separated; chain, txindex and peer checks hold; exact refusal codes are asserted. The nc28.0 binary is not hash-pinned. | run_traces_regtest.py:472-606, 617-635, 1234-1285; nc_rpc_adapter.py:905-933 |
| S6-H14 | I | LOW | `verify_cert_entry_proof` makes a durable closure and witness advance for a request whose statement authentication fails. The other 9 named entrypoints are defended or write only what the spec allows. | `S6H14_cert_entry_proof_preauth_closure.py` |
| S6-H15 | III | – | Schemas resolve only from a local registry with no `retrieve`; an unresolvable `$ref` raises `Unresolvable` (no network fetch). | verify_rc1_gate.py:952-963; seallink_verifier.py:174-180; speclint.py:1492, 3396 |
| S6-H16 | III | – | Literal and escaped placeholders and escaped labels are refused; the relabel round-trip is byte-exact. | verify_rc1_gate.py:353-361, 471-477, 1257-1261 |
| S6-H17 | II (schema) / III (gate) | LOW | The gate is strict. The schema's `GitCommitSha40` admits uniform values like `aaaa…a`, which CONFORMANCE.md:74 forbids. | `S6H17_repo_commit_uniform_schema_gap.py` |
| S6-H18 | II (coverage) / III (parsing) | LOW | The traces self-check misses registries the verifier loads at run time; a change to `actions.json` leaves it green. All SHA256SUMS parsers fail closed. | `S6H18_trace_provenance_registry_coverage.py` |
| S6-H19 | III | – | Any extra tracked or untracked file in the normative directories or `vectors/*.json` (dotfiles included) fails closed. | verify_rc1_gate.py:212-225, 268-339, 520-533 |
| S6-H20 | III | – | There is no `.gitattributes` at a44447f9; one added later would be caught by the whole-tree promotion diff; the gate and builders read the same work tree. | verify_rc1_gate.py:1062-1137 |
| S6-H21 / C7 | II (item f) / III (items a-e) | LOW | (f) is PC-20. (b) and (c) are latent only: heights are below 1e6, and the NDJSON is pure ASCII with no `<>&`. | `PC_20_runners_sample_order.py` |
| S6-H22 | II | LOW | For the same ChainView document, the vectors say CHAIN_UNHEALTHY, while SPEC-02 and the reference runtime say CHAIN_CLOCK_ERROR or CHAIN_OBSERVATION_VOID. | `S6H22_chainview_refusal_precedence.py` |
| S6-H23 | II | LOW | An omitted `external_witness` and the §2.0 default written out explicitly give different results (REFUSE/JOURNAL_FENCED vs ADMIT). | `S6H23_journal_cas_fence_default_witness.py` |
| S6-H24 / C4 / C5 / C6 | II | LOW | All five RUNNERS-prose vs runner-contract-schema divergences are confirmed. | `S6H24_runners_prose_vs_runner_contract_schema.py` |
| L-05 | II | LOW | Same finding as PC-09. | `PC_09_…` |
| L-06 | III (gate) / II (schema, = PC-10) | LOW | rc01, rc0, rc.0 and rc9-draft.1 are refused; rc1 + rc.1 fails closed; rc.10 ranks above rc9; substitutions are exact; draft detection is anchored; cross-version promotion is blocked. | verify_rc1_gate.py:57-60, 728-729, 774-787, 1232-1235, 1433-1434 |
| L-07 | III | – | Same as S6-H07. | §3 |
| L-08 | III | – | Same as S6-H11, plus the manifest note in §3. | §3 |
| L-09 | III | – | No tag-resident Python or pip runs before the trusted gate. The real problem (the workflow YAML itself comes from the tag) is S6-H01. | release.yml:18-160; deploy-site.yml:43-202 |
| L-12 | II | LOW | 4,870 rows matching the pinned `3a42474a…352e` digest, rebuilt from the vectors alone. | `L12_…` |
| PC-09 | II | LOW | The gate accepts `chain-tested` (following CONFORMANCE.md:76) although :70 requires `dual-impl`. | `PC_09_…` |
| PC-10 | II | LOW | The schemas accept rc01, rc0, rc.0 and mixed draft/rc tags; the gate refuses them. | `PC_10_…` |
| PC-20 | II | LOW | The §7.3 sample row order contradicts the §7.2 sort and the real output. | `PC_20_…` |
| S6-NEW-1 | I (depends on repo settings) | LOW–MEDIUM | Archived release assets are republished verbatim, checked only against their own sidecar hash. | `NEW1_archived_release_assets_not_bound_to_signed_tag.py` |
| S6-NEW-2 | I (outside S6: S2 / L-11 family) | LOW | `check_chain_observation` crashes with AttributeError on a non-dict `rebracket_tip`. | `NEW2_check_chain_observation_rebracket_crash.py` |
| S6-NEW-3 | I | MEDIUM | Archive discovery deploys signed RC/final tags that never passed `verify_rc1_gate`. | `NEW3_archive_republishes_ungated_rc_final_tags.py` |


## Appendix B: Lead verification log (Phase 2)

### Baseline (lead-run)
- Python 3.14.4 venv; hash-pinned tools/requirements-ci.txt installed with --require-hashes (rpds-py 0.20.1 built from its pinned sdist with PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 because 0.20.1 ships no cp314 wheel). jsonschema 4.23.0, referencing 0.35.1, attrs 24.2.0, jsonschema-specifications 2024.10.1.
- speclint --strict --require-jsonschema --emit-ndjson: 4870 rows / 11 suites, sha256 3a42474a893058bd87a7cc1458fff6cf7617586d8c76a7c3d791ef3ce733352e, PASS 0 errors, 0 ok:false (2m20s).
- --vectors-only NDJSON byte-identical (cmp OK); nc_rpc_adapter self_test PASS; verify_rc1_gate --self-test PASS; run_traces_regtest --self-check PASS; SHA256SUMS (traces-regtest, p2a-regtest) OK; build_bundle --check OK (sha256 ee485171...).

### S2-H06 (Class I, HIGH) -- lead re-verified
- PoC re-run: CONFIRMED (1.1 s). Linter: clean.
- Root cause independently confirmed: draft.27 bff3788:tools/nc_rpc_adapter.py:1222-1225 raised SPENDER_SCAN_LIMIT_EXCEEDED when require_spender_tx and the spender lay beyond the 256-block scan; draft.28 (3fc3368) removed it (a44447f9:tools/nc_rpc_adapter.py:1243-1245 comment "The consumer must still demand the spend body"), but tools/seallink_verifier.py:4094-4117 maps absent_from_utxo without a spend body to closing SEAL_SPENT + durable grant closure.
- Scan window anchored at seal creation (start_h = created_height; scan_end = start_h + 255): any T_use > 256 blocks (~43 h) after issuance without a correct use_txid => permanent closure. Spec permits omission of use_txid (SPEC-06:64) -> honest self-brick too.
- Fake node reviewed: faithful nc28.0 read-only shapes; public ColdNamecoinObserver ctor (dependency-injected callables) + build_chain_view; verifier public evaluate_single_use_seal; Part B via official vector d8-g7-05 fixture.

### S2 lane (lead re-run)
- PC-06, PC-07, PC-08, PC-12, PC-13, PC-19, S2-H02, S2-H15, S2-MINOR: all CONFIRMED (0.3-0.9 s each); linter clean.

### S5 lane (lead re-run)
- S5-H06 (merged with S2-H06, same root cause): CONFIRMED.
- S5-H13 (I LOW, issuer-self-inflicted unsettleable reservation), L-11 x2 (I LOW, unhandled TypeError/ValueError on wrong JSON types in untrusted bundle/manifest fields, zero writes): CONFIRMED.
- Class II LOW: PC-02, S5-C3, S5-H09, S5-H11 (i/ii + iii), S5-H12(.4), S5-H19a/b/f, S5-NEW-01, L-02: all CONFIRMED.
- tools/__pycache__ is a gitignored byproduct of running tools; removed before final commit; run_all uses -I -B.

### S1 lane (lead re-run)
- S1-NEW-01 (I, HIGH) CONFIRMED: n=19 -> 5.35 s, control 0.005 s, ~2.16x/key, ~33 h extrapolated at 32 keys. Root cause independently confirmed: draft.27 bff3788 `_check_group` bounded per-set enumeration (exhaustive n<=8; sizes 2 and n-1 for n>=9, matching SPEC-03:43); draft.28 010b1ca replaced it with `itertools.combinations(encoded, size)` over the UNION of all key sets for every size 1..32 (tools/seallink_verifier.py:4355-4377). Callers: name-value disjointness (:4431), resolve_role_policy (:4968), resolve_manifest (:5968). Large key sets come from presented role policies (manifest.role_policies / signatures.policy, ThresholdPolicy <= 32 keys) so the 520-B name-value cap is no obstacle.
- S1-H08 (I MED), S1-NEW-02 (II MED), S1-H01 (II MED), PC-04 (II MED), PC-03, S1-H09/H10/H12/H13/H15/H23, L-11: all CONFIRMED.

### S6 lane (lead re-run)
- All 17 S6-lane PoCs CONFIRMED.
- S6-H14 vs S5-H20 reconciled: verify_cert_entry_proof (tools/seallink_verifier.py:18745-18779) runs verify_set_entry(..., _persist_closures=True) BEFORE verify_statement; @_journal_decision -> _publish_journal_decision (:2536-2546) commits closures_only on ANY non-ADMIT, so a replayed genuine (statement, cert proof) pair with a forged device_proof forces a durable (truthful) closure + witness advance. S5-H20 therefore downgraded from III to I-LOW (merged with S6-H14).

### S4 lane (lead re-run)
- All 17 S4-lane PoCs CONFIRMED (S4-H24 ~10.8 s).
- S4-H01 (II, BLOCKER by the user's "hard SL-ARCH-010 contradiction" rule; reference+vectors safe): independently confirmed. draft.27 bff3788 SPEC-05:230(iii) "counts ... ONLY if the 0x0b transaction itself was confirmed strictly BEFORE introduction (inclusion_height < h_intro ...) ... A same-block ... or later ... break MUST NEVER convict an honest log"; draft.28 a44447f9 SPEC-05:239 "A confirmed 0x0b(role) cutoff at or before introduction invalidates the affected signing policy". Vectors pin strict rule: d25-d03-0x0b-same-block-at-h-intro-refuse (REFUSE CHAIN_FRAME_INVALID), d25-d03-0x0b-prior-block-at-h-intro-minus1-admit (ADMIT=conviction), d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse (REFUSE). Reference strict guard tools/seallink_verifier.py:5118-5122.
- S4-H10 (II, HIGH): independently confirmed. SPEC-05:218 defines no value for prev_record_id; only Mode 3(3c) (SPEC-05:237) implies content_addr(rec_a); fixture tools/build_draft20_suite.py:1700 builds the d20-gk reinstatement with object_id(rev1.payload) and that log backs positive ADMIT vectors (d20-fix15 catch-up). No issuer-facing helper in seallink_ref builds records (grep), so issuer-convention hazard, HIGH not BLOCKER.
- S4-H24 (I, MEDIUM), S4-H05/H13/H17 (II, MEDIUM), PC-01/PC-05/PC-11/PC-14, S4-C3/C5/C6/C9/C10, S4-H16/H20 (II, LOW): CONFIRMED.

### S3 lane (lead re-run)
- All 14 S3-lane PoCs CONFIRMED (<1 s each).
- S3-H02 (I, BLOCKER): independently confirmed. SPEC-04:195 Option B ("retain the committed binding JSON for each superseded childhood 0x0c binding whose unspent pre-trigger P2WSH has kind = unknown_unspent_spk ... Missing proof returns ORIGIN_STATUS_INCOMPLETE") + B_1-only Path-2 exemption; reference tools/seallink_verifier.py:8697-8711 applies the Option-B loop at EVERY non-autonomous promotion from a recovery-mode binding (post_trigger computed at :8694-8696 but not consulted) => childhood->childhood remedial recovery after honest key loss bricks the origin; automaton replays from scratch so every eval_h >= h_promo refuses. Mutated ChainViews validated: 0 chainview.schema.json errors (same as pinned base).
- PC-16 (II, HIGH): lead mutation experiment in a scratch git-archive copy: post_trigger computed from block_times[h_promo] (fallback h_r when absent) -> 0/849 origin-bearing security cases change and full speclint canonical NDJSON stays 3a42474a...352e (only error: archive/rule-inventory.md absent from the scratch extract). A strictly literal h_promo mutation without fallback flips 8 vectors only because fixtures omit block_times[h_promo] (data availability, not semantic pinning).
