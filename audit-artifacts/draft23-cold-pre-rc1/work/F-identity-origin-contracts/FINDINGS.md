<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I found 1 BLOCKER, 5 MEDIUM and 2 LOW issues in slice F. The BLOCKER is a canonical row that contradicts a sentence draft.23 itself added. All 8 PoCs print `RESULT: CONFIRMED`, the regression script reports 13/13 checks holding, and the 6 scans run with exit 0.

# Slice F — `F-identity-origin-contracts` (SealLink v1.0.0-draft.23, clean-room)

## 1. Scope & method
- **Target:** `945e99c` (tag `v1.0.0-draft.23`).
- **Clean-room:** I read no `tools/*.py` or other implementation code. Beyond the corpus I used only the 41-file normative corpus, the vector data, the canonical NDJSON (for row numbers and diagnosis only) and the Go/Rust draft.23 `REPORT.md` files (prior claims only).
- **Text read:**
  - SPEC-03 in full, SPEC-04 in full, SPEC-05 §1–§4;
  - SPEC-02 §1.2, §2.2, §3.2–§3.3, §4, §5.2 and §6.1;
  - RUNNERS §2–§4;
  - `schemas/runner-contract.schema.json` (`PendingOverride`, assertion enums) and `registry/refusal-codes.json`.
- **Vectors:** one streaming parse of `security-conformance.json` gives 1,067 cases on 16 slice-F runners (`origin_status` 426, `assent` 122, `name_resolve` 106, `statement` 89, `notary_act` 80, `credential` 60, `owner_command` 46, `termination` 39, others 99).
- **Method:** text-only evaluators re-derive each outcome and compare it with the expected one:
  - `fobs.py`: `check_chain_observation` per SPEC-02 §2.2/§4;
  - `scan_0x13_consent.py`: 0x13 check (iii) under three readings;
  - `scan_step3_activation.py`: Step-3 activation;
  - `scan_guardian_assent_freshness.py`: SPEC-04:130 assent freshness;
  - `scan_contract_seal_codes.py`: SPEC-05:63 seal mapping.
- **Doubtful rows:** I diffed each against its sibling and grepped the whole corpus for a rule that would produce its code.
- **Re-run:** `audit-artifacts/draft23-cold-pre-rc1/work/F-identity-origin-contracts/run_all_F.sh` writes `run_all_F.log` in about 20 s, running everything sequentially in one Python process at a time.
- **Your triangulation request** (`d23-fix14-m21-policy-apply-wrong-statement-kind-refuse`) is answered in F-02: the canonical code is **not uniquely derivable**, and the literal text order gives `DEVICE_UNAUTHORIZED`.

## 2. Verified clean
| Check | Evidence | Result |
|---|---|---|
| **Task 1 / D23-FIX-09** (prior BLK-1) | `scan_chain_obs.py` / `.log`, `check_regressions_F.py` BLK-1. All 426 `origin_status` cases: 420 have tip_age 10 s, 3 have 5 s, 1 has 60 s, and the repaired row 1592 has **0 s** (`now = tip_first_sight = tip_header_time = 2000000200`). **Exactly 1 case exceeds the Class-1 bound of 3600 s:** `d23-fix09-origin-status-stale-tip-refuse` (vec:2779), at 5000 s, which expects `CHAIN_TIP_STALE`. 0 contradictions. The 8 `CHAIN_MISMATCH` rows are object-level network/genesis mismatches in the bundle (SPEC-02:39), not observation failures. The other 622 slice-F cases show 0 observation contradictions. | Text (RUNNERS:173 `check_chain_observation(risk_class=1)`, SPEC-02:179–188) matches every expected outcome. Row 1592 (`ORIGIN_STATUS_INCOMPLETE`) is derivable. |
| **Task 2 / D23-FIX-12** (prior BLK-5) | `scan_step3_activation.log`. Row 2051 was rebuilt: its `link.origin` update at 749645 is now sighash 0x02 (inert), so it never activates, and the `{}` renewal does not activate it either. While awaiting, admission refuses `ORIGIN_BINDING_INVALID` (SPEC-04:256). The new rows also derive: `d23-fix12-s3-…-admit` (vec:2780) activates at 749645 and the same-block 0x02 update is ignored; `d23-fix12-post-activation-alien-…` (vec:2781) gives the alien → `ORIGIN_BINDING_INVALID`. All 23 cases that expect promotion activate under the text. Of 24 `ORIGIN_BINDING_INVALID` rows: 6 are still awaiting, 1 is alien, and 17 fail for other stated reasons (final B_2 JSON fields, expiry/custody). | Consistent |
| **Task 3 / D23-FIX-02**: is the rule in normative text? | Yes: SPEC-04:244 (iii) parenthetical, plus RUNNERS:173 ("`T_offer` consent excluding `B_1` self-change / foreign-name decoy"). | Text present (vector quality: F-08) |
| **Task 3** consent re-derivation | `scan_0x13_consent.log` covers 160 cases with 0x13 frames. Reading N ("creating tx is 0x7100 and carries b2_reg's name with the matching SPK") and reading D (the D23 parenthetical) agree on inert vs. non-inert for all 160. Reading S ("must already be in b2's `names[]` lineage") is contradicted by `d19-dec2c` (vec:2…), so S is not the intended reading. All 5 `d23-fix02-*` rows are inert, i.e. `ADMIT_AUTONOMOUS`. | Derivable |
| **Task 4 / F-08** (missing `block_time` → `zero_authority`) | Text: SPEC-04:130 and RUNNERS:173. The 2 vectors (vec:2773, `d17-mut-ga-expires-eq-issued-refuse`) give `GUARDIAN_INACTIVE`. Freshness of all 177 other guardian records agrees with their outcomes. | Derivable (not isolated: F-07) |
| **Task 4 / F-09** (`retain_active` closure scoping) | Post-eff_h row (vec:2774, slot 1 = `halted`) follows the explicit SPEC-04:157 text. | Post-eff_h clean; at-eff_h → F-03 |
| **Task 4 / F-10a** (capacity/1 on guardian-less origin) | Vec:2776 (person origin, no `guardian_policy`) gives `ORIGIN_STATUS_INCOMPLETE` via SPEC-04:170 plus the status table at :54. | Derivable (non-isolation: F-07) |
| **Task 4 / F-10b** (root-cancel) | Covered: started_height = tip+2 → `MANIFEST_MISMATCH`; state `activated` → `MANIFEST_MISMATCH`; started_height = tip → ADMIT; −1 → `MANIFEST_MISMATCH` (SPEC-03:196). | Derivable (boundary gap: F-07) |
| **Task 5 / D23-FIX-06** | 8 vectors assert zero writes. The statement, owner_command and set_entry ones do catch a pre-auth `manifest-head` write. | 3/8 discriminating (F-05) |
| **H-7**: contract-seal code mapping | SPEC-05:63, SPEC-02:298 and both registry descriptions now agree. `scan_contract_seal_codes.log`: all 6 seal-code rows match; 3 more `SEAL_SPENT` rows come from persisted closures or other seals. | Fixed |
| **H-8** | Rows 2501 and 2502 now differ only by the `link.grant` role key, and the target txs are materialized. The rule is in SPEC-04:209 and SPEC-03:43. Only 2 vectors carry `unknown_unspent_spk` with a role key. | Fixed |
| **BLK-2**, semantic side | Row 2050: the B_2 FIRSTUPDATE now spends a NAME_NEW with an identical trailing SPK. The consent count is 1, the binding promotes and activates at 749670, and the bad final JSON gives `ORIGIN_BINDING_INVALID`. | Fixed |
| **M-13, M-18, M-20, L-7, M-6, prior F-05** | `check_regressions_F.py`, 13/13 PASS. | Fixed |
| Other draft.23 rows in this domain | All derive from text: d23-fix07b credential h_seg (vec:2751/2752), d23-fix14-m23 root-rotate/root-cancel/member-entry, d23-fix06-statement-spent-device-seal, d23-fix06-assent-expires-eq-issued. | Clean |
| Vector notes citing implementation | 0 of 2,813 notes cite `L\d{3,5}`, `seallink_*.py` or `tools/`. | Fixed |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| F-01 | **BLOCKER** | Two canonical `origin_status` rows pin `ORIGIN_BINDING_INVALID`. One contradicts the alien-`link.origin` sentence that draft.23 rewrote; the other has no rule at all. | SPEC-04:62, :209, :256; SPEC-02:151–152; vec:2643/2644 (NDJSON 2895/2896) |
| F-02 | MEDIUM (borderline) | The policy-apply wrong-kind row is not uniquely derivable: the literal order gives `DEVICE_UNAUTHORIZED`. The statement_id equality is still unvectored. | SPEC-03:193; RUNNERS:164, :171, :219; vec:2791 (NDJSON 3043) |
| F-03 | MEDIUM | The F-09 at-eff_h row asserts `contested_burned` for a slot whose only defect is a journal closure from an evicted halt. | SPEC-04:128, :130, :146, :157, :161; vec:2775 (NDJSON 3027) |
| F-04 | MEDIUM | `verify_contract_assents`: the order of party-coverage vs. semantic per-assent checks is unstated, and 2 rows (1 new) depend on it. | SPEC-05:41, :43; RUNNERS:227; vec:2796, :2106 |
| F-05 | MEDIUM | D23-FIX-06 zero-write vectors are vacuous for 5 of 8 entrypoints, and `issuer_role` has none. | CHANGELOG.md:13; SPEC-03:102; RUNNERS:208; vec:2746–2748, :2752, :2753 |
| F-06 | MEDIUM | Draft.22 M-17 persists: 6 SPEC-04 §6/§6.1 MUST branches still have 0 vectors. | SPEC-04:209, :210, :243, :245 |
| F-07 | LOW | The D23-FIX-07f vectors do not isolate their rules (F-08, F-10a, F-10b, duplicate guardian). | SPEC-04:130, :156, :170, :257–258; SPEC-03:196; vec:2773, 2776, 2777, 2819 |
| F-08 | LOW | The D23-FIX-02 vectors never meet the new precondition, are inert under every reading, and use name transactions that cannot exist on chain. | SPEC-04:244; SPEC-02:150; RUNNERS:173; vec:2725–2729 |

### F-01 (BLOCKER): alien `link.origin` on a B_1 lineage
**What the text says.**
- SPEC-04:62, rewritten by D23-FIX-12: "writing a conflicting alien `link.origin != origin_id` on an owner-authored update refuses `ORIGIN_UNVERIFIED` (or `ORIGIN_BINDING_INVALID` on post-activation `0x13` `B_2` lineages per `§6.1`)". Draft.22 had only "removing or altering `link.origin` … NEVER unbinds".
- SPEC-04:256 limits `ORIGIN_BINDING_INVALID` to B_2.
- SPEC-04:209 evaluates the initial-binding invariants at `h_bind` and "NEVER inspect[s] future updates".
- SPEC-02:151–152: non-owner-authored updates are inert, and a non-SIGHASH_ALL update "suspends `writer_verified` … only until the next clean `SIGHASH_ALL` self-update".
- The registry defines `ORIGIN_BINDING_INVALID` as "binding seal missing, out of height order, or registration already bound".

**Scenario.**
- `d21-fix28-orig-auto-conflicting-link-origin-refuse` (vec:2643):
  - `B_1 = id/alice-v1` is bound by a 0x0c at 749010, and its FIRSTUPDATE (749005) carries `link.origin = 19b9ea…`, which is the origin_id.
  - An owner-authored SIGHASH_ALL self-update at 749025 writes `link.origin = bfb236…`.
  - There is no 0x13 frame anywhere in the snapshot.
  - The text gives **REFUSE / ORIGIN_UNVERIFIED**; the canonical row (NDJSON 2895) gives `ORIGIN_BINDING_INVALID`.
  - The extra B_2 JSON in the bundle is not what drives the code: its sibling `…-auto-history-truncated-refuse`, with the same JSON, pins `ORIGIN_STATUS_INCOMPLETE`.
- Sibling `d21-fix28-orig-auto-non-owner-last-upd-refuse` (vec:2644, NDJSON 2896):
  - The latest B_1 update is sighash 0x02 with the same SPK, so it is inert.
  - No corpus sentence maps a non-writer-verified active B_1 to `ORIGIN_BINDING_INVALID` (I checked all 19 `ORIGIN_BINDING_INVALID` contexts).
  - The candidates are `ADMIT_AUTONOMOUS`, `NAME_WRITER_UNVERIFIED` or `ORIGIN_BINDING_INVALID`.
- Go and Rust both match both rows. So they implement a rule the text does not state.

**PoC:** `poc_alien_link_origin_b1_code.py` → `RESULT: CONFIRMED … SPEC-04:62 (D23-FIX-12 wording) gives ORIGIN_UNVERIFIED`.

**Fix.** If the reference behaviour is intended, make SPEC-04:62 say `ORIGIN_BINDING_INVALID` for every lineage. Also add "an active binding whose latest update is not owner-authored at `eval_h` → `ORIGIN_BINDING_INVALID`" to SPEC-04 §2.2/§6.1 and to the registry description. Otherwise, re-pin rows 2643 and 2644 and fix the reference.

### F-02 (MEDIUM, borderline; triangulation answer): policy-apply kind vs. host
**What the text says.**
- SPEC-03:193 numbers the equalities: "(1) issuer … [`NAME_OWNER_MISMATCH`], (2) `subject.host_id == target_executor` [`DEVICE_UNAUTHORIZED`], and (3) `statement_kind == "config-section"`, `object_id(…) == statement_id`, `body_sha256 == config_sha256` … `MANIFEST_MISMATCH`".
- The same sentence says omitting the paired config-section statement gives `MANIFEST_UNAVAILABLE`.
- RUNNERS:171 and :219 list host before kind, and RUNNERS:164 requires a "fixed order (returning the first refusal)".

**Scenario.**
- In vec:2791 the paired statement is `profile-section` with subject `{section_kind}`, i.e. no `host_id`. The issuer, statement_id and digest all match.
- Equalities (2) and (3a) both fail. The literal order gives **DEVICE_UNAUTHORIZED**.
- The canonical `MANIFEST_MISMATCH` (NDJSON 3043) needs an unstated "check the kind before reading kind-specific subject fields" rule.
- A third reading, "wrong kind = no config-section statement paired", gives `MANIFEST_UNAVAILABLE`.
- Sibling vec:2684 (config-section, wrong host) pins `DEVICE_UNAUTHORIZED`.
- Go and Rust both matched by checking the kind first, and Go raised the same question.
- M-21 residue: of the 10 policy-apply vectors, none isolates `object_id(paired) != arguments.statement_id`.

**PoC:** `poc_policy_apply_kind_host_order.py` → `RESULT: CONFIRMED … the text's numbered/listed order yields DEVICE_UNAUTHORIZED`.

**Fix.** State in SPEC-03:193 and RUNNERS:171/:219 that the `statement_kind` check comes first (`MANIFEST_MISMATCH`). Rebuild the row so that only the kind differs. Add a statement_id-mismatch vector.

### F-03 (MEDIUM): F-09 at-eff_h slot state
**What the text says.**
- SPEC-04:157 enforces closures with `observed_height <= eff_h(R+1)` when checking retain_active eligibility. Its only clue to the consequence is the contrast "as **halted** rather than misclassifying it as `contested_burned`".
- SPEC-04:130: "reserving `contested_burned` strictly for confirmed on-chain UTXO/script structural defects".
- SPEC-04:146: a journal `SEAL_SPENT` with no confirmed spend ("evicted/reorged halt") means `halted`.
- SPEC-04:128: closures are keyed by outpoint.
- SPEC-04:161: a roster that fails verification gives `ORIGIN_STATUS_INCOMPLETE`.

**Scenario.**
- In vec:2775, `eff_h = max(749000, 749600 + 144) = 749744`.
- Slot 1's active outpoint `90ba9f98:0` is unspent on chain (no spender, no `spent_by`, not `absent_from_utxo`). Its only defect is a journal closure observed at exactly 749744.
- The vector asserts `contested_burned`.
- The text gives `halted` (:146/:128) or roster failure (:161). Only the contrast clause in :157 implies the canonical value.

**PoC:** `poc_f09_evicted_halt_contested_burned.py` → CONFIRMED.

**Fix.** Add one sentence on what an ineligible `retain_*` entry becomes in R+1, with the roster otherwise valid, and reconcile it with :130.

### F-04 (MEDIUM): `verify_contract_assents` order
**What the text says.** SPEC-05:43 orders only "Per-assent **wire** validation … strictly before party coverage checks". Coverage refuses `CONTRACT_ASSENT_INVALID` (SPEC-05:41). RUNNERS §3.3 has no row for this entrypoint.

**Scenario.**
- New vec:2796 (D23-FIX-14): parties are [student-1 (ward), school-1], and only student-1's assent is present, self-signed. It pins `WARD_AUTONOMOUS_FORBIDDEN`.
- Old vec:2106: worker-1 is missing, and it pins `CHAIN_FRAME_INVALID`.
- An implementation that checks coverage first, which SPEC-05:43 permits, returns `CONTRACT_ASSENT_INVALID` for both.

**PoC:** `poc_contract_assents_coverage_order.py` → CONFIRMED.

**Fix.** Specify that full per-assent validation, in `parties[]` order, precedes the coverage check, and add a RUNNERS §3.3 row.

### F-05 (MEDIUM): D23-FIX-06 zero-write vectors are vacuous
**What the text says.** CHANGELOG.md:13 claims hardening across `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_issuer_role_at_height`, and others. SPEC-03:102 defers "ALL durable journal writes" until after authentication.

**Scenario.**
- Vec:2746/2747/2748 (assent, contract_assents, termination) and vec:2752/2753 (credential, notary_act) contain no write trigger at all:
  - no 0x0b frame and no mempool update;
  - an unspent contract seal, or an eternal or log_tracked object;
  - no manifest resolution and no origin bundle;
  - an empty journal seed.
- A verifier that persists closures before authenticating would still write nothing, so the assertion cannot fail.
- None of the 8 `issuer_role` cases supplies a journal.

**PoC:** `poc_preauth_zero_write_vacuous.py` → `CONFIRMED 5 of 8 …`.

**Fix.** Pair each forged signature with a trigger: a confirmed 0x0b on the signer, a spent contract seal, or an end record. Add an `issuer_role` vector that supplies a journal.

### F-06 (MEDIUM, persisting draft.22 M-17)
Over 349 recovery frames and 182 0x13 frames, each of these normative branches has **0** vectors:
- a self-funded target with a wrong or missing `link.origin`;
- a target with non-minimal pushes;
- a target that is positively absent or only in the mempool;
- a target already in `seen_binding_regs`;
- a 0x13 delay in `[144, nr.delay_blocks)`;
- a non-UTF-8 b2_reg name.

**PoC:** `poc_spec04_negative_coverage.py` → CONFIRMED.

**Fix.** Add one vector per branch.

### F-07 (LOW): D23-FIX-07f vectors do not isolate their rules
- **F-08:** both missing-`block_time` vectors also carry a stale assent: `[1700000000, 1700000100]` and `iat == exp`. Either fails freshness at every block time the snapshot allows (≥1795218905), so a verifier that substitutes `block_times[h]` or the tip MTP gets the same `GUARDIAN_INACTIVE`.
- **F-10b:** there is no started_height = tip+1 vector; the nearest is tip+2.
- **F-10a:** vec:2776 also carries a valid 0x13 that is promoted at 749644 and still awaiting activation (an independent `ORIGIN_BINDING_INVALID` cause). The canonical code depends on the height-ordered Phase-1 status event (SPEC-04:257–258), whereas RUNNERS:173 lists the 0x13 automaton before the 0x09 stage. Organization origins have no vector.
- **Duplicate guardian (vec:2819):** both slots `retain_active` the same outpoint `90ba9f98:0`. That violates SPEC-04:156 "at most once", which states no consequence.

**PoC:** `poc_d23fix07f_discrimination.py` → CONFIRMED.

**Fix.** Use fresh assents, a tip+1 boundary, a fixture without the 0x13, and two distinct activations.

### F-08 (LOW): D23-FIX-02 vector quality
- In all 5 `d23-fix02-*` rows, b2_reg is present (truncated) in `names[]`. So the new SPEC-04:244 condition "When `b2_reg` is missing from `names[]`" never holds.
- All 5 are inert under readings S, N and D alike.
- 4 of them use a 0x7100 NAME_UPDATE with no name input that sits outside every `names[]` lineage. That cannot exist on chain (SPEC-02:150).
- In the thief-decoy row, `names["id/alice-v2"].registration = 68c9026e:0`, but that FIRSTUPDATE output names `id/victim-b2`.
- No portable vector covers the CHANGELOG's `self_change_coinbase` case.

**PoC:** `poc_d23fix02_vectors.py` → CONFIRMED.

**Fix.** Model self-change with a change output from a real B_1 lineage update, with b2_reg absent from `names[]`, and add the coinbase case.

## 4. Prior-finding regression
| Draft.22 ID | Status | Evidence |
|---|---|---|
| BLK-1 (row 1592, observation) | FIXED | tip_age 0; text-check order holds; discriminating vec:2779 |
| BLK-2 (semantic side, row 2050) | FIXED | Self-funded flag matches the tx; derivable |
| BLK-5 / d22 F-10 (row 2051) | FIXED | Fixture rebuilt; SPEC-04:256 sentence; vec:2780/2781 |
| H-7 / d22 F-02 | FIXED | SPEC-05:63, SPEC-02:298 and registry aligned; 6/6 rows |
| H-8 / d22 F-01 | FIXED | SPEC-04:209 + SPEC-03:43; siblings differ only by role key |
| M-13 | FIXED | Closed `PendingOverride`; default stated at SPEC-03:196 |
| M-17 / d22 F-04 | NOT FIXED | F-06 |
| M-18 / d22 F-03 | FIXED | SPEC-04:99 rule (wording: Note N2) |
| M-20 / d22 F-09 | FIXED | RUNNERS:202 mapping; 18/18 rows |
| M-21 | PARTLY | 3 vectors added; statement_id still unvectored; kind vector not isolated (F-02) |
| L-6 / d22 F-08 | PARTLY | Order and codes now match SPEC-03:102 and `0x09` is fixed; `_check_journal` helper names remain (RUNNERS ×5, SPEC-03:147) |
| L-7 / d22 F-07 | FIXED | RUNNERS:225 vocabulary covers every value used |
| d22 F-05 (seal MTP after assent) | FIXED | The d18-dec7b pair uses anchor_time = snapshot MTP, seal MTP < iat, and a +7200/+7201 boundary |
| d22 F-06 (M-6 nVersion) | FIXED | SPEC-04:242/:244 rules; the positive row no longer sets `allow_malformed_chain` |
| d22 N3 (credential `h_anchor == h_c`) | NOT FIXED | No exact-boundary credential vector |
| d22 N4 (positive root-rotate) | FIXED | Vec:2787 |
| d22 N5 (shallow-seal code) | NOT FIXED | SPEC-02:298 still says "or `CHAIN_DEPTH_INSUFFICIENT`" for non-contract seals |
| d22 N6 (implementation-line notes) | FIXED | 0 remaining |

## 5. Notes (unconfirmed)
- **N1:** SPEC-02:38 maps an unregistered network to `CHAIN_MISMATCH`, while RUNNERS:202 maps "ANY constructor … failure" to `ORIGIN_UNVERIFIED`. This is a latent conflict; no vector exercises it.
- **N2:** SPEC-04:99 lists only "organization without `guardian_policy`" and "already-emancipated State 4 adult". Vec `d13-mk-termination…` (a person origin without `guardian_policy`) needs that list to be read as non-exhaustive. It is also unstated whether this check precedes precedence steps 1–3.
- **N3:** `CONTRACT_SEAL_MISSING` is `retryable:false` even for a seal creation tx that is only in the mempool (d19-mc6 termination row). This is consistent but a policy choice.
- **N4:** The schema enum for `expect_rebind_outcome` includes `"pending"`, which RUNNERS:225 does not define (unused).
- **N5:** `origin_status` has no exact 3600/3601 tip-age boundary vector.

## 6. Files created
All files are in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/F-identity-origin-contracts/`:
- **PoCs:**
  - `poc_alien_link_origin_b1_code.py` (F-01)
  - `poc_policy_apply_kind_host_order.py` (F-02)
  - `poc_f09_evicted_halt_contested_burned.py` (F-03)
  - `poc_contract_assents_coverage_order.py` (F-04)
  - `poc_preauth_zero_write_vacuous.py` (F-05)
  - `poc_spec04_negative_coverage.py` (F-06)
  - `poc_d23fix07f_discrimination.py` (F-07)
  - `poc_d23fix02_vectors.py` (F-08)
- **Checks and scans:** `check_regressions_F.py`; `scan_chain_obs.py`, `scan_0x13_consent.py`, `scan_step3_activation.py`, `scan_guardian_assent_freshness.py`, `scan_contract_seal_codes.py` and `scan_seal_mtp_vs_assent.py`, each with its `.log`.
- **Run script:** `run_all_F.sh` and `run_all_F.log`.
- **Helpers:** `fobs.py`, `fexplore.py`, `extract_cases.py` (+ `.log`). Copied from the draft.22 slice-F audit: `fcommon.py`, `casediff.py`, `cl_ledger.py`, `slcrypto.py`, `slschema.py`.
- **Scratch extract, outside the repo:** `/tmp/claude-1001/s/276296953222/scratchpad/F/fcases.jsonl.gz`.
