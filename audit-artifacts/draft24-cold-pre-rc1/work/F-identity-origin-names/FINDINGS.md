The `FINDINGS.md` write was blocked by the harness, so the complete report is below.

# Slice F — names, identity & custody, origin & guardianship, Tier-2 SPV (`v1.0.0-draft.24`, white-box)

I found 2 BLOCKER, 2 HIGH, 4 MEDIUM and 2 LOW issues.
- **PoCs:** all 10 print `RESULT: CONFIRMED` and exit 0.
- **Checks:** `check_clean_F.py` passes, and `check_f03_d23_regression.py` shows the draft.23 baseline.
- **Repo:** no tracked file was modified (`git status` shows only the untracked `audit-artifacts/`).

## 1. Scope & method

**Target and location**
- Target is `58ab5b5` (`v1.0.0-draft.24`).
- All scripts and logs are in `audit-artifacts/draft24-cold-pre-rc1/work/F-identity-origin-names/` (abbreviated `WD/` below).

**Text read**
- SPEC-04 in full.
- SPEC-02 §1.2, §2.2, §3, §4, §5.2 and §6.
- PROFILE-artifact-v1 §2–§3.
- SPEC-03:43 and SPEC-03:193.
- RUNNERS.md:130–134, :179 and :248.
- `schemas/profile-artifact.schema.json` (`NameHistoryCursor`, `Tier2NameHistoryPage`).
- `conformance/schemas/chainview.schema.json` (`ChainViewLineage`).
- The `tier2_name_history` branch of `schemas/runner-contract.schema.json`.
- The draft.23→draft.24 word diffs of every in-scope file.
- CHANGELOG D24-FIX-08, -09, -10 and -14.

**Code read (white-box)**
- `seallink_verifier.py`:
  - `verify_origin_and_status`: `_check_0x10_at_h`, `_validate_0x13_onchain`, the Phase-1 majority latch, 0x13 scheduling and the 16-attempt cap, and the F-17 ward block.
  - `_binding_history_ok_until`, `_owner_authorship_status`, `_classify_name_update_authorship`.
  - `verify_ward_approvals` and `_verify_backing_grant_chain`.
  - `resolve_name` (h_seg) and `_check_name_value_disjointness`.
  - `verify_tier2_name_history_page`.
- `nc_rpc_adapter.py`: `_find_spender_cold`, `_CONTINUATION_SEAL_KEYS`, and NAME_NEW hash20 matching.

**Method**
1. Extracted 2,032 slice cases once (`extract_cases.py` → `cases_F.json.gz`).
2. Drove `execute_security_case` on published fixtures and on single-field mutated copies (`fcommon.py`).
3. Rule-pinning check (`mutcheck.py`): replay an in-memory copy of the verifier with one draft.24 fix reverted. If no row flips, no canonical row pins that fix. No file is modified.
4. Draft.23 baseline: extracted tag `945e99c` with `git archive` into the scratchpad and replayed the same scenarios.
5. Re-ran 17 R23-3 PoCs. The copies are byte-identical to the originals except for the REPO_ROOT path.
6. Answered every lead request:
   - the CHANGED `d9-m5` row and the chainwork rows;
   - the 17th-rebind and m-of-n rows;
   - the peer-disputed rows 1075 and 2295;
   - the Tier-2 `at_height` and cursor-hash items.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| CHANGED row `d9-m5-0x10-missing-block-time-locked-out-promotes` (vec:613, NDJSON 918) | SPEC-04:217 changed from "failing closed as locked out if omitted" to "failing closed **`ORIGIN_STATUS_INCOMPLETE`** if omitted (`D24-FIX-08`)". Published fixture → REFUSE ORIGIN_STATUS_INCOMPLETE. Control with block_time < T → ADMIT_WARD. | The text mandates the flip (nits in N-2) |
| `d16-b09-…-insufficient-work-refuse` (vec:1308) and `d17-mut-t2-min-chainwork-plus1-refuse` (vec:1617) | PROFILE:57 accumulates work over `headers[1:]` only. d16-b09: work(all) 2199090366464, work(headers[1:]) 0, minimum 1. d17: work(all) 4, work(headers[1:]) 2, minimum 3. | Derivable. The new rule refuses both rows; the draft.23 all-headers rule admits both, which explains the go23 diff. |
| `d24-fix08-f18-17th-rebind-past-cap16-inert-admit` (vec:2848) | SPEC-04:247 (vi). The fixture has 17 consented `0x13`, 16 `0x10` cancels, and a 17th that is inert. | Derivable (ordering caveat in N-1) |
| `d24-fix14-f40-mofn-…` (vec:2860) | The pin equals H({m, sorted x-only keys}), not H(JCS(owner_policy)). | Reproducible only via the undefined `H_policy` → F-09(b). Both draft.24 peers pass. |
| `d24-fix10-b05` (header binding) and `d24-fix10-f19` (witness strip) | PROFILE:69 and :75 text present; the reference refuses both. | Clean |
| Post-break `0x0b` with `h_c < reg_h` (T-01) | SPEC-02:153/:268 and PROFILE:71; `d24-fix07-f13` admits. In the R23-3 poc_11 re-run, Tier-1 records no break and the Tier-2 frame is inert. | Clean |
| Prior d23 F-01 rows `d21-fix28-orig-auto-{conflicting-link-origin,non-owner-last-upd}-refuse` | Both are stated in SPEC-04:62 and the registry; the reference gives ORIGIN_BINDING_INVALID. | FIXED |
| M-8 rows (prior d23 F-06) | 6 `d24-fix08-m8-*` rows, each asserting `expect_active_name=id/alice-v1`. | FIXED, and discriminating |
| `either_of_2` isolation | A 2-of-2 branch `a` → CHAIN_SCRIPT_UNSUPPORTED. `arbiter_or_both` compiles. A 16-key multisig is refused. | Clean |
| F-02 re-verification at all ward call sites | Code at :9376 (assent), :15075 (termination), :15561 (statement), :17568 (backing grant), :20381 (federation). | Present (unpinned, see F-06) |
| NAME_NEW `HASH160(rand‖name)` | The adapter's byte order matches SPEC-02:51 and PROFILE:67. | Clean |
| Cold spend scan | Scan is bounded at 256 blocks. Only continuation seals raise; simple seals fall through to dual `gettxout` → `absent_from_utxo`. | Consistent with SPEC-02:68 (N-4) |
| `NameStr` on the `b2` target name | The reference regex equals the schema pattern (fullmatch). | Clean |
| trace-02 and trace-04 | Only the version string changed. All 10 assents satisfy the new window and TTL invariants. | Clean |
| R23-3 PoCs on draft.24 | 16 of 17 no longer reproduce. F-37's PoC still "PASS"es because it embeds a draft.23 text model; the reference behaviour now matches SPEC-04:157/:161. | See §4 |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| F-01 | **BLOCKER** | Row 1075 admits `first_error_height == h_13+D`, but draft.24 rewrote SPEC-04:265 to the strict `> cutoff` without flipping the row or the reference | SPEC-04:265 (d23 :264); vec:770, NDJSON 1075 |
| F-02 | **BLOCKER** | Row 2295's ADMIT relies on an unstated rule ("missing `prev_input` ⇒ custody break") that contradicts SPEC-02:150, :69/:137 and RUNNERS.md:130 | vec:1990, NDJSON 2295 |
| F-03 | HIGH | The 16,384-entry cap on every automaton lineage walk lets a hot B_1 key permanently brick 0x0c recovery; this is new reference behaviour in draft.24 | SPEC-04:213, :214, :246, :247, :258; SPEC-02:38 |
| F-04 | HIGH | The unknown pre-trigger SPK emancipation rule (R23-3 F-16) exists only in code | SPEC-04:193, :209; SPEC-03:43 |
| F-05 | MEDIUM | Guardian `link.grant` policy-key overlap → GUARDIAN_INACTIVE (R23-3 F-20#3) exists only in code | SPEC-04:86, :104 |
| F-06 | MEDIUM | Six draft.24 slice-F fixes are pinned by zero canonical rows | CHANGELOG.md:17–18 |
| F-07 | MEDIUM | The Tier-2 historical stop-at-`h_seg` rule cannot be expressed in the closed runner ABI (0/169 rows) | PROFILE:71; SPEC-02:153; RUNNERS.md:248; runner-contract.schema.json:6732 |
| F-08 | MEDIUM | CHANGELOG and the row note claim "earliest" `h_seg`; the text and reference use per-segment latest; the f11 row cannot tell them apart | CHANGELOG.md:19; vec:2842; SPEC-02:153 |
| F-09 | LOW | Text hygiene in the draft.24 edits (4 items) | PROFILE:59; SPEC-02:138; SPEC-03:43; SPEC-04:265; vec:2858 |
| F-10 | LOW | Same-height continuation requires a `block_hash` that the cursor cannot carry | PROFILE:68; profile-artifact.schema.json:130 |

### F-01 (BLOCKER): superseded-B_1 boundary flipped in the text only

**Anchors**
- SPEC-04:265 (draft.24): "requiring superseded `B_1` to satisfy strict `first_error_height > cutoff`".
- Draft.23 SPEC-04:264: "requiring superseded `B_1` to be complete strictly `< cutoff`", which is equivalent to `≥`.
- The edit is tagged D24-FIX-09 / F-19.

**Failure scenario**
- Inputs: `h_13=749600`, `D=144`, truncated B_1 with `first_error_height=749744` (exact equality).
- Draft.24 text → REFUSE ORIGIN_STATUS_INCOMPLETE. Both clean-room peers return this.
- Canonical row 1075 → ADMIT_AUTONOMOUS.
- The reference still uses `_binding_history_ok_until(nrec, deadline-1)`, i.e. `≥ h_13+D`. The draft.23 reference gives the same ADMIT.

**PoC:** `WD/poc_feh_cutoff_equality.py` → CONFIRMED.

| first_error_height | Reference verdict |
|---|---|
| 749743 | REFUSE ORIGIN_STATUS_INCOMPLETE |
| 749744 | ADMIT_AUTONOMOUS |
| 749745 | ADMIT_AUTONOMOUS |

**Fix:** Restore `first_error_height ≥ cutoff` in SPEC-04:265. That is sufficient, because cancels and intercepts are confined to `[h_13, h_13+D)` (SPEC-04:256). The alternative is to flip both the row and the reference.

### F-02 (BLOCKER): row 2295 depends on an unstated authorship precedence

**Anchors**
- SPEC-02:150: "an unresolved `unknown_unspent_spk` previous policy MUST fail closed `NAME_HISTORY_UNAVAILABLE` rather than silently returning `false`".
- SPEC-02:69 and :137: "NEVER `unknown_unspent_spk` when spent".
- RUNNERS.md:130: when a witness is present, "it is authoritative".

**Failure scenario** (`d19-mc3-b2inv-idx0-authorship-guard-rejected`)
- B_2's FIRSTUPDATE output is spent, yet it is labelled `unknown_unspent_spk`.
- The transfer omits `prev_input`.
- The materialized witness is `[DER…01, pk]`, and HASH160(pk) equals the FIRSTUPDATE program.
- Text reading (a), per SPEC-02:150 → ORIGIN_STATUS_INCOMPLETE. This is what Rust returns.
- Text reading (b), with the witness authoritative → an owner-authored pre-offer rotation, which promotes B_2. The reference itself then gives ORIGIN_BINDING_INVALID.
- Canonical ADMIT comes only from the order inside `_owner_authorship_status`. A missing `prev_input` returns "no" before the unknown-policy check. That yields `script_unsupported` + `custody_broken`, the rebind is rejected, and B_1 is admitted. Go returns ADMIT.

**PoC:** `WD/poc_b2inv_idx0_unresolved_prev.py` → CONFIRMED.

| Fixture | Reference verdict |
|---|---|
| Published | ADMIT_AUTONOMOUS |
| + `prev_input` with sighash [1] | REFUSE ORIGIN_STATUS_INCOMPLETE |
| + `prev_input` with sighash [2] | REFUSE ORIGIN_STATUS_INCOMPLETE |
| Coherent: FIRSTUPDATE policy = witness key, `prev_input` [1] | REFUSE ORIGIN_BINDING_INVALID |
| FIRSTUPDATE labelled `unsupported_script` | ADMIT_AUTONOMOUS |

**Fix:** Rebuild the fixture coherently, either as the Rust peer proposes or by labelling the output `unsupported_script`. Then specify in SPEC-02 §3.3 how a NAME_UPDATE without `prev_input` is classified, failing closed before any custody classification.

### F-03 (HIGH): the history cap turns a hot-key compromise into a permanent recovery brick

**Anchors**
- SPEC-04:258: "apply the consensus `max_name_history_entries = 16384` prefix bound consistently across every lineage walk".
- SPEC-04:214 (truncation inside `pending_rec` → INCOMPLETE) and :246 (v) (truncated `b2_reg` → INCOMPLETE).
- These contradict SPEC-04:213 ("MUST **NEVER** block … a valid `0x0c` recovery") and SPEC-04:247 ("a compromised hot `B_1` key can NEVER … brick `0x0c` emergency recovery").
- SPEC-02:38 says the cap is "**permanent**".
- D24-FIX-09 added the cap to `_binding_history_ok_until`.

**Failure scenario** (attacker holds B_1's hot owner key)
- (a) Push B_1 past 16,384 confirmed updates, so every later pending-0x0c window fails.
- (b) Prepare an attacker-owned B_2 with more than 16,384 updates in advance. Then one `T_offer` plus one consented `0x13` makes rule (v) fail closed at `H = h_13`. The automaton stops, and a disposer+arbiter `0x0c` intercept is never reached.

**PoC:** `WD/poc_history_cap_bricks_0x0c.py` → CONFIRMED. It uses the spec-sanctioned `max_history_steps` harness override.

| Scenario | Cap | Reference verdict |
|---|---|---|
| (a) `d19-dec3b-…` | 3 | ADMIT (recovery promotes) |
| (a) `d19-dec3b-…` | 2 | REFUSE ORIGIN_STATUS_INCOMPLETE |
| (b) intercept row + 2 B_2 updates | 4 | ADMIT (`id/alice-rec`) |
| (b) intercept row + 2 B_2 updates | 3 | REFUSE ORIGIN_STATUS_INCOMPLETE |

`WD/check_f03_d23_regression.log` shows the draft.23 reference ADMITs every one of these cases, so this behaviour is new in draft.24.

**Fix:** The cap must not fail closed inside recovery: an over-cap `b2_reg` should make the `0x13` inert, and an over-cap B_1 should forfeit the `0x10` veto rather than block maturity. Add one vector per variant.

### F-04 (HIGH): unknown pre-trigger SPK rule is code-only

**Anchors**
- SPEC-04:193 requires the emancipated policy to share zero x-coordinates with "any pre-trigger guardian update … or childhood `0x0c` owner policy". It says nothing about a hidden (`unknown_unspent_spk`) policy.
- The only unknown-SPK fail-closed rules (SPEC-04:209, SPEC-03:43) cover 0x0c targets that publish role keys.

**Failure scenario**
- Fixture: `d14-b10-emancipation-majority-exact-time-boundary-admit` plus one pre-trigger B_1 guardian transfer to an unspent 2-of-3 P2WSH that contains the adult key K_a.
- A text-literal verifier extracts no keys from the hidden policy and emancipates. The guardians then co-hold the adult key.

**PoC:** `WD/poc_unknown_pretrigger_spk_textgap.py` → CONFIRMED. The `mutcheck f16` run flips 0 of 434 rows.

| Fixture | Reference verdict |
|---|---|
| Published | ADMIT_AUTONOMOUS |
| Known disjoint policy | ADMIT_AUTONOMOUS |
| Known policy containing K_a | GUARDIAN_TRANSFER_PENDING |
| Same output labelled unknown | ORIGIN_STATUS_INCOMPLETE |

**Fix:** State in SPEC-04 §5.1 that an unknown pre-trigger or childhood-0x0c policy → ORIGIN_STATUS_INCOMPLETE until the policy is revealed. Add a vector.

### F-05 (MEDIUM): guardian policy-key overlap refusal is code-only

**Anchors**
- SPEC-04:86 and :104 require only distinct names, distinct registrations, and disjoint `sigs[].pk`.
- The reference also refuses any overlap between slots' `link.grant` policy keys. The CHANGELOG does not list this.

**Failure scenario:** In `d20-quorum-ceil-1of2-of-3-2-approvals-admit`, guardian 2's grant becomes `{"p":H(1-of-2{g1,g2})}` while the signers stay g1 and g2.

**PoC:** `WD/poc_guardian_policy_overlap_textgap.py` → CONFIRMED. The `mutcheck f20_3` run flips 0 of 1,324 rows.

| Fixture | Reference | Text |
|---|---|---|
| Published | ADMIT | ADMIT |
| Control `{g2, X}` | ADMIT | ADMIT |
| Overlap `{g1, g2}` | GUARDIAN_INACTIVE | ADMIT |

This is also a liveness risk for honest guardians whose policies share a key.

**Fix:** Either specify the rule and add a vector, or drop it from the reference.

### F-06 (MEDIUM): six draft.24 fixes are unpinned

**Anchor:** CHANGELOG.md:17–18 claims closure of R23-3 F-02, F-03, F-15, F-16, F-17 and F-20.

**Evidence:** `WD/poc_d24_fixes_unpinned.py` → CONFIRMED. Reverting any single fix flips no canonical row.

| Fix | Rows flipped |
|---|---|
| f02 | 0 / 431 |
| f03 | 0 / 434 |
| f15 | 0 / 434 |
| f16 | 0 / 434 |
| f17 | 0 / 1116 |
| f20_3 | 0 / 1324 |

A clean-room implementation that omits these fixes still reproduces 100% of the NDJSON.

**Fix:** Add portable negatives for each:
- a persisted guardian-slot closure in admit and session paths;
- a truncated `b2_reg` hiding a `0x10` before an intercept;
- the majority latch;
- an unknown pre-trigger SPK;
- a ward binding with alien `link.origin`, custody break, rotation or expiry;
- policy overlap.

### F-07 (MEDIUM): Tier-2 historical stop-at-`h_seg` cannot be expressed in the ABI

**Anchors**
- PROFILE:71 and SPEC-02:153 define historical `at_height` queries for Tier-2.
- RUNNERS.md:248 and the closed runner-contract inputs (:6732) omit `at_height`.

**Evidence:** 0 of 169 Tier-2 rows carry `at_height`. Adding it fails SecurityCase validation with WIRE_MEMBER. `tools/build_security_suite.py` nevertheless forwards `inp.get("at_height")`. Both peers raised the same gap.

**PoC:** `WD/poc_tier2_at_height_abi_gap.py` → CONFIRMED.

**Fix:** Add `at_height` and an `expect_stopped_at_h_seg` assertion to the ABI, plus a multi-page vector.

### F-08 (MEDIUM): the "earliest" h_seg claim is wrong

**Anchors:** CHANGELOG.md:19 says "locked `h_seg` to the earliest custody break" and the vec:2842 note says "locks to earliest break (749200)". SPEC-02:153 says each frame is judged by "`u_j`'s own segment".

**Evidence** (breaks at 749200 and 749220)
- The reference records `post_break_h_seg=749220`.
- A frame with `h_c=749210` is inert, i.e. per-segment latest.
- The row admits under both readings, because the log root (749000) precedes both breaks.

**PoC:** `WD/poc_hseg_earliest_claim.py` → CONFIRMED. Prior T-02 asked for a discriminating vector and did not get one.

**Fix:** Correct the CHANGELOG and the row note. Add a vector with `log_root_height ∈ [h_seg1, h_seg2)`.

### F-09 (LOW): text hygiene

**PoC:** `WD/poc_low_text_hygiene.py` → CONFIRMED.

- **(a) Dual refusal code.** PROFILE:59 says 1-header bridge pages "MUST refuse `WIRE_MEMBER` / `TICKET_PROOF_INVALID`". The schema keeps `headers.minItems: 1`, so WIRE_MEMBER is unreachable at Step 8. The reference gives TICKET_PROOF_INVALID. Three canonical 1-header rows expect TICKET_PROOF_INVALID.
- **(b) Undefined `H_policy`.** "canonical `H_policy(owner_policy)`" (SPEC-02:138) is defined nowhere, and SPEC-03:43 bans only 1-of-1 hashes. The reference also extends the check, unstated, to `either_of_2` and `both_of_2` owners.
- **(c) Private helper name.** SPEC-04:265 cites the private helper `_party_matches_actor`, which is new in draft.24.
- **(d) Mis-tagged row.** vec:2858 tags the H-9 witness-strip guard as R23-3 "F-19".

**Fix:** Use one refusal code, define `H_policy` in SPEC-03:43, replace the helper name with prose, and retag the row.

### F-10 (LOW): cursor cannot carry the block hash it is compared against

**Anchors**
- PROFILE:68 requires an "identical `block_hash`" on same-height continuation pages.
- The closed `NameHistoryCursor` has no hash field.
- The reference compares against the same page's headers, which is tautological after PROFILE:69. The Rust peer reports the same gap.

**PoC:** `WD/poc_cursor_block_hash_gap.py` → CONFIRMED.

**Fix:** Add `block_hash` to the cursor, or bind the check to the carried `trusted_checkpoint`.

## 4. Prior-finding regression

| Prior ID | Status @ d24 | Evidence |
|---|---|---|
| d23 F-01 | FIXED | SPEC-04:62 and the registry; both rows reproduce |
| d23 F-02 | FIXED | SPEC-03:193 order is now issuer → kind → host → id; a statement_id row was added |
| d23 F-03 | FIXED | SPEC-04:130 and :157 |
| d23 F-04, F-05 | N/A | Moved to slice E |
| d23 F-06 (M-17) | FIXED | 6 `m8` rows |
| d23 F-07 | PARTLY | The f08 row now has a fresh assent window; other items not re-checked |
| d23 F-08 | NOT FIXED | Same class as F-02 |
| T-01 | FIXED | — |
| T-02 | PARTLY | See F-08 |
| T-03 (HIGH) | FIXED | — |
| T-04 | FIXED | Duplicate `(issuer_pin, prefix)` entries forbidden; the winner at best_len is unique |
| T-05 | PARTLY | Issuer vector only; no notary vector |
| T-06, T-07, T-08, T-09, T-10 | FIXED | — |
| T-11 | FIXED (text) | — |
| R23-3 F-02, F-03 | FIXED but unpinned (F-06) | — |
| R23-3 F-04, F-05, F-11, F-12, F-13 | FIXED | F-11 carries the F-08 caveat |
| R23-3 F-14 | PARTLY | See F-07 |
| R23-3 F-15 | FIXED but unpinned (F-06) | — |
| R23-3 F-16 | PARTLY | Code only, see F-04 |
| R23-3 F-17 | PARTLY | A2 fixed; B is unpinned; A1 used the non-normative `expires_at_height` field (N-3) |
| R23-3 F-18 | FIXED | But F-03 reopens a hot-key brick |
| R23-3 F-19 | PARTLY | #4A fixed; #5b rewritten inconsistently, see F-01 |
| R23-3 F-20 | PARTLY | #2A fixed; #3 is code-only, see F-05 |
| R23-3 F-21 | #3c FIXED | #1, #2, #4b not re-checked |
| R23-3 F-37 | FIXED | Text now matches the reference |
| R23-3 F-40 | FIXED | #5a fixed via an undefined term, see F-09(b) |

## 5. Notes (unconfirmed / informational)

- **N-1, cap ordering.** The 16-attempt cap (vi) is listed after (v) and the missing-tx13 fail-close in SPEC-04:241–247. The reference applies the cap first. No row distinguishes the two orders.
- **N-2, CHANGED row.** In `d9-m5`, the tip MTP (1795219995) is below T, which already proves `cancel_block_time < T` because MTP is monotone. The new rule therefore discards available evidence. The row ID "locked-out-promotes" is also stale.
- **N-3, dead ChainView fields.** `ChainViewLineage.expired` and `expires_at_height` (chainview.schema.json:162–163) have no normative semantics and are ignored by the reference.
- **N-4, seal lists.** The simple vs state-carrying seal lists in SPEC-02:68 are non-exhaustive.
- **N-5, Phase-1 fail-close.** The reference's Phase-1 fail-close also covers an absent credible interval, with an unstated `not cap_at_h` exception.
  - Literal "reached/straddling" reading: 0 of 434 rows flip (`mutcheck3.log`).
  - Absent-interval-as-straddling reading without the exception: 3 `d19-mc3-em-state3-lockout-*` rows flip (`mutcheck2.log`).
- **N-6, `minimum_chainwork`.** It now means work beyond the anchor, so a 1-header terminal page can never satisfy any `minimum_chainwork > 0`.

## 6. Files created

All files are in `audit-artifacts/draft24-cold-pre-rc1/work/F-identity-origin-names/`; each script has a matching `.log`.

- **PoCs:**
  - `poc_feh_cutoff_equality.py` (F-01)
  - `poc_b2inv_idx0_unresolved_prev.py` (F-02)
  - `poc_history_cap_bricks_0x0c.py` (F-03)
  - `poc_unknown_pretrigger_spk_textgap.py` (F-04)
  - `poc_guardian_policy_overlap_textgap.py` (F-05)
  - `poc_d24_fixes_unpinned.py` (F-06)
  - `poc_tier2_at_height_abi_gap.py` (F-07)
  - `poc_hseg_earliest_claim.py` (F-08)
  - `poc_low_text_hygiene.py` (F-09)
  - `poc_cursor_block_hash_gap.py` (F-10)
- **Checks:**
  - `check_clean_F.py`
  - `check_f03_d23_regression.py`, which extracts the draft.23 tree to the scratchpad only
- **Rule-pinning tool:** `mutcheck.py`, with results in `mutcheck.log`, `mutcheck2.log` and `mutcheck3.log`.
- **Prior PoCs:** `r23_pocs/` holds 17 copied R23-3 PoCs, `run_r23_on_d24.sh`, its `.log`, and per-PoC logs.
- **Helpers and runner:**
  - `fcommon.py`
  - `extract_cases.py`
  - `cases_F.json.gz`, the 2,032-case extract
  - `run_all_F.sh`, which re-runs everything in about 20–30 minutes
