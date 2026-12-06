<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I couldn't save `FINDINGS.md`: the harness blocks subagents from writing report files, so per the brief this message is the report. Every finding below has a PoC that prints `RESULT: CONFIRMED`. The main result: 7 canonical NDJSON rows (2 under F-01/F-02, 1 under F-10, 4 under F-03/F-06) can't be reproduced from the 41-file corpus under its natural reading. Separately, F-09 covers 7 `init_verifier` rows whose refusal code no file defines. You asked about row 2051: its canonical code contradicts the text (F-10).

## 1. Scope & method
- **Target:** tag `v1.0.0-draft.22` = `20750ef`, clean-room: I read no `tools/*.py` and no other implementation code.
- **Text read:** SPEC-03 §1–§4 (including the §3.1 statement rules and §6 root-cancel where referenced), SPEC-04 in full, SPEC-05 §1–§5 and §7. Also the SPEC-02 parts they reference (§2.2, §3.3, §5.2, §6.1), RUNNERS §2–§4, the registries (`object-types`, `opreturn-actions`, `refusal-codes`) and schemas (`manifest`, `common`, `runner-contract`).
- **Vectors:** one parse of `security-conformance.json` gave 1,001 cases on the 16 slice-F runners (`origin_status` 415, `assent` 118, `name_resolve` 103, `statement` 80, `notary_act` 78, `credential` 57, `termination` 38, others 112), plus 15 refusal-matrix cases and trace-02.
- **How outcomes were checked:** scripts re-derive the following from vector data plus text only:
  - 0x13 consent check (iii);
  - 0x0c target invariants;
  - `required(E)` quorums;
  - seal states;
  - `h_c` boundaries;
  - seal MTP vs `issued_at`.

  Where a vector's outcome looked doubtful, I diffed it against its sibling vector and grepped all 41 files for the rule it would need. I used the canonical NDJSON only to confirm that the finding rows are canonical (`ok:true`).
- **Helpers:** copied read-only from the draft.21 audit: `cl_ledger.py` (E2), `slschema.py` and `slcrypto.py` (E3).
- **Re-run:** `run_all_F.sh` writes `run_all_F.log`. All 10 PoCs print CONFIRMED (exit 0). `check_clean_and_prior_fixes.py` reports 7/7. `check_member_entry_budget.py` prints NOT-CONFIRMED, which there means the budget holds.

## 2. Verified clean
| Check | Evidence | Result |
|---|---|---|
| Task 3: `seallink-member-entry/1` ≤ 8,192 B | `check_member_entry_budget.py`: the byte-maximal schema-valid entry is **4,179 B** in JCS (64-char network, 2×255 NameStr, 15-key multisig owner policy and seal, 16×64-char roles). The maximal `MemberEntryProof` is 7,828 B; a typical one is about 3.9 KB, matching SPEC-03:92. The registry, SPEC-01:17 and SPEC-01:211 all say 8192; over the cap → `WIRE_SIZE` at Step 7 | Holds, with 4,013 B headroom |
| draft.21 H-5 (`d19-dec2c`) | CHECK H5/X13: the fixture was rebuilt. Exactly one consent input now comes from a `0x7100` update on b2_reg's name at 749450 < h_13 749500, so (iii) passes. The b2 lineage is absent from `names[]`, so (v) gives `ORIGIN_STATUS_INCOMPLETE`, matching the vector. `d17-dec2` has 0 qualifying inputs, so it is inert → ADMIT_AUTONOMOUS | **Fixed** |
| draft.21 M-7 | CHECK M7: the target FIRSTUPDATE `230952f1` spends NAME_NEW `6e266e07:0` with an identical trailing script | **Fixed** |
| draft.21 M-9 (text) | SPEC-04:209 now says "solely because … `unknown_unspent_spk`"; :210 lists non-self-funded targets and wrong `link.origin` as abort triggers | Text fixed; vectors still missing (F-04) |
| D22-FIX-11 `contact` event_class | SPEC-04:78 maps identity-link "(all `subject.relation` values)" to `contract_assent`. All 7 ward identity-link vectors use it (member-of 5, contact 2) | Clean |
| D22-FIX-03 / -17 0x13 vectors | A text-only evaluator of check (iii) reproduces all 9 rows (`d22-fix03-*` ×6, `d17-dec2`, `d19-dec2c`, `d19-mc3-v13-missing-b2nrec…`) | Clean, except the nVersion dependency in F-06 |
| Revision-denominated quorums | All 20 ADMIT ward envelopes have ≥ `max(min, ceil(num·rs/den))` approvals. Every `GUARDIAN_QUORUM_UNMET` row is explained by a revision mismatch, an event-class downgrade or the count, except the 2 rows in F-03. Pass 1 before Pass 2 is pinned by `d10-m6-…-pass1-inactive-beats-pass2-0x0b` | Clean |
| `0x0b` `h_c` cutoff | The exact `h_anchor == h_c` and `h_c − 1` boundaries are pinned for assent (`d9-b1-*`), notary (`d10-m1-*`), release (`d11-release-…-exact-hc`) and issuer_role (`bnd-0b-*`). The `h_c > inclusion` case gives `CHAIN_FRAME_INVALID`; a non-SIGHASH_ALL break is inert | Clean (credential gap: N3) |
| Credential §4.2 order (spot checks) | `d10-l1-credential-missing-anchor-before-persisted-closure`, `d16-b09-unregistered-network`, `d19-mc4-cred-revocable-wrong-seal-spk…` (`SEAL_UNAVAILABLE`), `d19-mc4-…-0x0a-spend-bad-witness`, `d10-l1-slnk-0x13-forward-only-at-hframe` (SPEC-02:268) | Consistent |
| Set/member/cert-entry codes | 44 REFUSE rows follow the SPEC-03:87 mapping (`MANIFEST_MISMATCH`, `WIRE_*`, `NAME_VALUE_INVALID`, `WARD_AUTONOMOUS_FORBIDDEN`, `SEAL_SPENT`) | Consistent |
| Task 4: seal-before-assent rule | SPEC-05:63 "created before parties sign" binds signers only; verifiers have no check and no refusal code. Of 137 contract and 62 framework (seal, assent) pairs: 195 have seal MTP < `issued_at`, 2 are equal (only in a REFUSE invocation row), and 2 are greater (F-05) | Signer-side rule only; no positive boundary vector |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| F-01 | HIGH | `d21-fix13-…-no-resurrect-refuse` (REFUSE / `ORIGIN_STATUS_INCOMPLETE`) needs a rule the text doesn't state; the text promotes B_2 → ADMIT_WARD | SPEC-04:209, :211; SPEC-03:43; RUNNERS:117; vectors :2501, :2502, :1432 |
| F-02 | HIGH | The code for a contract seal's state contradicts itself across files; 2 canonical rows pin `CONTRACT_SEAL_MISSING` where the owning text gives `SEAL_UNAVAILABLE` | SPEC-05:63, :73; SPEC-02:68, :292, :298; refusal-codes registry; vectors :1654, :2273 |
| F-10 | HIGH (meets the BLOCKER bar under the natural reading) | Row 2051 (your request): `ORIGIN_BINDING_INVALID` contradicts the Step-3 clearing rule, and what should follow is underdetermined | SPEC-04:251, :256, :258, :62; SPEC-02:151, :152 |
| F-03 | MEDIUM | No rule covers `guardian_approvals[]` for a non-ward origin; 2 rows pin `GUARDIAN_QUORUM_UNMET` | SPEC-04:99, :103–106, :149, :193; RUNNERS:149; vectors :1108, :1058 |
| F-04 | MEDIUM | 6 SPEC-04 §6/§6.1 MUST branches have 0 vectors (draft.21 M-9 and M-10 persist) | SPEC-04:209, :210, :243, :245 |
| F-05 | MEDIUM | The D22-FIX-17/18 claim "seal MTP ≤ `issued_at` in every positive or non-exempt fixture" is false, and the offending pair contradicts itself on MTP | RUNNERS:122; CHANGELOG:33; SPEC-02:68; SPEC-05:46; vectors :1721, :1722 |
| F-06 | MEDIUM | draft.21 M-6 was re-worded, not fixed: two positive verdicts rely on an nVersion rule the text doesn't have | RUNNERS:122; SPEC-02:51; SPEC-04:234–246; vectors :2022, :2697 |
| F-09 | MEDIUM | 7 `init_verifier` rows pin `ORIGIN_UNVERIFIED` for profile/module errors; the text defines that code only for issuer pins | RUNNERS:196; SPEC-02:38; vectors :1481…, :1871 |
| F-07 | LOW | The `origin_status` assertion values are undefined (43 assertions; draft.21 E2-10 persists) | runner-contract `expect_rebind_outcome` enum; RUNNERS:219 |
| F-08 | LOW | The RUNNERS §3.3 rows drift from SPEC-03:102 and from the registry | RUNNERS:166, :167, :158; SPEC-03:102 |

### F-01 (HIGH) — an unspent 0x0c target with an unknown owner script
**What the text says.**
- SPEC-04:209: an unspent self-funded SegWit FIRSTUPDATE "whose owner_policy is derived from its OP_NAME_NEW spending witness (or whose valid 22-byte P2WPKH / 34-byte P2WSH trailing scriptPubKey is unspent) MUST NEVER be aborted … solely because its owner_policy is unknown_unspent_spk".
- SPEC-04:211: "If ALL purely on-chain target invariants hold, the automaton unconditionally promotes".
- SPEC-03:43: key disjointness is checked across keys "observable on-chain and every key disclosed in the current verification context".
- RUNNERS:117: `names[]` is authoritative "even in minimal negative REFUSE snapshots that omit non-essential txs[] materialization".

**Scenario.**
- Rows :2502 (ADMIT_WARD) and :2501 (REFUSE) share the same target `230952f1:0`. In both it is self-funded, its owner policy is `unknown_unspent_spk` with a valid P2WPKH script, and the final B_2 JSON's key policy compiles to that script.
- The flattened diff between them has only three kinds of difference:
  - the REFUSE row's target value adds a `link.grant` key `08778dc6…`, which is disjoint from the disclosed owner key `cd4419…`;
  - its target FIRSTUPDATE and NAME_NEW transactions are not materialized in `txs[]`;
  - its block_time values differ.
- The vector note says "with unknown_unspent_spk and role key MUST fail closed". No paragraph in the 41 files states that rule.
- The missing transactions can't be the cause either: `d17-b02-…-aborted-admit` (:1432, ADMIT_WARD) has its target transaction absent from both `txs[]` and `absent_txids`.
- A verifier that follows the text promotes B_2 and returns ADMIT_WARD.

**PoC:** `poc_unknown_spk_promotion_underdetermined.py` → `RESULT: CONFIRMED REFUSE/ORIGIN_STATUS_INCOMPLETE … is not derivable … text-following promotion yields ADMIT_WARD`.

**Fix.** Either add to SPEC-04 §6 "an unresolved `unknown_unspent_spk` owner plus a role key in the target value → disjointness undecidable → `ORIGIN_STATUS_INCOMPLETE`", or re-pin the row to ADMIT_WARD. Materialize the fixture's transactions so the role key is the only difference.

### F-02 (HIGH) — contract-seal refusal codes
**What the text says.**
- SPEC-05:63: "CONTRACT_SEAL_MISSING on conclusive absence/mismatch; SEAL_UNAVAILABLE on inconclusive read".
- SPEC-02:68: "an omitted txid NOT listed in absent_txids is inconclusive and MUST fail closed".
- SPEC-02:292/298 list contract seals explicitly: "Creation tx unknown, unconfirmed, … → unavailable → SEAL_UNAVAILABLE".
- SPEC-05:73, on the `spend_txid` path: "confirmed … (CHAIN_FRAME_INVALID if not)".
- In the registry, `CONTRACT_SEAL_MISSING` ("absent, unconfirmed, or has mismatched ScriptPolicy", retryable false) and `SEAL_UNAVAILABLE` ("unconfirmed, has mismatched script, … inconclusive", retryable true) overlap.

**Scenario.**
- `d17-mut-contract-seal-missing-tx-refuse` (:1654, invocation runner): the seal transaction is not in `txs` and not in `absent_txids`. The text says inconclusive → `SEAL_UNAVAILABLE`.
- `d19-mc6-term-0x08-seal-missing-refuse` (:2273, termination runner): the seal transaction is `in_mempool` and unconfirmed. The text gives `SEAL_UNAVAILABLE` (SPEC-02:298) or `CHAIN_FRAME_INVALID` (SPEC-05:73).
- Both vectors pin `CONTRACT_SEAL_MISSING`. For other seal kinds the vectors follow SPEC-02: `d8-m3-missing-stop-coin-tx` and `branch-seal-depth-insufficient` → `SEAL_UNAVAILABLE`.
- The choice also flips the retryable flag, so a transient read becomes a permanent refusal.

**PoC:** `poc_contract_seal_code_mapping.py` → `RESULT: CONFIRMED 2 canonical vectors pin CONTRACT_SEAL_MISSING … where SPEC-05:63 + SPEC-02:68/298 give SEAL_UNAVAILABLE …`.

**Fix.** Write one state → code table for contract and framework seals, make SPEC-02 §6.1, SPEC-05:63/:73 and both registry descriptions match it, and re-pin the 2 rows.

### F-10 (HIGH; your request) — row 2051, `d19-mc3-awaiting-activation-unresolved-in-automaton-refuse`
**Decision from the text only:** the canonical `ORIGIN_BINDING_INVALID` is contradicted, and the correct outcome after activation is underdetermined.

**What the text says.**
- SPEC-04:251: `awaiting_activation` is "cleared ONLY by a confirmed owner-authored (SIGHASH_ALL, non-transfer) OP_NAME_UPDATE on b2_reg at h_act >= h_13 + delay_blocks … writing link.origin == origin_id".
- SPEC-04:256: "later h_act > h_13 + D executes in Phase 1". Also: "Subsequent post-activation owner-authored updates … MUST maintain consistent link.origin == origin_id (refusing conflicting alien link.origin with ORIGIN_UNVERIFIED)". Also: "While awaiting_activation == true, live admission refuses ORIGIN_BINDING_INVALID".
- SPEC-04:258: Phase 1 performs Step-3 activation for already-matured bindings.
- SPEC-04:62: "removing or altering link.origin in a later update NEVER unbinds".
- SPEC-02:151: a non-owner-authored update is inert.
- SPEC-02:152: a non-SIGHASH_ALL update suspends `writer_verified` "only until the next clean SIGHASH_ALL self-update".

**Scenario.**
1. The 0x13 at h_13 = 749500 with delay 144 matures at 749644. The B_2 invariant holds.
2. The final B_2 JSON is valid: `object_id` equals the `cand_id` `67e9a2e9…`; supersedes, seq, registration and delay match; the consent output `a655afcf:2` is spent by T_rebind.
3. At 749645, `54e2e517` (sighash 0x01, same script) writes `link.origin` equal to origin_id. Under Phase 1 this clears `awaiting_activation`.
4. Also at 749645, `9654561b` (sighash 0x02) is inert.
5. At 749650, `82ec5878` (a SIGHASH_ALL self-update writing `{}`) removes `link.origin` and restores `writer_verified`. The tip is 749800.

The canonical code needs `awaiting_activation` to still be true at the tip. No sentence in the 41 files re-arms it. Only an unstated "judge activation on the end-of-block effective value" reading keeps it true. Once it is cleared, the text gives two answers: ADMIT_AUTONOMOUS (SPEC-04:62, removal never unbinds) or REFUSE `ORIGIN_UNVERIFIED` (SPEC-04:256 by analogy, which is the Rust team's answer).

**PoC:** `poc_awaiting_activation_row2051.py` → `RESULT: CONFIRMED expected ORIGIN_BINDING_INVALID needs awaiting_activation==true at tip, but the owner-authored SIGHASH_ALL update at h_act=749645 > H=749644 … clears it …`.

**Fix.** State whether a later update in the same block can veto Step-3 activation. Define a refusal code for removing `link.origin` after activation, reconciling :62 with :256. Then re-pin row 2051.

### F-03 (MEDIUM) — guardian approvals for a non-ward origin
**What the text says.** SPEC-04:99 scopes the precedence to "While a subject is in ward status". In it, :103 maps a revision mismatch to `GUARDIAN_QUORUM_UNMET` and :104 Pass 1 maps a non-`active` slot to `GUARDIAN_INACTIVE`. SPEC-04:149 and :193 close all slots at State 4. RUNNERS:149 lists three possible codes with no rule for choosing.

**Scenario.**
- `d13-c2-stmt-adult-origin-guardian-approvals-refuse` (:1108):
  - the origin is emancipated (its sibling row ADMITs autonomously);
  - `guardian_context.revision` is 1, the same as the origin's, and there are no roster records, so the revision check passes;
  - Pass 1 then sees closed slots → `GUARDIAN_INACTIVE`;
  - the vector pins `GUARDIAN_QUORUM_UNMET`.
- `d13-mk-termination-…-autonomous-origin-refuse` (:1058) concerns an origin with no `guardian_policy`. Its code is reachable only by applying the ward precedence to a non-ward.

**PoC:** `poc_nonward_guardian_approvals_code.py` → CONFIRMED.

**Fix.** Add a SPEC-04 §3.3 rule for approvals presented for a non-ward subject, giving one explicit code ahead of Pass 1.

### F-04 (MEDIUM) — SPEC-04 MUST branches with no vectors
**Scenario.** I scanned 349 non-initial 0x0c recovery frames on the recovery chains of the origins each vector presents, plus 179 0x13 frames. Each of these six normative branches has zero vectors:
- (a) a self-funded target with a wrong or missing `link.origin`;
- (b) a target with non-minimal pushes;
- (c) a target positively absent or only in the mempool;
- (d) a target already in `seen_binding_regs`;
- (e) a frame delay in `[144, nr.delay_blocks)` with `nr.delay_blocks > 144`;
- (f) a non-UTF-8 b2_reg name.

This matches your re-run of `poc_x13_check_coverage`. Only the late-FIRSTUPDATE and non-self-funded aborts are pinned.

**PoC:** `poc_spec04_negative_coverage.py` → CONFIRMED.

**Fix.** Add one vector per branch.

### F-05 (MEDIUM) — false seal-chronology claim
**What the text says.** RUNNERS:122 and CHANGELOG:33 (D22-FIX-17/18) claim every positive or non-exempt fixture has contract/framework seal MTP ≤ assent `issued_at`.

**Scenario.**
- `d18-dec7b-…-within-block-time-slack-admit` (:1721, ADMIT, not exempt): the seal MTP is 1795218989 against `issued_at` 1795217200 (+1,789 s). Its twin at :1722 is +1,779 s.
- Both supply `anchor_time` 1795210000 for height 749990. The snapshot's own transaction at that height has MTP 1795219975 or 1795219995, and the seal at the lower height 749000 already has a larger MTP. That breaks SPEC-02:68's monotonicity.
- The REFUSE twin's verdict holds only when the runner input `anchor_time` is used instead of the snapshot's MTP.

**PoC:** `poc_seal_mtp_after_assent_claim.py` → CONFIRMED.

**Fix.** Regenerate the pair, and require `anchor_time` to equal the snapshot MTP at `anchor_height`.

### F-06 (MEDIUM) — draft.21 M-6 persists
**What the text says.** RUNNERS:122 reserves `allow_malformed_chain` "strictly for explicit negative … fixtures". The normative 0x13 inertness list (SPEC-04:241–246) has no nVersion condition; `0x7100` appears only as construction prose (SPEC-02:51, SPEC-04:234/238/239).

**Scenario.**
- `d19-mc3-v13-u13-version2-rejected` (:2022) is ADMIT_AUTONOMOUS and is the only positive row with `allow_malformed_chain`. Its tx13 is version 2 but has 1 qualifying consent input, so only an unstated nVersion rule keeps it inert.
- `d22-fix03-0x13-uoffer-non-name-version-rejected-admit` (:2697) is unflagged and contains an unmineable version-2 NAME_UPDATE. Its qualifying-input count is 0 with the nVersion filter and 1 without it.

**PoC:** `poc_m6_unmineable_positive.py` → CONFIRMED.

**Fix.** Add "tx13 or T_offer with nVersion ≠ 0x7100 → inert" to SPEC-04:241–246. Then either allow the flag on positive rows or convert both cases into negatives.

### F-09 (MEDIUM) — `init_verifier` codes
**What the text says.** RUNNERS:196 assigns `ORIGIN_UNVERIFIED` only to malformed issuer pins. SPEC-02:38 says profile defects fail closed with `CHAIN_MISMATCH`.

**Scenario.** 7 canonical rows that have no pins pin `ORIGIN_UNVERIFIED`; their notes say "MUST raise ValueError":
- the three `d17-mut-binding-profile-zero-*` rows (:1481…);
- `d19-mc1-init-bp-delay-over-max`;
- `d19-mc1-init-bp-max-hist-zero`;
- `d19-mc1-init-mods-missing-core`;
- `d19-mc1-init-mods-dict` (:1871).

**PoC:** `poc_init_verifier_codes.py` → CONFIRMED.

**Fix.** In RUNNERS:196, map every constructor validation failure to one stated code, or re-pin the profile rows to `CHAIN_MISMATCH`.

### F-07 (LOW) — undefined assertion values
**Scenario.** The `expect_rebind_outcome` enum and the free-string `expect_recovery_outcome` are used by 43 assertions: `rejected` 23, `promoted` 12, `cancelled_restored` 7, `intercepted_by_0x0c` 1. None of these values is defined in normative prose; SPEC-04 says "inert", not "rejected".

**PoC:** `poc_origin_assertion_vocab.py` → CONFIRMED.

**Fix.** Add a mapping table to RUNNERS §4.4.

### F-08 (LOW) — RUNNERS §3.3 drift
**Scenario.**
- RUNNERS:167 says "`0x08` capacity/end"; the registry assigns capacity/end to `0x09`, and `0x08` is CONTRACT_TERMINATION.
- RUNNERS:166 runs the foreign-verifier check before network/genesis; SPEC-03:102 runs it at stage (3), after them.
- RUNNERS:166 gives `DEVICE_UNAUTHORIZED` for a mismatched `trust_root_pin`; SPEC-03:102 gives `NAME_OWNER_MISMATCH`.
- RUNNERS checks `local_host_id` after branch verification; SPEC-03 checks it before.
- RUNNERS:167 still names implementation helpers.

RUNNERS:158 makes the SPEC authoritative, and no current vector discriminates these orderings.

**PoC:** `poc_runners_summary_drift.py` → CONFIRMED.

**Fix.** Regenerate both rows from SPEC-03:102 and SPEC-04 §6.

## 4. Notes (unconfirmed)
- **N1:** The rebuilt `d19-dec2c` fixture's b2_reg FIRSTUPDATE transaction (`3c11dd9d`) has no `version` field and is registrar-funded. Check (iii) is decidable from `txs[]` and check (v) from `names[]`; both natural evaluators still reach the vector's outcome.
- **N2:** The `d22-fix03-uoffer-*` fixtures contain a second FIRSTUPDATE of the already-active `id/alice-v2`, with no inputs. That's for slice D.
- **N3:** No credential row tests the exact `h_anchor == h_c` boundary; the same rule is pinned for the other runners.
- **N4:** There is no positive `root-rotate` statement vector.
- **N5:** SPEC-02:298 "SEAL_UNAVAILABLE (or CHAIN_DEPTH_INSUFFICIENT on shallow depth)" leaves the shallow-seal code open. The vectors are consistent with each other.
- **N6:** 211 of the 1,001 slice-F vector notes cite implementation line numbers instead of normative anchors (draft.21 E2-12 persists).
- **N7:** Your E2 re-run agrees with this slice. The x13-offer and 0x0c-abort-conflict PoCs flip (fixed); the x13 coverage PoC is folded into F-04.

## 5. Files created
All under `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/F-identity-origin-contracts/`:
- **Run script and log:** `run_all_F.sh`, `run_all_F.log`.
- **PoCs:**
  - `poc_unknown_spk_promotion_underdetermined.py` (F-01)
  - `poc_contract_seal_code_mapping.py` (F-02)
  - `poc_awaiting_activation_row2051.py` (F-10)
  - `poc_nonward_guardian_approvals_code.py` (F-03)
  - `poc_spec04_negative_coverage.py` (F-04)
  - `poc_seal_mtp_after_assent_claim.py` (F-05)
  - `poc_m6_unmineable_positive.py` (F-06)
  - `poc_init_verifier_codes.py` (F-09)
  - `poc_origin_assertion_vocab.py` (F-07)
  - `poc_runners_summary_drift.py` (F-08)
- **Checks:** `check_member_entry_budget.py`, `check_clean_and_prior_fixes.py`.
- **Scans:** `extract_cases.py` (+ `.log`), `scan_0x0c_targets.py` (+ `.log`), `scan_seal_mtp_vs_assent.py` (+ `.log`), `scan_unknown_unspent.log`.
- **Helpers:** `fcommon.py`, `casediff.py`, and `cl_ledger.py`, `slschema.py`, `slcrypto.py` (the last three copied from the draft.21 audit).
- **Scratch extract, outside the repo:** `/tmp/claude-1001/s/461165892664/scratchpad/F/fcases.jsonl.gz`.
