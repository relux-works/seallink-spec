<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). Lead note: D-01 category (f) includes d19-mc3-cand-fin-bad-owner-policy-refuse, which the lead showed IS load-bearing for a canonical row (see work/lead/peer/poc_peer_2050_selffunded_flag.py). -->

I wrote the checker and ran it over every ChainView in the 9 suites (2,573 snapshots). The D22-FIX-18 claim is false. 114 negative fixtures that do not carry `allow_malformed_chain` break 6 of the 9 invariants (a, b, c, d, f, i), and one positive breaks (h). For positive and UNCERTAIN snapshots the claim does hold in every other category. I have 7 findings (1 HIGH, 5 MEDIUM, 1 LOW) and no BLOCKER: none of the incoherences is shown to change a canonical NDJSON row. The harness refused to let me write `FINDINGS.md`, so this message is the full report and the lead needs to save it.

# Slice D — ChainView physics (`v1.0.0-draft.22`, `20750ef`), clean-room

## 1. Scope & method
- **Clean-room.** I did not read or run any of `tools/*.py` or other SealLink code. I worked only from the normative corpus and `vectors/*.json`:
  - `conformance/schemas/chainview.schema.json`;
  - SPEC-02 §1–§2.2, §3, §4, §5.2, §6;
  - SPEC-04 §6.1;
  - SPEC-05 §2.2–§2.3 and §6;
  - RUNNERS.md §2.3, §4, §5.2, §6, §7.
- **Namecoin source.** I fetched nc28.0 `src/script/names.cpp` and `src/names/main.cpp` read-only from GitHub into `/tmp/claude-1001/s/461165892664/scratchpad/dl-D/`. They were never executed, and they are byte-identical to the draft.21 copy.
- **Checker.** `physical_checker.py`, `pc_prims.py` and `cvload.py` are my own: CNameScript parser, ScriptPolicy compiler (matches 11/11 `script_policies` goldens), RFC 7396 merge, SLNK detection. `checker_selftest.py` injects one defect per category into a clean positive fixture; all 9 are detected and the untouched baseline is clean.
- **Snapshots (2,573):**

  | Source | Snapshots |
  |---|---|
  | security `inputs.chain` | 2,196 (583 positive, 1 UNCERTAIN, 1,602 REFUSE, 10 flagged) |
  | security step chains (`steps[]` 249, `pre_restart_steps[]` 4, `post_restart_steps[]` 7) | 260 (124 positive, 136 REFUSE) |
  | matrix | 75 |
  | trace states after `chain_patch` (trace-01 4, trace-02 8, trace-03 9, trace-04 4) | 25 |
  | ChainView schema negatives | 17 |

- **Scope classes:** positive = ADMIT\*; negative = REFUSE without the flag; exempt = `allow_malformed_chain: true`.
- **Timelines.** `timeline_checker.py` compares consecutive snapshots across the 72 step-array and trace timelines.

### What the gate exempts
- **The flag.** The exemption is `allow_malformed_chain`. RUNNERS.md:122 defines it and `runner-contract.schema.json:1813` (MatrixCase) and `:2953` (SecurityCase) declare it as a bare boolean.
- **Who carries it.** 10 security cases carry it: 9 REFUSE plus 1 positive. No matrix case does.
  - `d8-mk-h6-linkage-future-block-refuse`
  - `d17-bs4-orphan-issuance-block-hash-refuse`
  - `d19-mc1-tx-confirmed-height-gt-tip-refuse`
  - `d19-mc3-v13-u13-version2-rejected` (ADMIT_AUTONOMOUS)
  - `d19-mc5-utxo-cycle-path-txids-refuse`
  - `d19-mc5-fraud-anc-m2-same-seq-diff-sid-refuse`
  - `d19-mc5-fraud-anc-m3-same-seq-seal-desc-refuse`
  - `d19-mc5-lti-nonhead-same-seq-diff-sid-refuse`
  - `d19-mc5-fraud-anc-exact-budget-zero-refuse`
  - `d19-mc6-ial-linkage-after-anchor-height-refuse`
- **What "malformed" means.** The corpus only says "intentionally present a malformed/double-spending `ChainView`", plus the parenthetical list of 9 invariants. It never defines those invariants beyond their labels.

### REFUSE-scope split (your question)
Snapshots / distinct cases; there are 1,829 non-exempt REFUSE snapshots in total.

| Defect | Non-exempt REFUSE | `allow_malformed_chain` REFUSE |
|---|---|---|
| Double spend or `spent_by_txid` conflict | **32 / 32** | 5 / 5 |
| SPEC-02:68 MTP MUST (decreasing, conflicting values at one height, above tip MTP, `block_times` key above tip) | **226 / 222** | 1 / 1 |
| Any MTP defect incl. `floor((b−a)/6)` stall (claimed by README.md:88) | **1,736 / 1,689** | 9 / 9 |

- The totals line up with the old PoC's 227 and 1,745 exactly, and give 37 against its 36 for double spends (my definition differs slightly).
- So almost none of those REFUSE defects sit in malformed-chain negatives: only 5 of 37, 1 of 227 and 9 of 1,745 are flagged.
- Positive and UNCERTAIN snapshots show 0 in all three rows.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| a–g and i on 715 positive and 2 UNCERTAIN snapshots | `check_positive_scope_clean.py` | 0 in each; the only positive hit is (h), see D-01 |
| Self-funded FIRSTUPDATE parity on positive/UNCERTAIN snapshots | same | 2,694 checked: each has a NAME_NEW input with an identical trailing script; 0 violations, 0 unevidenced |
| draft.21 M-7 fixture `d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit` | same | repaired |
| draft.21 H-6 fixture `d20-fix34-seal-tx-same-block-funding-refuse` | same | frame now at `outputs["0"]`; no `opreturn_hex` left |
| (g) bare `opreturn_hex` without `outputs["0"]`, all 2,573 snapshots | `physical_checker.log` | **0**; 2 precedence fixtures have an `outputs["0"]` with a different script, one of them flagged |
| (e) literal claim: block, tx and name-update heights ≤ tip | same | 0 non-exempt, 1 exempt; 2 negatives have a `block_times` key above tip, which the literal claim does not cover |
| `vout 0` name + `0x0b` collisions | same | 0 |
| `prevout_script_pubkey_hex` vs the materialized previous output | same | 0 contradictions |
| `absent_from_utxo` explicit contradictions | same | 0 (omissions: see N-5) |
| **draft.21 M-12** | `poc_m12_lineage_vs_txs.py` | **fixed**: 0 present txs lack or contradict their lineage output (was 68). RUNNERS.md:117 now makes lineage records "authoritative for name-output history". 1,573 of 1,581 REFUSE and 6 of 574 ADMIT\* chains still omit lineage txs, which that sentence permits |
| draft.21 L-8: UNCERTAIN vector `d7-r1a-retry-while-unsettled-returns-uncertain`, and trace-03#step-2 | checker | clean: MTP stall fixed, FIRSTUPDATE txs present, bracket matches tip |
| draft.21 L-8: traces trace-01/03/04 | `timeline_checker.log` | clean; step arrays are still not (D-07) |
| draft.21 H-5 `d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete` | manual | rebuilt: its T_offer now spends `b2_reg` and the b2 lineage is missing, so ORIGIN_STATUS_INCOMPLETE follows from SPEC-04:244(v) |
| D22-FIX-06 text | SPEC-02:127, :136–138, :149–150 | present: empty tail is `unsupported_script` with `history_truncated=false`; registrar-sponsored reads are inert, or NAME_WRITER_UNVERIFIED under `require_writer`; a prior `unsupported_script` means non-owner-authored and `custody_broken` |
| The 7 D22-FIX-06 runner vectors | manual derivation | outcomes follow from the text |
| D22-FIX-03 vectors for fee UTXO, `h_offer == h_13`, and version | `poc_fix03_vector_isolation.py` | derivable from SPEC-04:238/244 and isolating (the version one is physically impossible, see D-02) |
| draft.21 M-8, its 4 classes | `poc_cnamescript_nop_only_run.py` controls | empty tail is now recognized as a name output (`unsupported_script`); nested-push, P2PK and truncated tails are explicitly classed `unsupported_script` (a documented, fail-closed choice). One new class: D-04 |
| Checker self-test | `checker_selftest.py` | 9 of 9 injected defects detected |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| D-01 | HIGH | The global physical-coherence claim is false: 114 non-exempt REFUSE fixtures and 1 positive break 7 of the 9 invariants | RUNNERS.md:122; CHANGELOG.md:32, :33; README.md:88; SPEC-02:68; SPEC-05:63 |
| D-02 | MEDIUM | The malformed-chain flag sits on a positive case, while 7 unflagged positives (5 new D22-FIX-03 vectors) contain name transactions Namecoin consensus forbids | RUNNERS.md:122; runner-contract.schema.json:1813, :2953; SPEC-02:51; SPEC-04:234, :238 |
| D-03 | MEDIUM | Two rules disagree on which field is authoritative for OP_RETURN scripts; `d14-b12` reproduces only under one of them | RUNNERS.md:117; SPEC-02:68; chainview.schema.json:220, :233; SPEC-05:172 |
| D-04 | MEDIUM | The SPEC-02 name-script grammar rejects OP_NOP-only drop runs that nc28.0 accepts, yet SPEC-02 says it implements nc28.0's grammar | SPEC-02:123, :127, :136; names.cpp:25, :34–36 |
| D-05 | MEDIUM | 3 of the 6 D22-FIX-03 vectors are inert for a reason other than the boundary they claim to pin; one asserts a vout-0 rule SPEC-04 does not have | SPEC-04:238, :244; CHANGELOG.md:18 |
| D-06 | MEDIUM | The D22-FIX-06 minimal-push and alternative-drop-form rules have no runner-level vector; the only vector on such bytes expects the opposite | SPEC-02:127, :138; CHANGELOG.md:21; RUNNERS.md §5.2 |
| D-07 | LOW | 17 unflagged step-array cases (39 transitions) still rewrite history that was already observed | SPEC-02:68; RUNNERS.md:179; CHANGELOG.md:7 |

### D-01 (HIGH) — the coherence claim is false
- **Anchors:**
  - RUNNERS.md:122: "Every positive, `UNCERTAIN`, and non-exempt (`allow_malformed_chain != true`) negative fixture obeys global `ChainView` physical-coherence invariants (`D22-FIX-18`: zero competing confirmed spends, valid `spent_by_txid`, zero `vout` name+`OP_RETURN` collisions, parent `confirmed_height <= spender`, exact `NAME_NEW == FIRSTUPDATE` trailing SPK on `firstupdate_self_funded == true`, zero bare `opreturn_hex` on positive snapshots, contract/framework seal MTP `<=` assent `issued_at`, active `blocks[bh] <= tip_height`, and tip-matched `observation_bracket`)".
  - CHANGELOG.md:33: "across ALL positive and non-malformed-chain negative fixtures".
  - CHANGELOG.md:32: "Systemically repaired all physically inconsistent / contradictory conformance fixtures".
  - README.md:88 adds "`MTP(11)` `floor((b-a)/6)`" to the gate.
  - SPEC-02:68: "every confirmed spend MUST satisfy `h_spender >= h_output`".
  - SPEC-05:63: the seal must be "created **before** parties sign `seallink-assent/1`".
- **Observed** (distinct fixture ids; full lists in `claim_violations_by_category.json`):

  | Category | Non-exempt neg | Exempt | Positive | Detail |
  |---|---|---|---|---|
  | a competing confirmed spends | **7** | 5 | 0 | 4 are duplicate registrations where two names share one FIRSTUPDATE outpoint: `branch-ward-duplicate-guardian-registration`, `d8-mk-credential-persisted-closure`, `d8-mk-notary-persisted-closure`, `d14-b05-certset-head-issuer-mismatch-refuse`. 3 are `d21-fix28-*`: B_1's name output `d5c8cf48…:0` is spent by lineage `updates[2]` at height 749025 and also by tx `bdea3ae8…` at height 749600 |
  | b `spent_by_txid` contradictions | **28** | 5 | 0 | In 25 the named spender's `inputs[]` do not include the outpoint. This includes the matrix rows `GRANT_ROW_INVALID` and `ORIGIN_STATUS_INCOMPLETE`; in the second, the evaluated `status_seal` `5ba98843…:0` names spender `b95481e8…`, which actually spends `f5615773…:0`. In 3 (`d21-fix28-*`) a different tx spends the output |
  | c vout collisions | **5** | 0 | 0 | the 4 duplicate registrations, plus `d14-b12` (see D-03) |
  | d parent height above spender height | **3** | 2 | 0 | `d19-mc2-issuer-custody-unavail` (update at 750002 spends one at 750005); `d19-mc3-em-state3-lockout-uncompilable-latest-owner` (749099 after 749100); `d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse` (seal at 749000 spends an output created at 749400) |
  | e heights above tip (literal claim) | 0 | 1 | 0 | supplementary: `block_times["749644"]` above tip in 2 negatives |
  | f self-funded flag without a matching NAME_NEW | **75** | 0 | 0 | the FIRSTUPDATE tx is materialized but its only input is a plain P2WPKH wallet UTXO; 70 of the 76 instances are 0x13 `b2_reg` registrations. This is also consensus-invalid (names/main.cpp:246–249) |
  | g bare `opreturn_hex` | 0 | 0 | 0 | — |
  | h seal MTP after assent `issued_at` | 1 | 0 | **1** | `d18-dec7b-historical-assent-within-block-time-slack-admit`: seal `5966309e…` has MTP 1795218989, after `issued_at` 1795217200 (+1,789 s); its REFUSE twin is +1,779 s |
  | i bracket does not match tip | **6** | 0 | 0 | all are CHAIN_OBSERVATION_VOID tests by design, including the matrix row; none is flagged |

  In total 114 non-exempt negatives and 1 positive break at least one claimed invariant.
- **Failure scenario:** a clean-room team that treats RUNNERS.md:122 as a fixture guarantee will flag or reject 115 fixtures the corpus says are coherent. Either the gate does not test what it claims, or it exempts by a criterion the corpus never states.
- **PoC:** `poc_coherence_claim_false.py` → `RESULT: CONFIRMED 115 non-exempt fixtures (incl. 1 positive) violate invariants RUNNERS.md:122 / D22-FIX-18 claim they all obey` (exit 0).
- **Fix:** repair the 115 fixtures, or flag the by-design ones (for example the 6 VOID tests). Define each invariant precisely in RUNNERS §2.3, and narrow the CHANGELOG/README wording to what the gate actually covers.

### D-02 (MEDIUM) — flag on a positive; impossible name txs in unflagged positives
- **Anchors:**
  - RUNNERS.md:122: "`allow_malformed_chain: true` is reserved strictly for explicit negative defense-in-depth fixtures".
  - SPEC-02:51: name transactions use version `0x7100`.
  - SPEC-04:234: "(`nVersion = 0x7100`, max 1 name-input and max 1 name-output per transaction)".
  - nc28.0 `names/main.cpp`: :141–150 (a non-name tx may not carry a name output), :190–193 ("Name update has no previous name input"), :246–249 (FIRSTUPDATE input must be a NAME_NEW), :283–286 ("NAME_FIRSTUPDATE on existing name").
- **Observed:**
  - **Flag on a positive.** `d19-mc3-v13-u13-version2-rejected` is ADMIT_AUTONOMOUS and carries the flag. Its note calls it "malformed-chain ... version=2". This is how draft.21 M-6 was closed.
  - **Same premise, no flag.** The new positive `d22-fix03-0x13-uoffer-non-name-version-rejected-admit` relies on exactly the same thing (T_offer `86ba46c1…` is version 2 and carries a NAME_UPDATE) and is not flagged.
  - **7 unflagged positives** contain transactions no Namecoin chain can hold:
    - NAME_UPDATE or FIRSTUPDATE outputs whose tx spends only a wallet UTXO (`fee24340`, `76cdc779`, `5cfa2ae2`, `a2a59d45`, `cb982760`, `62e6730e`, `bbce9ec0`, `7d95309b`, `ea315d5e`, `bbc40f6a`);
    - a second FIRSTUPDATE of the still-live name `id/alice-v2`;
    - the version-2 name tx above.
  - 5 of these 7 are the new D22-FIX-03 vectors.
  - The 9 listed invariants leave out consensus facts the corpus itself states, so a clean-room team cannot tell which fixtures are meant to be malformed.
- **Failure scenario:** that vector's note gives the version as its only reason for rejection. With a valid version, its T_offer would qualify under SPEC-04:244(iii): it spends `b2_reg` `cba29bfe…:0` and `h_offer` 749450 is below `h_13` 749500. So a published ADMIT_AUTONOMOUS / "rejected" outcome rests on a transaction no adapter can ever see.
- **PoC:** `poc_malformed_flag_positive_misuse.py` → `RESULT: CONFIRMED 1 positive case uses the negative-only malformed-chain flag while 7 unflagged positive fixtures (5 new D22-FIX-03 vectors) rest on name txs no Namecoin chain can contain` (exit 0).
- **Fix:** add the name-tx consensus facts to the invariant list:
  - version 0x7100;
  - at most one name input and one name output;
  - an update spends a name output of the same name;
  - a FIRSTUPDATE spends a NAME_NEW at least 12 blocks deep;
  - no second live FIRSTUPDATE of the same name.

  Then either move the version-2 tests to flagged negatives, or explicitly allow the flag on positives in RUNNERS.md:122.

### D-03 (MEDIUM) — conflicting OP_RETURN authority rules
- **Anchors:**
  - RUNNERS.md:117: `outputs` "is authoritative for ALL monetary value ... and transaction `script_pubkey_hex` extraction".
  - SPEC-02:68: "`OP_RETURN` extraction precedence on `ChainViewTx` is strictly `opreturns[] > 6a outputs{} > deprecated opreturn_hex`"; the schema says the same at chainview.schema.json:220 and :233.
  - SPEC-05:172: "`vout 0`: ALWAYS zero-value `SLNK 0x14 LOG_CHECKPOINT` `OP_RETURN`".
- **Failure scenario:** `d14-b12-0x14-opreturn-at-vout1-refuse` expects CHAIN_FRAME_INVALID ("0x14 ... placed at vout != 0").
  - Tx `2049d23f…` has `outputs{}` with the 0x14 frame at vout 0 and a P2WPKH at vout 1, while `opreturns[]` puts the same frame at vout 1.
  - Under RUNNERS.md:117 the frame is at vout 0, as SPEC-05:172 requires, so the stated cause of the refusal disappears. Only the SPEC-02:68 precedence reproduces the row.
  - Vout 1 is described with two different scripts. Only 2 fixtures in the whole corpus use `opreturns[]`.
- **PoC:** `poc_opreturns_vs_outputs_authority.py` → `RESULT: CONFIRMED d14-b12-0x14-opreturn-at-vout1-refuse expects CHAIN_FRAME_INVALID only if opreturns[] (frame at vout [1]) overrides outputs{} (frame at vout [0], as SPEC-05:172 requires); vout [1] is described with two different scripts` (exit 0).
- **Fix:** in RUNNERS §2.3, defer OP_RETURN extraction to the SPEC-02:68 precedence and limit "authoritative" to values and non-OP_RETURN scripts. Make the fixture consistent.

### D-04 (MEDIUM) — CNameScript grammar is not nc28.0's
- **Anchors:**
  - SPEC-02:123: parsers "MUST implement Namecoin Core `nc28.0`'s `CNameScript` consensus prefix grammar".
  - SPEC-02:127: the drop run must contain "**at least one** `OP_DROP` or `OP_2DROP` (distinguishing ... `P2A`, `P2TR`, `OP_NOP`-only scripts, and bare multisigs)".
  - SPEC-02:136: "Observed consensus-valid name outputs MUST NEVER set `history_truncated = true`".
  - nc28.0 `names.cpp`:25 `if (opcode == OP_DROP || opcode == OP_2DROP || opcode == OP_NOP) break;` and :34–36 skip the run.
- **Failure scenario:**
  - `53 08"id/alice" 02"{}" 61 0014<20B>` is a valid NAME_UPDATE to nc28.0 (address P2WPKH, standard, mineable by the name owner). The SPEC-02 grammar says it is not a name output at all.
  - The corpus never says how an adapter should treat such an entry in name history. Implementations can diverge, and treating it as truncated contradicts :136; anyone holding the name key could then permanently break resolution with one update.
  - The stated reason for the rule is not needed: P2A, P2TR and bare multisig already fail nc28.0's parse (the PoC checks this).
  - No vector exercises the case.
- **PoC:** `poc_cnamescript_nop_only_run.py` → `RESULT: CONFIRMED SPEC-02:127 rejects an OP_NOP-only drop run that nc28.0 CNameScript (names.cpp:25,34) accepts as a NAME_UPDATE; handling of such observed outputs is unspecified and no vector covers it (0 vector hits)` (exit 0).
- **Fix:** accept nc28.0's run exactly and treat it like the other alternative drop forms. Add vectors.

### D-05 (MEDIUM) — D22-FIX-03 vectors do not isolate their boundaries
- **Anchors:**
  - SPEC-04:238: the T_offer is "(`nVersion = 0x7100`) on `B_2.registration` confirmed strictly at **`h_offer < h_13`**", and its consent output is "locked strictly to `compile(B_2.owner_policy)`".
  - SPEC-04:244(iii).
  - CHANGELOG.md:18.
- **Observed** (the PoC checks each textual condition separately):
  - `…ptx-at-exact-h13-inert-admit` claims to pin `h_offer < h_13`, but its consent candidate is also not on `b2_reg`.
  - `…ptx-diff-trailing-spk-inert-admit` claims to pin the spk-equality rule, but its candidate is also not on `b2_reg`.
  - `…ptx-no-vout0-inert-admit` claims "NAME_UPDATE at vout 1 and no vout 0 stays inert", a rule SPEC-04 §6.1 does not contain. Its candidate is also not on `b2_reg` and fails the spk rule.
  - In all three, the candidate is a NAME_UPDATE of `id/d22-13e-a`/`-b` with no name input, so it is never "on `b2_reg`". An off-by-one in `h_offer`, or a missing spk check, would still pass them.
- **PoC:** `poc_fix03_vector_isolation.py` → `RESULT: CONFIRMED 3/6 D22-FIX-03 vectors are inert for a textual reason other than the boundary they claim to pin (1 pins a non-textual vout-0 rule)` (exit 0).
- **Fix:** rebuild these three around a T_offer that genuinely spends `b2_reg` and fails exactly one condition. Drop the vout-0 claim, or add the rule to SPEC-04:238.

### D-06 (MEDIUM) — D22-FIX-06 minimal-push and drop-form rules untested at runner level
- **Anchors:**
  - SPEC-02:138 (owner-authored): "`CHAIN_SCRIPT_UNSUPPORTED` on non-minimal pushes or pushes `> 1023` bytes; alternative consensus drop forms ... with minimal pushes and valid SegWit v0 `<trailing_script_pubkey>` remain valid". Non-minimal pushes on non-owner updates are "strictly inert".
  - CHANGELOG.md:21: "tracked `minimal_pushes` enforcing `CHAIN_SCRIPT_UNSUPPORTED` on owner-authored non-minimal updates".
  - RUNNERS.md §5.2 does not say which parse mode `namecoin_prefix_scripts.negative[]` uses.
- **Observed:**
  - Across all 18,470 runner-level name scripts (every ChainView lineage plus the 137 name outputs in Tier-2 raw txs), none has a non-minimal push and none has an alternative drop form with a SegWit tail.
  - The 1024-byte vectors hit the "> 1023 bytes" rule with a minimal PUSHDATA2, not the non-minimal rule.
  - The identical bytes `5308…027b7d7575 0014…` are expected to PASS as `consensus_raw_positive#cnamescript-noncanonical-drop-seq` and to REFUSE with CHAIN_SCRIPT_UNSUPPORTED as `negative#nc-noncanonical-drop-drop`.
- **Failure scenario:** an implementer can pick either verdict for an owner-authored update using a `75 75` drop form at runner level, and no row will catch it.
- **PoC:** `poc_fix06_minimal_push_runner_coverage.py` → `RESULT: CONFIRMED no runner-level vector exercises SPEC-02:138 non-minimal-push CHAIN_SCRIPT_UNSUPPORTED or the alternative-drop-form 'remain valid' rule, while the only vector on such bytes expects CHAIN_SCRIPT_UNSUPPORTED` (exit 0).
- **Fix:** add name_resolve and Tier-2 vectors for:
  - an owner-authored non-minimal push (CHAIN_SCRIPT_UNSUPPORTED);
  - a non-owner non-minimal push (inert);
  - an owner-authored update with a `75 75` drop form (valid).

  State the parse mode for each §5.2 section.

### D-07 (LOW) — step-array timelines rewrite history
- **Anchors:**
  - SPEC-02:68: `blocks` maps each block hash to exactly one height, and "`blocks[tx.block_hash] == tx.confirmed_height`" for every confirmed tx.
  - RUNNERS.md:179: sub-steps run against one verifier and one journal.
  - CHANGELOG.md:7 claims 100% closure of draft.21 findings, and L-8 included this item.
- **Observed:** 17 unflagged cases (39 transitions; case verdict ADMIT in all) still rewrite history, against 20 cases / 40 items in draft.21. Traces are now clean. Examples:
  - block `ad031c77…` appears at heights 750010, 750004, 750000, 760000 and back to 750000 across steps;
  - txs move between heights while the tip is unchanged (`d10-l1-bearer-anchor-exact-boundaries`, `d16-bnd-session-issuance-anchor-live-exact-boundaries`);
  - name updates are added retroactively (`d14-b11-manifest-per-set-rollback-and-removed-sets-replay`, 6 transitions);
  - output scripts change (`d18-b09-…`, `d19-mc2-frc-*`).
- **PoC:** `poc_step_timeline_rewrite.py` → `RESULT: CONFIRMED 17 unflagged step-array cases (39 transitions) rewrite observed history; traces clean=True` (exit 0).
- **Fix:** give each step a new tip block when its chain changes, or document that step chains are independent.

## 4. Notes (unconfirmed)
- **N-1 (`d18-dec7b` pair).** The runner input `anchor_time` 1795210000 for height 749990 contradicts the chain, where MTP at 749990 is 1795219975 (two txs, including assent anchor `953e53f4…`). SPEC-05:46 says freshness uses "the confirmed `anchor_block_time` ... of that anchor transaction". A verifier that reads it from the chain would ADMIT the REFUSE twin (1795217201 ≤ 1795219975 + 7200). Whether the input must be cross-checked against the chain is unspecified.
- **N-2 (matrix `ORIGIN_STATUS_INCOMPLETE`).** The bad `spent_by_txid` on the evaluated status seal most likely still yields INCOMPLETE under every reading (SPEC-04:47, :274). Not verified.
- **N-3 (D22-FIX-06 empty-tail positive).** Tx `5e457ce8…` spends a non-witness name output with a 2-item witness, which BIP-141 rejects (WITNESS_UNEXPECTED). Its lineage record says `sighash_bytes []` while the raw signature ends in `01`. This does not change the verdict.
- **N-4 (1024-byte vectors).** These are confirmed updates that consensus forbids (MAX_VALUE_LENGTH 1023, SPEC-02:50). The SPEC-02:138 "> 1023 bytes" branch can only fire on an adapter that lies.
- **N-5 (`absent_from_utxo`).** CHANGELOG.md:33 claims "parity" but never defines it. In positive fixtures, 15,819 outputs with a confirmed spender omit `absent_from_utxo`, while SPEC-02:297 says the adapter "MUST report `absent_from_utxo = true`" when `gettxout` returns null.
- **N-6 (slice A).** `CanonicalNdjsonRow` accepts an optional `allow_malformed_chain` field (schema line 6619), but RUNNERS §7.1 rows have 5 fields and the canonical NDJSON emits it 0 times.
- **N-7.** The `ptx-no-vout0` note suggests the reference may require the T_offer's name output at vout 0. A real T_offer with its name output at vout 1 would then be inert in the reference but valid under the text. I cannot confirm this clean-room.
- **N-8 (SPEC-04:244(iii)).** It does not say how to decide "on `b2_reg`" when the `b2_reg` lineage is missing. No vector combines a name-tx candidate not on `b2_reg` with a truncated or missing `b2_reg`.
- **N-9 (MTP pacing, `now`).** Positive fixtures advance MTP by about 1 s per block. That satisfies the consensus bound but is unrealistic. 3 step arrays move `now` backwards between steps.

## 5. Files created
All in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/D-chainview-physics/`:
- **Checker:** `pc_prims.py`, `cvload.py`, `physical_checker.py`, `physical_checker.log`, `physical_checker_results.json.gz`, `claim_violations_by_category.json`.
- **Timeline and survey:** `timeline_checker.py` and `.log`, `survey_chainviews.py` and `.log`.
- **Clean checks:** `checker_selftest.py`, `check_positive_scope_clean.py`, `poc_m12_lineage_vs_txs.py`.
- **Finding PoCs:**
  - D-01 `poc_coherence_claim_false.py`
  - D-02 `poc_malformed_flag_positive_misuse.py`
  - D-03 `poc_opreturns_vs_outputs_authority.py`
  - D-04 `poc_cnamescript_nop_only_run.py`
  - D-05 `poc_fix03_vector_isolation.py`
  - D-06 `poc_fix06_minimal_push_runner_coverage.py`
  - D-07 `poc_step_timeline_rewrite.py`
- **Runner:** `run_all.sh` reruns everything from the repo root in about 45 s and writes `poc_run.log`.

`FINDINGS.md` does not exist because the harness blocked the write.
