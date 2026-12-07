# Slice D — ChainView physics (`v1.0.0-draft.24` @ `58ab5b5`), clean-room

**Short answer:** yes for the nine invariants RUNNERS.md:134 lists. Every positive, UNCERTAIN and non-exempt negative ChainView in the 9 suites satisfies all nine: 0 violations. No positive or UNCERTAIN fixture carries `allow_malformed_chain`.

The answer is no for two neighbouring rules and for the new regression vectors:
- **Materialization MUST (RUNNERS.md:129):** 5 non-exempt fixtures violate it (2 positive, 3 negative).
- **New regression vectors:** the vectors draft.24 added for D24-FIX-06, -07, -09 and -10 do not discriminate the rules they were added for. An implementation that still has the closed defect passes all of them.

I report 9 findings: 0 BLOCKER, 0 HIGH, 6 MEDIUM, 3 LOW. All 9 PoCs confirm. All 5 draft.23 slice-D findings I re-checked are fixed, apart from one LOW residue (D-07).

**Lead request (parallel audit claims).** My independent checker reproduces all three claims exactly; see §2.3.
- (a) M5: confirmed.
- (b) 124 snapshots with output totals above input totals: confirmed, and outside the stated invariant list.
- (c) Counts: reconcile exactly.

The harness blocked writing `FINDINGS.md`, so this message is the full report; please save it verbatim.

## 1. Scope & method

- **Clean-room.** Nothing under `tools/*.py`, `conformance/**/*.py` or peer Go/Rust code was read or run.
  - **Sources:** the 41-file corpus plus the 9 vector files.
    - RUNNERS.md §2.3 (:129–:134), §4 (:180, :191), §5.2 (:312), §6.
    - `conformance/schemas/chainview.schema.json`.
    - SPEC-02 :51, :63–:69, §3.2, §3.3 (:153), §5.1 (:203), §5.2 (:267), §6.1 (:297).
    - SPEC-04 §3.4 (:128–:146), §6.1 (:234–:244).
    - SPEC-05 :63, :110, :177, :218.
    - PROFILE-artifact-v1 §3 (:68–:79).
  - **Prior audit work:** I read only prior audit reports and copied PoCs (`prior_d23_pocs/`). Every check here is my own code.
- **Invariant list, written down from the text.**
  - **Exemption rule (RUNNERS.md:134):**
    - Scope: "Every positive, UNCERTAIN, and non-exempt (`allow_malformed_chain != true`) negative fixture obeys …".
    - The flag is "reserved strictly for explicit negative defense-in-depth fixtures whose tested defect intentionally violates one of these `ChainView` invariants".
    - So the flag is forbidden on positive and UNCERTAIN fixtures.
    - The schema (`runner-contract.schema.json:1862`, `:3299`) only types the flag as a boolean and has no verdict coupling.
  - **The nine listed invariants (I1–I9):**
    - I1 zero competing confirmed spends.
    - I2 valid `spent_by_txid`, checked both directions. I also treat `absent_from_utxo:false` on a confirmed-spent output as a violation.
    - I3 zero vout name+OP_RETURN collisions. I also check duplicate JSON keys and `opreturns[]` duplicates.
    - I4 parent `confirmed_height` ≤ spender. Also, a confirmed tx never spends an `in_mempool` parent (SPEC-02:68).
    - I5 NAME_NEW trailing SPK == FIRSTUPDATE trailing SPK when `firstupdate_self_funded == true`.
    - I6 zero bare `opreturn_hex` on positives. RUNNERS.md:129 adds that it may appear only in malformed-frame negatives.
    - I7 contract/framework seal MTP ≤ assent `issued_at` (SPEC-05:63).
    - I8 `blocks[bh]` ≤ tip; blocks are 1-to-1; every confirmed tx/update maps to an active block; lineage-vs-tx confirmation parity.
    - I9 tip-matched `observation_bracket`. If `rebracket_tip` is present it must also match the tip.
  - **Other stated MUSTs I also check (I10–I15):**
    - I10 (RUNNERS.md:129): SLNK outputs of valid, UNCERTAIN or prerequisite txs are materialized as zero-value indexed outputs that agree with `opreturns[]`.
    - I11 (RUNNERS.md:130): `prev_input.sighash_bytes` is consistent with the materialized witness.
    - I12 (RUNNERS.md:132): `expired` equals `tip >= last + D`, with D = 36000 on main and 30 on regtest.
    - I13 (SPEC-02:68): MTP lock — non-decreasing, one MTP per height, ≤ `tip_median_time_past`.
    - I14 (SPEC-02:63–67), positives only: health, LAG, peers and clock.
    - I15 (SPEC-02:68): `absent_txids` are disjoint from known txids.
  - **Supplementary consensus/realism checks (S1–S10), not in the list:**
    - S1 name-tx consensus: `0x7100`; at most one name input and one name output; FIRSTUPDATE spends exactly one NAME_NEW; recompute `HASH160(rand‖name)`; FIRSTUPDATE ≥ 12 blocks after NAME_NEW.
    - S2 lineage structure.
    - S3 witness binds the prevout.
    - S4 `witness_policy` vs prevout.
    - S5 lineage vs tx output parity.
    - S6 materialization.
    - S7 reverse self-funded flag.
    - S8 mempool conflicts.
    - S9 MTP(tip) ≤ header time.
    - S10 value conservation.
- **Snapshot enumeration (`d_load.py`).**
  - Sources:
    - security `inputs.chain` (2,342);
    - security step arrays: `steps` 294, `pre_restart_steps` 4, `post_restart_steps` 7;
    - matrix (75);
    - trace step evaluations after RFC 7396 `chain_patch` (25 = 4/8/9/4);
    - `negative_chainview_schema_fixtures` (17, ABI-invalid, reported separately).
  - Total: 2,764 evaluations.
  - The other two direct suites carry no ChainView.
  - Tier-2 raw pages (169 `tier2_name_history` cases) are checked separately (`tier2_raw_check.py`).
- **Instance volume.** 62,668 spend edges; 52,057 `spent_by_txid` markers; 52,448 witness inputs; 9,387 FIRSTUPDATEs; 3,973 sighash comparisons; 10,201 `witness_policy` comparisons; 320 seal/assent pairs.
- **Self-test (`checker_selftest.py`).** 16/16 injected defects are detected, one per invariant I1–I15, and the baseline is clean. The primitives match 35/35 published goldens (`prims_golden_check.py`).

### Results per file (`check_chainview_physics.log`)

Each "viol" column counts snapshots with at least one violation of I1–I15.

| file | snapshots | positive | UNCERTAIN | negative | exempt | ABI-invalid | viol pos | viol neg | viol exempt |
|---|---|---|---|---|---|---|---|---|---|
| security-conformance.json | 2,647 | 781 | 1 | 1,840 | 25 | 0 | 2 (I10) | 3 (I10) | 23 |
| refusal-coverage-matrix.json | 75 | 0 | 0 | 74 | 1 | 0 | 0 | 0 | 1 |
| trace-01 / -02 / -03 / -04 (step evaluations) | 4/8/9/4 | 1/4/2/1 | 0/0/1/0 | 3/4/6/3 | 0 | 0 | 0 | 0 | 0 |
| constraints-and-schemas.json | 17 | – | – | – | – | 17 | – | – | (9 by design) |
| wire-jcs, ledger-scripts | 0 | | | | | | | | |

### Results per invariant: snapshots (instances)

| inv | positive | UNC | non-exempt negative | exempt |
|---|---|---|---|---|
| I1 competing spends | 0 | 0 | 0 | 5 (86) |
| I2 `spent_by_txid` | 0 | 0 | 0 | 6 (405) |
| I3 vout collisions | 0 | 0 | 0 | 1 |
| I4 parent > spender | 0 | 0 | 0 | 2 (4) |
| I5 self-funded SPK | 0 | 0 | 0 | 1 |
| I6 bare `opreturn_hex` | 0 | 0 | 0 | 0 |
| I7 seal MTP vs assent (320 pairs) | 0 | 0 | 0 | 0 |
| I8 active blocks / parity | 0 | 0 | 0 | 8 (10) |
| I9 bracket | 0 | 0 | 0 | 6 (8) |
| **I10 SLNK materialization** | **2 (3)** | 0 | **3 (6)** | 2 |
| I11 sighash vs witness (3,973) | 0 | 0 | 0 | 0 |
| I12 expired arithmetic | 0 | 0 | 0 | 0 |
| I13 MTP lock | 0 | 0 | 0 | 1 |
| I14 positive admissibility | 0 | 0 | – | – |
| I15 `absent_txids` | 0 | 0 | 0 | 0 |
| S3 unbound witness | 7 | 0 | 26 | 0 |
| S10 value deficit | 0 | 0 | 124 (126) | 0 |

- **I1–I9 total over non-exempt snapshots: 0.**
- I10–I15 over non-exempt snapshots: 5 snapshots, all I10, covered by D-01 and D-07.
- **Draft.23 comparison:** the prior run reported "0 non-exempt violations over 2,637 snapshots". My figure is 0 for I1–I9 over 2,721 non-exempt evaluations. The difference has three parts:
  - +156 new draft.24 rows;
  - 26 instead of 21 exempt fixtures (L-11);
  - I10 is a new check, added to verify the lead's M5 claim.

## 2. Verified clean

### 2.1 Checks

| Check | Evidence | Result |
|---|---|---|
| I1–I9 over all non-exempt snapshots | `check_chainview_physics.py` | **0 violations** |
| Positive/UNCERTAIN `allow_malformed_chain` | checker | 0. All 26 flags (25 security + 1 matrix) are on REFUSE fixtures |
| I5 self-funded flags | checker | 9,385 checked, 0 mismatches. 252 cannot be checked because the FIRSTUPDATE tx is not materialized: 221 negative, 31 exempt, 0 positive |
| NAME_NEW `HASH160(rand‖name)` (D24-FIX-09) | checker S1 | All 9,386 materialized commitments match; 0 FIRSTUPDATEs < 12 blocks after NAME_NEW |
| Reverse self-funded flag (S7) | checker | 0 |
| I11 lineage sighash vs witness | checker | 0 set-mismatches in 3,973 comparisons |
| I12 expired / I7 seal-before-assent / I13 / I15 | checker | 0 non-exempt. 2 expired flags, both consistent |
| I14 positive admissibility; health fields of negatives | `health_fields_scan.py` | 0 positives fail. Every negative with a health defect expects a `CHAIN_*` code, except the designed precedence row `d7-step2-inv-time-invalid-precedes-chain-unhealthy-refuse` |
| M-15 realism | `regress_m15_consensus_name_txs.py` | 0 positives (14 family cases re-checked) |
| D24-FIX-07 arithmetic | `fix07_log_root_height_check.py` | Recomputed h_cp1 (the `0x14` tx spending `genesis_seal`) = 749000 / 749210. This matches the notes and `TEA.log_root_height` (749000, 749900). Custody breaks at 749200 (and 749220 for f11) come from `sighash [2]` transfers. h_c values are 749250, 749210, 749820 and 747999 |
| D24-FIX-04 Mode 4 bindings | `fix04_mode4_chain_check.py` | 5/5: `cp_prev` commitment = `content_addr`; `cp_next` commitment = `SHA256(raw)` or `content_addr`; `cp_next` spends `(cp_prev_txid, 1)`; P2A EOL vout 1 |
| Tier-2 raw bytes (D24-FIX-10) | `tier2_raw_check.py` | 41/41 positive pages (147 updates) pass all 12 checks: header binding, hash, prev-link, txid/coinbase folds, `0x7100`, prevout, HASH160, registration, chaining, 64-byte guard, witness commitment. `d24-fix10-f19` is raw-consistent, so its defect is isolated |
| New/changed draft.24 cases (83 ids) | checker | 0 stated and 0 supplementary violations |

### 2.2 Task 3 — file size

- `vectors/security-conformance.json` is 98,728,486 bytes (94.155 MiB), under 100,663,296. Headroom is 1,934,810 bytes.
- It is not single-line: 2,899 lines, made of a 6-line pretty header plus one case per line.
- All 2,891 case lines are byte-equal to sorted-key compact JSON.
- Whitespace overhead against a fully compact file is 14,480 bytes (0.0147%).

### 2.3 Lead request

| Claim | My result |
|---|---|
| (c) 2,708 / 26 / 17 | **Identical.** By enclosing case: 933 positive, 1 UNCERTAIN, 1,762 negative, plus 12 distinct trace states (4/3/3/2); 26 exempt, all REFUSE; 17 ABI-invalid. My 2,764 counts 25 trace step evaluations instead of 12 states. Also matching: 221 negatives with an unmaterialized FIRSTUPDATE input; 25 dangling spender observations; exactly 3 materialized inputs without a reverse pointer (the three `d19-mc6-*-bad-witness-w` cases). The other 5,800 unmarked edges are lineage `prev_input` edges whose spender is not materialized, i.e. missing information |
| (a) M5 | **Confirmed.** Exactly 6 SLNK outputs in the corpus lack `value_sat`. All 6 are `0x14` outputs in the 3 `d17-logic-log-cp-*` negatives, on both the tested tx and the prerequisite `e734b2bd…`. 0 in positives → **D-01** |
| (b) value deficit | **Confirmed: 124 snapshots, 126 txs, all security.** 121 are under REFUSE cases; 3 are REFUSE steps under ADMIT step-array cases. Example `accept-0x0b-retired-key-a-at-cutoff-refuse:30`: 1,000,000 sat in, 10,000,000 sat out. 0 snapshots with a positive own verdict. **Decision: outside the stated invariants.** Value conservation is not in the RUNNERS.md:134 list, and the D24-FIX-16 scope text leaves Namecoin Core `nc28.0` block rules to Tier-2/regtest. No SealLink rule reads input totals. → Note N-1 |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| D-01 | MEDIUM | 3 non-exempt `d17-logic-log-cp-*` negatives omit `value_sat` on the tested and prerequisite `0x14` outputs, so the named conditions are not isolated (= parallel M5) | RUNNERS.md:129; SPEC-02:267; sc.json:1702–1704 |
| D-02 | MEDIUM | The D24-FIX-10/F-05 vector is refused even by the F-05-vulnerable verifier; 0 of 128 Tier-2 negatives discriminate the header binding | PROFILE-artifact-v1.md:69; CHANGELOG.md:19; sc.json:2864 |
| D-03 | MEDIUM | D24-FIX-06 made the 0x0b guard strict `<` (same-block never convicts), but no vector sits at the boundary | SPEC-05:218; CHANGELOG.md:15 |
| D-04 | MEDIUM | The 4 D24-FIX-07 scoping vectors are non-discriminating; TEA/warm `log_root_height` is untested; F-11's "earliest h_seg" contradicts the streaming text | SPEC-05:110; SPEC-02:153; PROFILE-artifact-v1.md:68; CHANGELOG.md:16, :19 |
| D-05 | MEDIUM | No vector has `absent_from_utxo=true` on a simple revocable seal or an active slot (D24-FIX-09 area) | SPEC-02:68, :297; SPEC-04:128, :146; CHANGELOG.md:18 |
| D-06 | MEDIUM | `d13-blk2-shadow-branch-via-vout2-refuse`: the tested hop also fails Witness Profile W, so the outcome depends on unspecified W-vs-spine order | SPEC-02:203; RUNNERS.md:180; SPEC-05:177; sc.json:987 |
| D-07 | LOW | 2 positives carry lineage SLNK frames that are absent from the materialized tx (residue of draft.23 D-07) | RUNNERS.md:129; sc.json:651, :1123 |
| D-08 | LOW | 5 positives hold witnesses that cannot spend their prevouts, incl. `d7-6a`'s `0x12` W-anchor, against the "prove … script coherence" claim | RUNNERS.md:134; SPEC-02:203; SPEC-04:138; sc.json:305 |
| D-09 | LOW | `allow_malformed_chain` sits on a fixture that violates no invariant | RUNNERS.md:134; SPEC-04:130; sc.json:2773 |

(`sc.json` = `vectors/security-conformance.json`.)

### D-01 (MEDIUM) — `d17-logic-log-cp-*` omit `value_sat` and do not isolate their conditions

- **Anchors:**
  - RUNNERS.md:129: "Every valid, UNCERTAIN, or prerequisite transaction carrying an `SLNK` `OP_RETURN` MUST materialize its real zero-value indexed output (e.g., `outputs["0"] = {"value_sat": 0, …}`)".
  - SPEC-02:267: "Outer envelope check (always FIRST -> `CHAIN_FRAME_INVALID`): … strictly `value_sat == 0`".
- **Observed (sc.json:1702–1704):**
  - `bad-prev-cp-id`, `bad-cum-count` and `bad-prev-tx-0x14` are non-exempt and expect `CHAIN_FRAME_INVALID`.
  - In each, both the prerequisite cp1 tx `e734b2bd…` and the tested cp2 tx carry a `0x14` output without `value_sat`.
  - No other SLNK output in the corpus lacks `value_sat`, including every positive. So the strict reading (missing amount ⇒ outer-envelope failure) is consistent with all positive vectors.
  - No other cold `log_checkpoint` negative isolates the bad cumulative count or the prerequisite's `0x14` commitment.
- **Failure scenario:** a strict runner refuses `CHAIN_FRAME_INVALID` at the outer envelope. All three rows pass without ever testing their named conditions.
- **PoC:** `poc_d01_slnk_value_sat_missing_nonisolating.py` → `RESULT: CONFIRMED 3 non-exempt d17-logic-log-cp-* negatives omit value_sat on both the tested and the prerequisite 0x14 output …` (exit 0).
- **Fix:** set `value_sat: 0` on all six outputs, and add one isolated control row per condition.

### D-02 (MEDIUM) — the D24-FIX-10/F-05 vector does not discriminate

- **Anchors:**
  - PROFILE-artifact-v1.md:69: "`updates[i].block_header_hex` MUST equal `headers[updates[i].block_height].header_hex`, `reverse(SHA256d(updates[i].block_header_hex))` MUST equal `updates[i].block_hash` … preventing zero-PoW forged `block_header_hex` substitution!".
  - CHANGELOG.md:19 claims the binding as F-05/D24-B05.
- **Observed (sc.json:2864):**
  - The forged header's Merkle root `add298cc…` is not the presented txid/coinbase fold `eb83c03e…`, which is the real root.
  - The F-05-vulnerable predicate (PoW on `headers[]`, `block_hash == hash(headers[H])`, Merkle against `block_header_hex[36:68]`, no binding) therefore refuses it on the Merkle mismatch.
  - An F-05-shaped forgery (same Merkle commitment, hash ≠ `block_hash`) is admitted by that predicate and refused by the text rule.
  - None of the 128 `tier2_name_history` negatives has that shape.
- **PoC:** `poc_d02_tier2_forged_header_vector_nondiscriminating.py` → `RESULT: CONFIRMED … 0 of 128 tier2 negatives discriminate the D24-FIX-10 header binding` (exit 0).
- **Fix:** make the forged header commit to the presented branches while keeping the real `block_hash`/`headers[H]`. Add a Legacy twin.
- **Severity note:** this is the regression vector for a draft.23 BLOCKER. The lead may raise the severity.

### D-03 (MEDIUM) — the D24-FIX-06 same-block boundary has no vector

- **Anchors:**
  - SPEC-05:218, draft.24: "**ONLY** if the `0x0b` transaction itself was confirmed strictly BEFORE introduction (`inclusion_height < h_intro` …) … A same-block (`inclusion_height == h_intro`) … MUST NEVER convict".
  - draft.23 (`945e99c`) said `inclusion_height <= h_intro`.
- **Observed** (h_intro recomputed from the `0x14` tx committing `content_addr(rec_b_inclusion.checkpoint)`; h_a/h_b and 0x0b heights from the fixtures):
  - 0 of 17 `log_fraud` fixtures with `rec_b_inclusion` place a 0x0b at h_intro.
  - 0 of 85 others place one inside the candidate window.
  - The draft.23 `<=` rule and the draft.24 `<` rule agree on all 102 vectors.
- **Failure scenario:** a same-block conviction, which durably closes an honest log as `LOG_COMPROMISED`, passes the whole suite.
- **PoC:** `poc_d03_fix06_same_block_0x0b_no_vector.py` → CONFIRMED (exit 0).
- **Fix:** add 0x0b vectors at h_intro → 0 closures, and at h_intro−1 → conviction. Add the genesis and candidate-window variants.

### D-04 (MEDIUM) — D24-FIX-07 vectors are vacuous; the F-11 "earliest" rule is not in the text

- **Anchors:**
  - SPEC-05:110: "scoping post-break breaks to logs with `log_root_height >= h_seg` … (a) ANY `0x14` checkpoint … at `h_cp >= h_c` persists … closure".
  - SPEC-02:153: "update `current_h_seg = u_i.confirmed_height`".
  - PROFILE-artifact-v1.md:68: "advances `h_seg = block_height`".
  - CHANGELOG.md:16: "added non-vacuous … pre-theft survival & post-break freeze vectors".
  - CHANGELOG.md:19: "locked `h_seg` to the earliest custody break (`F-11`)".
- **Observed:**
  - `pre-theft-…-cold-admit`, `-tea-admit` and `f11` (:2839, :2840, :2842) all have h_cp1 = h_cp = 749000 and h_c = 749250. Rule (a) never fires, so the result is ADMIT with or without scoping.
  - `post-break-…-freezes-refuse` (:2841) has h_cp1 = h_cp = 749210 ≥ h_c and closes under every rule.
  - Only the draft.23 cold vector `d23-fix07b-…-pre-hseg-root-inert-admit` (:2760) discriminates.
  - The `log_root_height` supplied through a TEA or the persisted journal has no discriminating vector.
  - "Earliest break" appears nowhere in the normative corpus.
  - For a log rooted in [749200, 749220), frozen by f11's segment-3 0x0b, earliest gives `CRED_ISSUER_CLOSED` and streaming gives ADMIT. No vector covers this window.
- **PoC:** `poc_d04_fix07_log_root_scoping_vacuous.py` → CONFIRMED (exit 0).
- **Fix:** give the pre-theft logs a checkpoint at h_cp ≥ h_c (cold, TEA and warm variants). Then either state the earliest-break rule normatively or drop it, and add a vector inside the divergent window.
- **Confirmation for the lead (white-box):** run the reference on f11 with the root moved to 749210 and h_cp ≥ 749250.

### D-05 (MEDIUM) — `absent_from_utxo` on simple seals and active slots is never exercised

- **Anchors:**
  - SPEC-02:297, row (b): adapter "MUST report `absent_from_utxo = true`" → `revoked` → durable closure → `SEAL_SPENT`.
  - SPEC-02:68 (D24-FIX-09): simple revocable seal spent "`> 256` blocks after creation".
  - SPEC-04:128, :146: absent active seal → `halted` plus durable `SEAL_SPENT`.
- **Observed:** only 4 fixtures in all 9 suites use the flag, and none is a simple seal or an active slot:
  - status, roster and recovery seals (`ORIGIN_STATUS_INCOMPLETE`);
  - log head vout 1 (`CHAIN_FRAME_INVALID`).
- **Failure scenario:** a verifier that treats the flag as unspent passes all 2,981 runner vectors and falsely admits revoked grants whose spend is unhinted.
- **PoC:** `poc_d05_absent_from_utxo_simple_seal_no_vector.py` → CONFIRMED (exit 0).
- **Fix:** add a grant-seal vector (`SEAL_SPENT` plus a closure) and an active-slot vector (`halted`).

### D-06 (MEDIUM) — `d13-blk2` is not isolated

- **Anchors:**
  - SPEC-02:203: W with "zero waivers on **ALL** … anchoring transactions (… `0x14`)".
  - RUNNERS.md:180: "Profile `W` + UTXO spine induction".
  - SPEC-05:177: the walk checks `vout == 1`.
- **Observed (:987):**
  - The tested shadow hop `9bf0bdd9…` spends `2ba9c4db…:2`.
  - Its witness pubkey hashes to `339643d3…`, but the prevout program is `95d8cc3d…`, so W fails on the very tx under test.
  - The isolated sibling `d19-mc5-utxo-vout-not-1-refuse` (:2187) has a W-valid vout-2 spend.
- **Failure scenario:** a verifier that W-checks each walked hop returns `CHAIN_TX_CONSTRUCTION` instead of the expected `CHAIN_FRAME_INVALID`.
- **PoC:** `poc_d06_shadow_branch_vout2_unbound_witness.py` → CONFIRMED (exit 0).
- **Fix:** sign the hop with the log-seal key already in the fixture, or state the intra-hop order.

### D-07 (LOW) — lineage SLNK frames are not materialized in 2 positives

- **Anchor:** RUNNERS.md:129, the materialization MUST quoted in D-01.
- **Observed:**
  - `d10-f3-…-0x20-admit:651` (one `0x20` frame) and `d14-b09-…-admit:1123` (two `0x10` frames at vouts 1 and 2) record frames on the lineage only.
  - Each tx in `txs[]` has only output `0`.
  - The outcome is unchanged, but a runner that reads `txs[]` never sees the frames `d14-b09` is meant to test.
- **PoC:** `poc_d07_positive_lineage_slnk_not_materialized.py` → CONFIRMED (exit 0).
- **Fix:** materialize the zero-value outputs.

### D-08 (LOW) — unbound witnesses in positives

- **Anchor:** RUNNERS.md:134 says snapshots "prove **structural UTXO/script/ordering/active-block coherence**"; only the DER signature bytes are placeholders.
- **Observed:** 5 positives have a confirmed input whose witness does not bind to the prevout program:
  - `d7-6a`
  - `d10-l1-migration-benign-prose-filename-stage-admit`
  - `d17-mut-name-at-height-before-unknown-admit`
  - `d19-mc3-v13-b2-spk-change-at-exact-h13-rejected`
  - `d19-mc3-pending-reb-b2-unavail-post-cancel-admit`
- **`d7-6a`:**
  - The vacant UTXO is `compile(both_of_2(2-of-3, 2-of-3))` = `0020bb69…`.
  - The `0x12` activation's witnessScript is a 2-of-2 over unrelated keys (SHA256 `04abdaab…`).
  - Per SPEC-04:138 and vector `d19-mc3-slot-0x12-bad-witness-w-burned` (:2054), slot 1 is burned. The verdict is still ADMIT_WARD, so the claimed end-to-end BranchKeySpec activation is not exercised.
- The other four are outcome-neutral; two are deliberate "authorship unavailable" tests.
- **PoC:** `poc_d08_positive_unbound_witnesses.py` → CONFIRMED (exit 0).
- **Fix:** rebuild the `d7-6a` witness, and either qualify the claim or bind witnesses in positives.

### D-09 (LOW) — exemption flag misapplied

- **Anchor:** RUNNERS.md:134: the flag is "reserved strictly for … fixtures whose tested defect intentionally violates one of these … invariants".
- **Observed:**
  - `d23-fix07f-f08-missing-anchor-blocktime-zero-authority-refuse` (:2773) violates no invariant. A missing optional `block_time` is defined behaviour (SPEC-04:130).
  - `d19-mc1-tx-outputs-and-opreturn-hex-depth-refuse` (I10 only) and `d19-mc3-em-state3` (lineage ordering only) also violate none of the nine listed invariants.
- **PoC:** `poc_d09_exemption_flag_without_invariant_violation.py` → CONFIRMED (exit 0).
- **Fix:** drop the flag from `d23-fix07f-f08`, or widen the stated invariant list.

### Exemption audit (task 2)

- **23 of the 26 exempt fixtures** violate a listed invariant, and their expected refusals follow from that defect under stated text:
  - I9 → `CHAIN_OBSERVATION_VOID` (×7);
  - I4 → `CHAIN_TX_CONSTRUCTION` (×2);
  - I8 → unconfirmed → `ORIGIN_STATUS_INCOMPLETE` / `NAME_HISTORY_UNAVAILABLE` / `CHAIN_DEPTH_INSUFFICIENT` / `CRED_ANCHOR_MISSING` (×7; the precedence in `d21-fix28-orig-b1` is stated at RUNNERS.md:179);
  - forked `0x14` spines (I1/I2) → `CHAIN_FRAME_INVALID` (×5);
  - 0x08 not spending the seal (I2) (×1);
  - corrupt history script (I3/I5) (×1).
- **The other 3** are D-09.
- **No exempt fixture is refused for a reason unrelated to its malformation.** Two derivability caveats are in N-5 and N-6.
- **Non-exempt negatives:** none violates I1–I9. Beyond D-06, the extra incoherences sit only in designed negatives.

## 4. Prior-finding regression (draft.23 slice D)

| draft.23 ID | Status | Evidence |
|---|---|---|
| D-01 / H-5 lineage sighash vs witness | **FIXED** | Witnesses now carry 0x81 and 0x02. RUNNERS.md:130 adds the MUST. 0 of 3,973 mismatches. `regress_d23_h5_sighash_vs_witness.py` → NOT-CONFIRMED |
| D-02 / M-15 impossible name txs in positives | **FIXED** | 0 positives. The version-2 txs are now non-name. `regress_m15_consensus_name_txs.py` → NOT-CONFIRMED |
| D-03 / M-16 FIX-03 isolation | **FIXED (chain level)** | `T_offer` now spends `b2_reg` with real name inputs and `0x7100`. `no-vout0` remains non-discriminating for a hardcoded-vout-0 bug (note) |
| D-04 / M-2 parse mode | **FIXED** | RUNNERS.md:312. `regress_d23_m2_parse_mode.py` → NOT-CONFIRMED |
| D-05 / L-11 unflagged negatives | **FIXED** | All 5 are flagged (`regress_d23_l11_flags.py`). New, smaller residue: D-09 |
| D-06 / L-12 timelines | **FIXED (documentation)** | RUNNERS.md:191 |
| D-07 / L-13 wording | **PARTLY** | RUNNERS.md:134 scope is narrowed. D-07 residue remains, as do 6 positives with 12 unmaterialized lineage txs (allowed) |
| N-1 witness pk mismatches | Persists | → D-08 |

## 5. Notes (unconfirmed)

- **N-1 (lead b).** The 124-snapshot value deficit is outside the stated invariant list. README:5 and :88 say "Physical-Coherence Gate"; the word "physical" overstates consensus realism.
- **N-2.** 11 negatives have `tip_median_time_past > tip_header_time`, which is impossible because MTP(tip) ≤ T(tip). They include the tip-age boundary rows and guardian-majority fixtures with MTP 2e9. No stated check exists and outcomes are unaffected.
- **N-3.** 244 multisig sighash lists record distinct values (`[1]`), not one per signature. They are set-consistent; RUNNERS.md:130 does not say which form is meant.
- **N-4.** `d12-mut-0x13-collect-malformed-slnk-frame-invalid` has a tx with two name outputs, which is consensus-impossible but outcome-neutral. Also: 3 designed exact-expiry name updates, and two MTPs at height 749000 in the exempt `d19-mc6-term-0x08` fixture.
- **N-5.** `d17-mut-chain-obs-tip-blocks-height-mismatch-refuse:1495` expects `CHAIN_OBSERVATION_VOID` for `blocks[tip_hash] != tip_height`. No text maps that condition. Possible derivability gap for slice A.
- **N-6.** `d19-mc3-em-state3:1978` relies on an out-of-order phantom update (749099 listed after 749100). Sorting or filtering gives the expected result; walking the list and stopping at the first update with `confirmed_height > h_q−1` does not.
- **N-7.** Size headroom is 1.85 MiB, after 3.7 MiB of growth in draft.24.
- **N-8.** The adapter side of D24-FIX-09 may be covered by the regtest traces; the lead should check.

## 6. Files created

All in `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/D-chainview-physics/`:

- **Library:** `d_prims.py`, `d_load.py`, `poc_common.py`.
- **Checker:** `check_chainview_physics.py` (+ `.log`, `check_chainview_physics_results.json.gz`), `checker_selftest.py` (+ `.log`), `prims_golden_check.py`.
- **Scans, each with its `.log`:**
  - `survey_chainviews.py`, `extract_cases.py`
  - `lead_request_scan.py`, `unmarked_spend_breakdown.py`
  - `size_compactness_check.py`, `tier2_raw_check.py`
  - `fix07_log_root_height_check.py`, `log_root_scoping_coverage.py`
  - `fix04_mode4_chain_check.py`, `fix06_same_block_0x0b_scan.py`
  - `absent_from_utxo_scan.py`, `s3_witness_binding_detail.py`
  - `witness_template_coverage.py`, `health_fields_scan.py`
- **Finding PoCs:** `poc_d01_slnk_value_sat_missing_nonisolating.py`, `poc_d02_tier2_forged_header_vector_nondiscriminating.py`, `poc_d03_fix06_same_block_0x0b_no_vector.py`, `poc_d04_fix07_log_root_scoping_vacuous.py`, `poc_d05_absent_from_utxo_simple_seal_no_vector.py`, `poc_d06_shadow_branch_vout2_unbound_witness.py`, `poc_d07_positive_lineage_slnk_not_materialized.py`, `poc_d08_positive_unbound_witnesses.py`, `poc_d09_exemption_flag_without_invariant_violation.py` (all CONFIRMED, exit 0).
- **Regression:** `regress_m15_consensus_name_txs.py`, `regress_d23_h5_sighash_vs_witness.py`, `regress_d23_l11_flags.py`, `regress_d23_m2_parse_mode.py`, `regress_d23_l12_l13_scope_notes.py` (all NOT-CONFIRMED = fixed), `prior_d23_pocs/` (verbatim copies, not executed).
- **Runner:** `run_all.sh` reruns everything sequentially from the repo root and writes `poc_run.log`. The last run reproduced every result above.
