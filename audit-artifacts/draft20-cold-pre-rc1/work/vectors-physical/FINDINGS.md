# vectors-physical slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (`e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

This continues the predecessor's slice: `physical_audit.py` was re-run (run 3 is byte-identical to the predecessor's run 2). Every positive-fixture hit was re-checked by hand or by script, and rules the predecessor lacked were added (`block_times` entries above the tip; flag-vs-transaction contradiction). Every PoC below was run on tag `e28f381`; no tracked file was modified. The private clone and the speclint NDJSON output are in `/tmp/claude-1001/s/391411962084/scratchpad/d20/vectors-physical/mine/`.

## 1. Verdict for the slice

**rc1 is not freezable as-is: 1 BLOCKER, 3 HIGH, 2 MEDIUM.**

What holds:
- The draft.19 "MTP decreasing with height" defect is fixed.
- Every ChainView outside the 17 dedicated negative fixtures validates against the closed schema.
- No positive fixture breaks an invariant that SPEC-02:68 states word for word.

What does not hold is the gate's central claim that every positive fixture is a physically mineable Namecoin chain (CHANGELOG:33, ADR-037:29, release.yml:298, README:88). 139 positive cases/steps describe chains Namecoin cannot produce, and the gate reports 0 errors. Three findings matter for the freeze:
- **VP-01:** 5 positive vectors decide their outcome on a confirmed transaction that consensus forbids.
- **VP-02:** 101 positive vectors assert a self-funded `NAME_FIRSTUPDATE` that their own transaction data contradicts; 47 of them ADMIT only because the verifier trusts the flag over the transaction.
- **VP-04:** the 17 negative ChainView fixtures carry three different refusal codes, so no faithful clean-room implementation can reproduce the published NDJSON digest.

All are vector or NDJSON content changes, cheap now; after rc1 each changes `vector_suite_sha256` and/or `canonical_ndjson_sha256`.

## 2. Findings table

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| VP-01 | HIGH | 5 positive vectors decide their outcome on a confirmed tx Namecoin cannot mine | SPEC-02:51, SPEC-04:238 | `poc_verdict_pinned_on_unmineable_chain.py` |
| VP-02 | HIGH | `firstupdate_self_funded: true` contradicted by the materialized FIRSTUPDATE tx in 101 positive vectors; 47 verdicts depend on the flag | SPEC-02:143, SPEC-04:62 | `poc_firstupdate_flag_contradicts_tx.py` |
| VP-03 | HIGH | Physical-Consistency Gate false assurance: 139 impossible positive cases/steps pass; `chain_obs` waiver; 35/53 single-fault impossibilities pass | speclint.py:2124-2134, :2162, :2384-2392, :2432; CHANGELOG:33; ADR-037:29; release.yml:298 | `poc_positive_fixtures_unmineable.py`, `poc_gate_mutation_matrix.py` |
| VP-04 | BLOCKER (conformance contract only) | 17 negative ChainView fixtures: vector says `WIRE_MEMBER`, canonical NDJSON says `CHAIN_UNHEALTHY`, prose gives per-field codes | speclint.py:1399-1406; RUNNERS.md:273-274, :300; SPEC-02:63/64/66 | `poc_chainview_negative_fixture_code_split.py` |
| VP-05 | MEDIUM | 62 REFUSE ChainViews break a SPEC-02:68 MUST unrelated to the code they expect | SPEC-02:68; speclint.py:2162 | `poc_refuse_fixtures_violate_stated_invariants.py` |
| VP-06 | MEDIUM | 3 positive `origin_status` snapshots fail the reference's own SPEC-02 §4 observation check | SPEC-02:169/172; RUNNERS.md:175 | `poc_positive_origin_status_unobservable_chain.py` |

## 3. Finding details

### VP-01 (HIGH) — positive vectors decided by un-mineable transactions

All five cases use runner `origin_status`, expect `ADMIT_AUTONOMOUS`, and assert `expect_rebind_outcome='rejected'`; the rejection is triggered by data consensus forbids:

| Case | What makes it un-mineable |
|---|---|
| E1 `d11-bnd-b2-update-exact-expiry-gap-rejected` | B_2 `NAME_UPDATE` confirmed exactly D = 36000 blocks after the previous op (749400 → 785400); SPEC-02:51 itself says "renewals MUST confirm at or before height `h + D - 1`" |
| E2 `d17-mut-b2-exact-expiry-gap-refuse` | Same as E1 |
| V1 `d11-0x13-t-offer-bad-nversion-restores-b1` | Version-2 tx carrying name inputs/outputs; Namecoin only accepts name ops in version `0x7100`, and SPEC-04:238 says T_offer has `nVersion = 0x7100` |
| V2 `d11-0x13-t-rebind-bad-nversion-restores-b1` | Same as V1, on the T_rebind side |
| W1 `d19-mc3-v13-tx13-bad-witness-w-rejected` | Native P2WPKH input spent with `script_sig_hex="00"`, which consensus rejects |

On a real chain these code paths never run, yet implementations that are correct on every real chain fail these vectors — for example one that:
- evaluates "B_2 MUST remain un-expired" through SPEC-02:51's "latest op" liveness rule;
- relies on consensus to guarantee nVersion and empty scriptSig;
- refuses (fail-closed) when given consensus-invalid confirmed data.

The PoC changes only the impossible transaction so the chain becomes mineable; the reference's outcome then flips:
```
[E1] gap=36000 ... reference on fixture ('ADMIT_AUTONOMOUS', None) ; with update 1 block earlier ('REFUSE', 'ORIGIN_BINDING_INVALID')
[V1] version=2 ... with nVersion = 0x7100 : ('REFUSE', 'ORIGIN_BINDING_INVALID')
[W1] script_sig_hex='00' ... with empty scriptSig : ('REFUSE', 'REBIND_OUTCOME_MISMATCH:promoted')
CONFIRMED: 5 published positive vectors (E1, E2, V1, V2, W1) pin their expected outcome on a confirmed tx Namecoin cannot mine; making only that tx mineable changes the reference's outcome
```
For V2 the repaired variant really is mineable: its `NAME_UPDATE` output at vout 1 is recorded in `names[]`, just not listed in `txs`.

**Fix:** rewrite each case physically (for E1/E2: B_2 genuinely expires with no op at h+D, or is re-registered), or make them explicit negative "consensus-invalid adapter data" fixtures with one SPEC-02 §2.2 sentence on how a verifier treats such data.

### VP-02 (HIGH) — self-funded flag contradicted by the snapshot's own transaction

**What is wrong:**
- 101 positive security vectors (104 positive ChainViews including two trace-02 branches) mark `NAME_FIRSTUPDATE` as `firstupdate_self_funded: true`.
- In the same snapshot, the materialized transaction in `txs` spends a plain P2WPKH coin (`0014339643d3…`, the generator's generic funding key) and no `OP_NAME_NEW` output.
- The flag's defined meaning is "spent a native SegWit `OP_NAME_NEW` output whose trailing scriptPubKey equals compile(owner_policy)" (SPEC-02:143; SPEC-04:62 makes this a MUST for every `0x0c`-bound registration).
- A FIRSTUPDATE with no NAME_NEW input is also consensus-invalid.

**Why it matters:** an implementation that checks the flag against the materialized transaction diverges from one that trusts the flag, as the reference does. The PoC derives the flag from the transaction data and re-runs the reference:
```
positive security cases ... contradicted by the materialised FIRSTUPDATE tx: 101
cases whose reference verdict changes when the flag follows the tx data: 47 {'origin_status': 45, 'invocation': 1, 'notary_act': 1}
CONFIRMED: 101 positive vectors assert a self-funded FIRSTUPDATE that their own tx data (and Namecoin consensus) contradict; 47 of them only ADMIT because the verifier trusts the flag over the transaction
```
**Fix:** a generator change — give each FIRSTUPDATE its `OP_NAME_NEW` input. Expected outcomes are unchanged.

### VP-03 (HIGH) — the gate does not enforce what it is credited with

Run through its real dispatch loop (extracted from `speclint.py`), the gate reports **0 errors** across all 9 suites. Over 630 positive ChainViews, these first-order consensus identities are broken:

| Violation in positive fixtures | ChainViews |
|---|---|
| Tip MTP above the tip's own header time (impossible), e.g. `d7-bnd-majority-mtp-lt-t-admit-ward`: MTP 1999999999 vs header 1795220000 | 33 |
| MTP of an earlier block above the tip header time | 29 |
| FIRSTUPDATE without NAME_NEW (VP-02) | 104 |
| Name output spent per `names[]` but unspent per `txs` | 46 |
| Name coin below 0.01 NMC | 20 |
| Name output spent by a tx outside the name history | 8 |
| Witness not matching the prevout program | 3 |
| Expiry gap / version-2 name tx (VP-01) | 2 / 2 |
| `best_header_height` below the tip | 2 |
| Value inflation (outputs exceed inputs) | 2 |
| `block_times` entry above the tip | 1 |
| Non-empty scriptSig on native SegWit | 1 |
| Second-order: MTP flat across 6 or more heights | 629 of 630 |
| Second-order: MTP of an earlier block equal to tip header time | 503 |

What the gate does not check:
- **Missing checks:**
  - MTP vs `tip_header_time`;
  - name-coin consensus rules, witness-program binding, and values;
  - a parent flagged `mempool: true` (only `in_mempool` is checked);
  - name-update `block_hash` binding to `blocks`;
  - ordering of name updates by height.
- **Waiver:** every `chain_obs` case, including the 13 positive ones, skips the block, bracket, and tx-above-tip checks (speclint.py:2432).

Mutation matrix:
```
mutants: 53   gate CAUGHT: 18   gate MISSED: 35   MISSED and reference still ADMITs: 29
MISSED + reference ADMIT : B4 B5 O4 O6 T1 T6 C1 C2 T5 X3 X4 X5 S3 S4 S6 S10 S11 S12 S13 S15 S16 S17 N1 N3 N8 N9 N11 N12 N13
```
C1 and C2 inject a block and a confirmed tx above the tip into a positive `chain_obs` fixture; both pass, contradicting ADR-037's "no future active blocks/txs". Census PoC tail: `CONFIRMED: the D20-FIX-19 gate reports 0 errors while 139 published positive cases/steps describe chains Namecoin cannot produce (e.g. 33 with tip MTP above the tip's own header time)`.

**Fix:**
- **New gate checks:**
  - MTP(tip) ≤ header time, and earlier MTPs strictly below it;
  - `block_times` keys ≤ tip;
  - best header ≥ tip;
  - the name-coin rules;
  - P2WPKH/P2WSH program binding;
  - the `mempool` alias.
- **Waiver:** drop the `chain_obs` waiver for positive cases.
- **Fixtures/claims:** regenerate the fixtures, or narrow the published claims to what is actually checked.

### VP-04 (BLOCKER, conformance contract only) — three codes for the same 17 negative ChainViews

- **Vector:** all 17 `negative_chainview_schema_fixtures` in `constraints-and-schemas.json` declare `expected_refusal: "WIRE_MEMBER"`.
- **Canonical NDJSON:** `speclint.py:1405` emits the hard-coded `"CHAIN_UNHEALTHY"` for all 17 and never compares against the declared code (the neighbouring loop at :1394 does compare).
- **Prose:** SPEC-02 assigns field-specific codes — `CHAIN_UNHEALTHY` for health fields (:63), `CHAIN_CLOCK_ERROR` for the clock watermark (:64), `CHAIN_OBSERVATION_VOID` for a missing bracket (:66). RUNNERS.md never mentions these fixtures.

RUNNERS.md:273-274 define `ok` as "observed outcome matched expected" and `refusal_code` as the code actually observed, so a Go or Rust implementation cannot match the published digest:
- if it observes `WIRE_MEMBER` (as the vector says), the refusal code differs;
- if it emits `CHAIN_UNHEALTHY`, it must set `ok=false`, which also differs;
- only copying Python's inconsistent `ok=true` with `CHAIN_UNHEALTHY` matches.

Speclint on a private clone of the tag:
```
NDJSON: 2857 rows, sha256=82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87 (= CHANGELOG:7)
chainview-missing-clock-watermark      WIRE_MEMBER  CHAIN_UNHEALTHY  CHAIN_CLOCK_ERROR (:64)
chainview-missing-observation-bracket  WIRE_MEMBER  CHAIN_UNHEALTHY  CHAIN_OBSERVATION_VOID (:66)
CONFIRMED: all 17 negative ChainView-ABI fixtures declare WIRE_MEMBER, the canonical NDJSON emits CHAIN_UNHEALTHY for every one (never checking the declared code), and SPEC-02 assigns field-specific codes to 6 of them
```
Rated BLOCKER under §5: freezing pins a self-contradictory contract into the rc1 Go+Rust gate, and any later fix changes the NDJSON digest. It has no real-chain impact; the lead may reclassify it as a must-fix-before-freeze HIGH.

**Fix:** decide the code, have speclint emit and assert `expected_refusal`, and document the fixtures in RUNNERS.md §7.2.

### VP-05 (MEDIUM) — negative fixtures that break stated invariants for unrelated reasons

- **What:** 62 REFUSE/UNCERTAIN ChainViews violate a SPEC-02:68 MUST (MTP decreasing, conflicting, or above tip MTP; spend before output; block above tip; name order) while expecting an unrelated code: `ORIGIN_BINDING_INVALID` 17, `GUARDIAN_INACTIVE` 15, `CRED_ISSUER_CLOSED` 9, and others.
- **Example:** `d10-m1-statement-0x0b-compromised-refuse` has MTP(748000)=1795220000 > MTP(749890)=1795215000 and expects `CRED_ISSUER_CLOSED`.
- **Why it matters:** an implementation that enforces the ABI's own MUSTs when it reads the snapshot returns a chain-level code instead and fails these vectors.
- **Why the gate misses it:** it checks MTP only on positive fixtures (speclint.py:2162).
- **Fix:** regenerate with consistent per-height MTP; no expected outcomes change.

### VP-06 (MEDIUM) — positive `origin_status` snapshots no node can produce

| Case | Problem | Reference observation check |
|---|---|---|
| `d17-mut-0x13-delay-min-144-promotes` | Header lag 46; `block_times` entry at 749800, above tip 749754; peer hash differs | `CHAIN_UNHEALTHY` |
| `d17-mut-0x13-delay-max-35000-promotes` | `best_header_height` 749800 below tip 784610 | `CHAIN_NODE_DISAGREEMENT` |
| `d17-mut-0x10-same-block-as-emancipation-locked-out` | `best_header_height` 750100 below tip 750120 | `CHAIN_NODE_DISAGREEMENT` |

The reference runner admits all three (PoC tail: `CONFIRMED: 3/3`). The spec leaves open whether origin evaluation runs the §4 observation check:
- SPEC-02:169: "Every chain-dependent decision executes inside one consistent observation";
- RUNNERS.md:175 lists no observation step for `origin_status`.

**Fix:** update `best_header_height`, peers, and `block_times` when the generator moves the tip, and state the rule in RUNNERS.md.

## 4. Verified clean

- **Discovery:**
  - 2336 ChainViews found (constraints 17, matrix 75, security 2230, traces 4/3/3/4; ledger and wire suites 0), with 0 duplicate JSON keys.
  - The only partial chain-like objects are signed receipt payloads and RFC 7396 patches.
  - Trace states were rebuilt per step from cumulative patches, and per-step verdicts were checked.
- **ABI:** all 2319 non-negative ChainViews validate against the closed `chainview.schema.json`; `runner-contract.schema.json` references `ChainViewSnapshot` for all 47 `chain` properties.
- **SPEC-02:68 invariants on all 630 positive ChainViews: 0 violations:**
  - blocks one-to-one and at or below tip, and each tx's block hash bound to its confirmed height;
  - MTP never conflicting, never decreasing, never above tip MTP;
  - spender never below the output it spends, and no mempool parent;
  - name updates at or below tip, bound to `blocks`, and ordered.
- **Also 0 in positives:**
  - bracket or rebracket differing from the tip;
  - broken spend linkage in either direction, double spends, spend cycles, spent OP_RETURNs, duplicate inputs, spends of `absent_txids`;
  - immature BIP68 inputs;
  - broken name-lineage linearity, registration, or script name.
- **Traces:** trace-01/03/04 states have no first-order violation.
- **speclint run (private clone):** `PASS: 0 errors`, 2857 rows, digest equal to CHANGELOG:7.
- **Gate does catch:** mutants B1, B2, B3, O1, T2, T3, T4, X1, X2, S1, S2, S5, S8, S9, S14, N2, N4, N10.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| `tooling/poc_physical_gate_misses_impossible_fixtures.py` | PARTIALLY FIXED | Still prints "2/632", but both hits are "update ≥ D blocks after the previous op" (E1/E2), not MTP; MTP-decreasing and the other draft.19 invariants are now 0. The "e.g. MTP(11)" wording is hard-coded text; 632 vs 630 is bookkeeping (it counts all trace states as positive). The gate still has no expiry or name-consensus rule. |
| `regression-d18/poc_chainview_abi_negatives.py` | FIX INTRODUCES NEW DEFECT | 0 of 1991 case snapshots are now ABI-invalid, but the negatives moved into the 17 fixtures behind VP-04 |
| `regression-d18/poc_mtp_slack_assurance.py` | FIXED (prose) | The "never falsely fail" claim is removed; SPEC-05:46 now advises re-signing; the 0.73% residual is unchanged but documented |
| `wire/poc_runner_chainview_abi_invalid_fixtures.py` | FIXED (reasoned) | The seed crashes with `KeyError` on a deleted case id; the runner contract now references the schema and the schema pass finds 0 invalid case snapshots (same caveat as VP-04) |

## 6. Dropped hypotheses

- **Waived ADMIT steps inside REFUSE cases (speclint.py:2440):** 0 such steps exist in the published data.
- **FIRSTUPDATE hits as false positives on unknown prevouts:** all 141 hits have a known plain-P2WPKH prevout.
- **The 3 witness mismatches as verdict-relevant:** those transactions are not consulted by Profile W; census only (VP-03).
- **`d17-mut-confirmed-height-zero-admit` (genesis coinbase spent at height 1):** a deliberate regression test for confirmed height 0; noted, not raised.
- **MTP stall / MTP equal to header time as findings:** second-order and harmless to verdicts; folded into VP-03.

## 7. Not covered

- The 58 negatives whose invariant violation carries a chain-family code were not adjudicated individually, nor were name/witness violations in negatives (see `physical_audit_output.txt` §7).
- Receipt payloads' `tip_hash`/`tip_height` were not cross-checked against the trace chain tips.
- Namecoin consensus behaviour was not confirmed on a live regtest node; the slice relied on `CheckNameTransaction` semantics and SPEC-02:51's own statement.

## Files

- **PoCs:**
  - `poc_verdict_pinned_on_unmineable_chain.py`
  - `poc_firstupdate_flag_contradicts_tx.py`
  - `poc_positive_fixtures_unmineable.py`
  - `poc_gate_mutation_matrix.py` (extended with mutants T6, C1, C2)
  - `poc_chainview_negative_fixture_code_split.py` (takes `--ndjson PATH`)
  - `poc_refuse_fixtures_violate_stated_invariants.py`
  - `poc_positive_origin_status_unobservable_chain.py`
- **Checker and helper:** `physical_audit.py`, `gate_harness.py`
- **Evidence:**
  - `physical_audit_output.txt`
  - `poc_gate_mutation_matrix_output.txt`
  - `positive_violations_by_rule.txt`
  - `refuse_fixtures_unrelated_code_violations.json`
