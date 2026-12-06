<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I wrote an independent clean-room checker and ran it over every ChainView in the 9 suites. The answer to the slice question is: **yes for the 9 listed invariants, no for physical coherence in general.**

- **Listed invariants hold.** Every positive, UNCERTAIN and non-exempt negative fixture passes all nine invariants RUNNERS.md:128 lists, and there are 0 positive opt-outs. The R22-7 checker also reports 0 on draft.23.
- **The fixtures are still not physically coherent overall.** The most serious case: 2 positive vectors have expected outcomes that contradict the fixture's own witness data. Following RUNNERS.md:124, the text-derived outcome differs from the expected one. I rate this BLOCKER, but the Go and Rust peers pass both rows, so a downgrade to HIGH is defensible (details in D-01).

I report 7 findings: 1 BLOCKER, 3 MEDIUM, 3 LOW.

# Slice D — ChainView physics (`v1.0.0-draft.23` @ `945e99c`), clean-room

## 1. Scope & method
- **Clean-room.** I built the checker only from the normative corpus and the vectors. I did not read or run `tools/` until my results were final. Sources:
  - `conformance/schemas/chainview.schema.json`;
  - SPEC-02 §1–§2.2 (:51, :68–69), §3.2 (:121–141), §3.3 (:148–153), §4 (:181), §5.1 (:203–204), §6.1;
  - SPEC-04 §6.1 (:234–249);
  - SPEC-05 §2.2–2.3 (:39–66);
  - SPEC-01 SL-WIRE-011 (object id);
  - RUNNERS.md §2.3 (:123–128), §4 (:185, :254, :260), §5.2, §6, §7.1.
- **Reused code.** I adapted the draft.22 slice-D code and re-checked every rule against the draft.23 text. The CNameScript grammar now accepts OP_NOP-only runs (D23-FIX-04), and it matches all 21 published goldens.
- **Snapshots: 2,675.**

  | Source | Snapshots |
  |---|---|
  | security `inputs.chain` | 2,280 |
  | security step arrays (`steps` 267, `pre_restart_steps` 4, `post_restart_steps` 7) | 278 |
  | matrix | 75 |
  | trace states after `chain_patch` (trace-01 4, trace-02 8, trace-03 9, trace-04 4) | 25 |
  | ChainView schema negatives | 17 |

  By scope: 752 positive, 2 UNCERTAIN, 1,883 non-exempt negative, 21 exempt, 17 schema-negative. The 2,637 non-exempt snapshots hold 68,830 txs, 49,284 input spend edges, 18,995 lineage updates, 49,283 `spent_by_txid` markers and 9,121 OP_RETURN outputs.
- **Exemption, defined strictly from the text.**
  - Case-level `allow_malformed_chain: true` (RUNNERS.md:128; `runner-contract.schema.json:1853`, `:3290`). It is held by 21 cases, all REFUSE: 20 SecurityCase and 1 MatrixCase (`CHAIN_OBSERVATION_VOID`).
  - The only other documented opt-outs are in RUNNERS.md:123:
    - bare `opreturn_hex` is allowed only in "malformed-frame negative fixtures";
    - minimal REFUSE snapshots may omit "non-essential `txs[]` materialization".
  - The flag has no execution semantics.
- **Categories.**
  - The ten requested: (a)–(j).
  - Supplementary physics checks:
    - lineage vs `txs`;
    - lineage registration vs the materialized tx;
    - lineage `prev_input` metadata vs the witness;
    - MTP lock and `floor((b−a)/6)`;
    - Namecoin name-tx consensus facts from SPEC-02:51 and SPEC-04:234;
    - global cross-snapshot consistency;
    - timelines R1–R9;
    - Tier-2 raw-tx txid recomputation.
  - `checker_selftest.py` injects 14 defects (every category including (j); a name-history-prevout double spend; the BLK-2 pattern); all are detected, the baseline is clean, and the `h` boundary control (`issued_at == MTP`) is not flagged.
- **Comparison, done after my results were final.**
  - **R22-7 `check_chainviews.py`** (verbatim copy, re-run on draft.23): 2,645 snapshots, 21 exemptions, **0 non-opt-out differences**. This matches my (a)–(j).
  - **speclint gate** (`speclint.py:2187–2630`), which explains what it misses:
    - It never compares `prev_input` metadata with witnesses (D-01).
    - Block-hash binding, lineage-vs-tx parity, MTP lock and `floor/6` run only `if is_positive` (`:2285–2291`, `:2533–2630`). This is why D-05 and D-07 pass.
    - It checks only `opreturn_hex` on lineage updates, not `opreturns[]` (D-07).
    - It has no name-tx consensus checks (D-02) and no cross-step checks (D-06).

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| (a) competing confirmed spends incl. name-history prevouts (txs inputs + lineage `prev_input` + implicit lineage edges) | `physical_checker.py` / `.log` | 0 non-exempt; 5 exempt |
| (b) `spent_by_txid` vs `inputs[]` / other confirmed spender; `absent_from_utxo=false` with a spender | same | 0 non-exempt; 6 exempt |
| (c) vout collisions; two lineages on one outpoint; `opreturns[]` vs `outputs{}` disagreement | same | 0 in all scopes |
| (d) parent height > spender height; confirmed spend of a mempool parent | same | 0 non-exempt; 3 exempt |
| (e) blocks / tx / name-update height > tip | same | 0 non-exempt; 1 exempt |
| (f) `firstupdate_self_funded` vs the FIRSTUPDATE inputs (both directions) | same | 0 contradictions; 9,316 flags, 9,063 verified against the materialized tx, 253 not materialized (negative 222, exempt 31) |
| (g) bare `opreturn_hex` | same | 0 non-exempt (no non-exempt tx carries `opreturn_hex` at all); 2 exempt |
| (h) contract/framework seal MTP vs assent `issued_at` | same (assents matched by `target_id = SHA256(JCS(contract))`) | 0 violations in 221 evaluated pairs (43 positive / 16 fixtures, min margin 15 s; 178 negative, min 0 s) |
| (i) bracket / `rebracket_tip` vs tip; tip age; first sight; clock | same | 0 non-exempt bracket mismatches. Stale tips occur only in 9 `CHAIN_TIP_STALE` negatives and 4 Class-2 boundary positives (≤ 5400 s). Clock incoherence occurs only in 7 `CHAIN_CLOCK_ERROR` negatives |
| (j) positive/UNCERTAIN case with `allow_malformed_chain` | same | 0 (all 21 flagged cases are REFUSE) |
| Per file | `physical_checker.log` | Non-exempt literal-category violations: 0 in each of security, matrix, trace-01..04. Constraints: 17 schema negatives, out of RUNNERS:128 scope. The other 2 suites hold no ChainView |
| How the 115 draft.22 violators were handled | `diff_repaired_fixtures.log` | 107 repaired (e.g. real NAME_NEW txs added), 8 newly flagged, 0 still violating, 0 expectation changes |
| BLK-2 fixture `d19-mc3-cand-fin-bad-owner-policy-refuse` | manual + checker | FU `83b80aba…` now spends a NAME_NEW (`5114…6d0014ea09…`) with a matching trailing script |
| Within-snapshot MTP lock | `x5` | 0 non-exempt |
| Lineage vs `txs` (draft.21 M-12) | `x1` | 0 contradictions except 1 designed negative (`d19-mc3-v13-tx13-height-mismatch-rejected`) |
| OP_RETURN authority (M-10) | `regress_d22_poc_opreturns_vs_outputs_authority.py` | NOT-CONFIRMED: `d14-b12` frame is at vout 1 in both `outputs{}` and `opreturns[]`; RUNNERS.md:123 defers to SPEC-02:68 |
| CNameScript vs nc28.0 (D-04) | `poc_regress_d04_cnamescript_nop_only.py` | NOT-CONFIRMED (fixed): SPEC-02:127 accepts OP_NOP-only runs; 0 divergences; P2A, P2TR and multisig excluded |
| Txid recomputation from raw bytes (only Tier-2 pages carry raw txs) | `tier2_txid_check.py` | 31/31 positive pages consistent (txid, prevout chain, merkle and coinbase branches, header hash, name output, version). 9 negatives fail exactly their tested check |
| Lineage `sighash_bytes` vs witness (set comparison) | `sighash_lineage_vs_witness.py` | 3,571 agree; 3 positives disagree → D-01 |
| Checker self-test | `checker_selftest.py` | 14/14 detected, baseline clean |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| D-01 | BLOCKER | Two positive vectors expect a non-SIGHASH_ALL outcome that exists only in lineage `prev_input.sighash_bytes`; the materialized witness, which verifiers MUST parse, is SIGHASH_ALL, and the text-derived outcome promotes B_2 | RUNNERS.md:124; SPEC-02:150, :203–204; SPEC-04:242, :244, :249 |
| D-02 | MEDIUM | M-9 not fixed: 12 positives (4 new from D23-FIX-02) hold consensus-impossible name txs; the version-2 positive only lost its flag | RUNNERS.md:128; SPEC-02:51; SPEC-04:234; CHANGELOG.md:23 |
| D-03 | MEDIUM | 3/6 D22-FIX-03 vectors still do not isolate their boundary (vectors byte-identical to draft.22) | SPEC-04:238, :244; CHANGELOG.md:7 |
| D-04 | MEDIUM | The same alternative-drop-form bytes expect PASS and REFUSE in direct suites, while a runner vector ADMITs that class; the §5.2 parse mode for `negative[]` is unstated | SPEC-02:127, :138; RUNNERS.md:306 |
| D-05 | LOW | Exemption criterion is not derivable and is applied inconsistently: 5 unflagged negatives present adapter-MUST-violating ChainViews by design, while the same class is flagged elsewhere | RUNNERS.md:127–128; SPEC-02:68 |
| D-06 | LOW | L-5 not fixed: 19 step-array cases / 34 transitions still rewrite observed history (28/44 counting same-tip header/MTP/first-sight rewrites) | SPEC-02:68, :181; RUNNERS.md:185 |
| D-07 | LOW | D23-FIX-10 wording overstates: name histories are not completely materialized, and MTP is harmonized only within snapshots | CHANGELOG.md:23, :77; RUNNERS.md:123; SPEC-02:68 |

### D-01 (BLOCKER) — expected outcome rests on lineage sighash metadata that the fixture's own witness contradicts
- **Anchors:**
  - RUNNERS.md:124: "When `inputs[i].witness` … is present, verifiers MUST parse raw witness stack items directly … to evaluate Witness Profile `W` … and signature-position-only `sighash_bytes` extraction."
  - SPEC-02:150, owner-authored: "every authorizing ECDSA signature in that input's witness is valid strict BIP-66 … ending with sighash byte `0x01`".
  - SPEC-02:203–204: W is applied to every input of `0x13` txs, P2WPKH "sig … ending with `0x01`".
  - SPEC-04:242 (i): tx13 "is non-`SIGHASH_ALL`" → inert.
  - SPEC-04:244 (iii): the T_offer must be "Witness Profile `W` owner-authored".
  - SPEC-04:249: "unconditionally promote".
- **Case A: `d12-h1-non-sighash-all-0x13-inert-admit`** (`security-conformance.json:927`; NDJSON row 1179, ADMIT_AUTONOMOUS).
  - The lineage `prev_input.sighash_bytes` of tx13 `67c8641c…@749600` is `[129]` (0x81).
  - The tx13 input spending `51b9be8e:0` has the witness `[DER…01, pk]` with `HASH160(pk)` equal to the trailing script `0014 88e834d4…`.
  - All 3 inputs pass W.
- **Case B: `d19-mc3-v13-t-offer-non-owner-authored-rejected`** (`:2026`; NDJSON 2278).
  - T_offer `ed4014d7…@749450` has `sighash_bytes = [2]`.
  - Its witness signature ends in `0x01`.
- **Failure scenario.** Parsing the witness as RUNNERS.md:124 requires gives SIGHASH_ALL. Every SPEC-04:244 condition then passes:
  - version is `0x7100`;
  - tx13 writes `{}`;
  - W holds and the update is non-transfer;
  - delay 144 is in `[144, 35000]`, from `name_recovery` mode `none` (case A) or `delay_blocks` 144 (case B);
  - exactly one qualifying consent input;
  - `b2_reg` is a FIRSTUPDATE before h_13;
  - maturity `h_13 + 144` is at or below the tip;
  - there is no 0x10 or 0x0c after h_13;
  - B_2's script is unchanged and it carries no alien `link.origin`.

  So B_2 is promoted. In case B it is also activated at 749644 by `f9f469fa` writing `link.origin == origin_id`. The bundle carries the matching voluntary binding (`id == cand_id`). The text-derived active name is `id/alice-v2`. The expected values are `expect_active_name: id/alice-v1` and `expect_rebind_outcome: rejected`, so the row is `ok:false` (RUNNERS §7.1).
- **Corpus convention.** The other non-SIGHASH_ALL vectors encode the sighash in the witness: 14 positive witnesses carry 0x81 or 0x02.
- **A third instance, not outcome-changing.** `d22-fix06-cnamescript-empty-tail-non-truncation-admit` (:2680) has lineage `[]` against a witness ending `0x01`. The spent output is `unsupported_script`, so custody is broken regardless.
- **Severity caveat.** The Go and Rust clean-room peers pass both rows, so they read `prev_input.sighash_bytes`. The corpus never makes that field authoritative, and RUNNERS.md:124 says the opposite. This fits the SHARED.md BLOCKER definition ("a vector outcome … contradicting the 41-file corpus") and mirrors draft.22 BLK-2 (a flag contradicted by its own tx). The lead may downgrade to HIGH given the peer evidence.
- **Confirmation step for the lead.** Set `prev_input.sighash_bytes := [1]` on the two updates and the reference should flip. Setting the witness sighash byte to 0x81 / 0x02 instead should leave it unchanged.
- **PoC:** `poc_lineage_sighash_vs_witness.py` → `RESULT: CONFIRMED 2 positive vectors (…) expect a non-SIGHASH_ALL outcome that exists only in lineage prev_input.sighash_bytes; the materialized witness (which RUNNERS.md:124 says MUST be parsed) is SIGHASH_ALL and every other SPEC-04:244 condition passes, so the text-derived outcome promotes B_2 instead` (exit 0).
- **Fix:**
  - Rebuild both fixtures so the DER signature carries the tested sighash byte.
  - State that when a witness is present it is authoritative and `prev_input.sighash_bytes`/`witness_policy` MUST equal what it yields.
  - Add that cross-check to the coherence gate.

### D-02 (MEDIUM) — positives still built on consensus-impossible name transactions (M-9)
- **Anchors:**
  - RUNNERS.md:128: every positive "obeys global `ChainView` physical-coherence invariants"; the flag is "reserved strictly for explicit negative defense-in-depth fixtures".
  - SPEC-02:51: two-step NAME_NEW→FIRSTUPDATE; "use transaction version `0x7100`".
  - SPEC-04:234: "`nVersion = 0x7100`, max 1 name-input and max 1 name-output".
  - CHANGELOG.md:23: "forbidding `allow_malformed_chain=true` on positive cases".
- **Observed: 12 positives, 26 instances.** Up from 8 in draft.22.
  - **Name outputs without a name input** (FIRSTUPDATE or NAME_UPDATE outputs with no NAME_NEW or name input).
    - Old cases: `d19-mc3-b2inv-idx0-authorship-guard-rejected`, `d19-mc3-v13-missing-b2nrec-same-height-fu-incomplete`, and five `d22-fix03-*` vectors.
    - New in draft.23: all four D23-FIX-02 vectors, `d23-fix02-0x13-{b1-self-change,thief-decoy-other-name,b2-tx-not-firstupdate,decoy-prevout-exact-h13}-*`, at :2725–2727 and :2816. Example: FIRSTUPDATE `6871dc41…` spends only a P2WPKH output. Phantom updates also appear, e.g. `b66e3f52…` is a NAME_UPDATE of B_1's own name, at a height where B_1's real output is unspent.
  - **Version-2 name txs:** `d19-mc3-v13-u13-version2-rejected` (:2022) and `d22-fix03-0x13-uoffer-non-name-version-rejected-admit`.
  - **Second live FIRSTUPDATE of `id/alice-v2`:** 2 positives.
  - **Lineage registration contradicted by the materialized tx:** `names[id/alice-v2].registration = 68c9026e…:0` is a P2WPKH output, or a FIRSTUPDATE of `id/victim-b2`.
  - **The version-2 positive.** Its chain is byte-identical to draft.22. Only the flag was deleted, and the note dropped the word "malformed-chain".
  - **Outcomes** follow from SPEC-04:242/:244, which define defense-in-depth rules (nVersion ≠ 0x7100, etc.) that only an impossible chain can exercise. These rows are not load-bearing.
- **PoC:** `poc_positive_consensus_impossible_name_txs.py` → `RESULT: CONFIRMED 12 positive fixtures (4 added by D23-FIX-02) contain name transactions no Namecoin chain can hold; the version-2 positive merely lost its allow_malformed_chain flag (chain unchanged=True)` (exit 0).
- **Fix:** add the name-tx consensus facts to the RUNNERS.md:128 invariants. Then either allow the flag on defense-in-depth positives, or rebuild these fixtures with realizable name txs (a real NAME_NEW input, a name input, version 0x7100).

### D-03 (MEDIUM) — D22-FIX-03 vectors still non-isolating (draft.22 REPORT M-12, part 1)
- **Anchors:** SPEC-04:238 and :244 (iii); CHANGELOG.md:7 ("100% closure").
- **Observed:**
  - `d22-fix03-0x13-ptx-{at-exact-h13,diff-trailing-spk,no-vout0}-inert-admit` (:2693–2695) are byte-identical to draft.22.
  - Each candidate is also "not on b2_reg", because it is a NAME_UPDATE with no name input. An off-by-one in `h_offer < h_13` or a missing SPK check would still pass.
  - `no-vout0` pins a vout-0 rule that is absent from SPEC-04.
- **PoC:** `regress_d22_poc_fix03_vector_isolation.py` → `RESULT: CONFIRMED 3/6 D22-FIX-03 vectors are inert for a textual reason other than the boundary they claim to pin (1 pins a non-textual vout-0 rule)` (exit 0).
- **Fix:** rebuild each vector around a T_offer that genuinely spends `b2_reg` and fails exactly one condition.

### D-04 (MEDIUM) — alternative drop form: identical bytes expect PASS and REFUSE (draft.22 REPORT M-12, part 2)
- **Anchors:**
  - SPEC-02:138: owner-authored "alternative consensus drop forms … with minimal pushes and valid SegWit v0 `<trailing_script_pubkey>` remain valid".
  - SPEC-02:127: SealLink-authored outputs MUST use "standard wallet drop forms".
  - RUNNERS.md:306: a "binary-safe `CNameScript` parser" is named only for `consensus_raw_positive[]`.
- **Observed:**
  - `ledger-scripts-and-opreturn.json:338` (`consensus_raw_positive#cnamescript-noncanonical-drop-seq`) expects PASS.
  - `:395` (`negative#nc-noncanonical-drop-drop`) expects REFUSE `CHAIN_SCRIPT_UNSUPPORTED`.
  - Both carry the same bytes: NAME_UPDATE, minimal pushes, separator `7575`, P2WPKH tail.
  - The new runner vector `d23-fix04-cnamescript-alt-drop-3x-admit` (:2733) ADMITs this class (separator `757575`).
- **Failure scenario:** under SPEC-02:138, a clean-room direct-suite runner returns PASS for `negative#nc-noncanonical-drop-drop`, so the row fails. Only an unstated "authoring-rule" mode reproduces it.
- **PoC:** `poc_cnamescript_dropform_direct_vs_runner.py` → `RESULT: CONFIRMED the same alternative-drop-form bytes are PASS (consensus_raw_positive) and REFUSE CHAIN_SCRIPT_UNSUPPORTED (negative), a runner vector ADMITs that class per SPEC-02:138, and RUNNERS.md §5.2 never says which rule negative[] applies` (exit 0).
- **Fix:** state in §5.2 that `negative[]` applies the SPEC-02:127 authoring profile, or move/re-expect `nc-noncanonical-drop-drop`.

### D-05 (LOW) — exemption applied inconsistently (cross-check of the Go peer)
- **Anchors:**
  - RUNNERS.md:128: the flag is for fixtures that "intentionally present a malformed … `ChainView`"; invariant "active `blocks[bh] <= tip_height`".
  - RUNNERS.md:127: active iff `blocks[block_hash] == confirmed_height`.
  - SPEC-02:68: "adapters MUST populate `blocks[block_hash] = confirmed_height` for ALL confirmed txs".
- **Observed:** my checker independently finds exactly the Go peer's 5 cases. Each tests precisely this incoherence, carries no flag, and has an expected refusal that follows from the text.

  | Case | Line | Defect |
  |---|---|---|
  | `d19-mc2-name-orphan-update-block` | 1926 | confirmed record with no active block mapping |
  | `d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse` | 2421 | confirmed record with no active block mapping |
  | `d21-fix28-orig-b1-missing-block-hash-refuse` | 2603 | confirmed record with no active block mapping |
  | `d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse` | 2645 | confirmed record with no active block mapping |
  | `d19-mc3-v13-tx13-height-mismatch-rejected` | 2024 | lineage says confirmed, tx record is unconfirmed |

  - **Same class, opposite flag:** `d17-bs4-orphan-issuance-block-hash-refuse` (:1429) is flagged.
  - **Same pattern for corrupt history scripts:** `d8-mk-resolve-name-corrupt-hist-script` is flagged; `d11-bnd-resolve-name-*-unavailable` (:879–880) is not.
  - **Further unflagged impossible negatives:** 6 lineage-discontinuity cases and 5 consensus-impossible name-tx cases.
  - **Under the alternative reading** of "active `blocks[bh]`" (every confirmed record maps to an active block), 4 of these violate RUNNERS.md:128 literally.
  - **Not load-bearing.**
- **PoC:** `poc_unflagged_malformed_negatives.py` → `RESULT: CONFIRMED 2 defect classes appear both with and without allow_malformed_chain among negatives; 5 unflagged negatives (= the Go peer's 5) intentionally violate SPEC-02:68 adapter MUSTs while d17-bs4-orphan-issuance-block-hash-refuse (same class) is flagged` (exit 0).
- **Fix:** define the invariant set precisely, including record-to-active-block binding and lineage parity, and flag every fixture whose tested defect is a ChainView incoherence.

### D-06 (LOW) — step-array timelines still rewrite history (L-5)
- **Anchors:**
  - SPEC-02:68: blocks are 1-to-1; "MTP(11) lock everywhere".
  - SPEC-02:181: a durable `first_sight` per block hash.
  - RUNNERS.md:185, :254: sequential stateful steps.
- **Observed:** under the draft.22 rules R1–R5, 19 cases / 34 transitions, against 17/31 in draft.22.
  - 2 cases were newly broken by draft.23 regeneration: `d16-mut-session-executor-ref-all-refusal-paths` and `d17-dec3-record-head-default-catches-manifest-rollback` (:1399). In the latter, the same FIRSTUPDATE txid `845ebd8c…` carries a different manifest head between steps.
  - With R7–R9 (same-tip header/MTP/first-sight rewrites): 28 cases / 44 transitions, down from 55/95.
  - Example: `d10-l1-bearer-reorged-anchor-and-missing-target-refuse` (:719) reaches its Class-2 "4000 s" ADMIT step by rewriting the header time and first sight of the unchanged tip `ad031c77…`.
  - Not load-bearing, because each step is evaluated on its own snapshot.
- **PoC:** `poc_step_timeline_rewrite_d23.py` → `RESULT: CONFIRMED 19 unflagged step-array cases (34 transitions) still rewrite observed history under the draft.22 rules, 28 cases (44 transitions) incl. same-tip header/MTP/first_sight rewrites` (exit 0).
- **Fix:** advance the tip block (new hash or height) whenever a step changes chain facts, or document that steps are independent worlds.

### D-07 (LOW) — D23-FIX-10 wording overstates
- **Anchors:**
  - CHANGELOG.md:23: "harmonizing `block_time`/`MTP` across all non-exempt snapshots, materializing complete name histories in `chain.txs`".
  - CHANGELOG.md:77: "enforced `MTP(11)` `floor((b-a)/6)` spacing".
- **Observed:**
  - **Positive lineage txs not materialized:** 6 fixtures / 12 txs.
  - **Lineage SLNK frames missing from the materialized tx:** 2 positives (`d10-f3-…-0x20-admit` :651, `d14-b09-…-admit` :1123). Both are outcome-neutral, because those frames are ignored.
  - **Negative lineage txs not materialized:** 1,700 fixtures / 6,351 txs (permitted by RUNNERS.md:123).
  - **MTP:**
    - the MTP lock holds within every non-exempt snapshot;
    - 17 non-exempt negatives stall `floor((b−a)/6)`;
    - 226 block hashes carry conflicting MTPs across non-exempt snapshots;
    - speclint harmonizes MTP only for positives.
- **PoC:** `poc_d23_fix10_claim_scope.py` → `RESULT: CONFIRMED D23-FIX-10 wording overstates: 8 positive fixtures lack complete materialized name histories, 17 non-exempt negatives violate the MTP floor((b-a)/6) spacing CHANGELOG.md:77 says is enforced, and block MTPs are harmonized only within (not across) snapshots` (exit 0).
- **Fix:** narrow the CHANGELOG/README wording, or extend the gate to negatives and to `opreturns[]`.

## 4. Prior-finding regression

| draft.22 ID | Status at draft.23 | Evidence |
|---|---|---|
| BLK-2 (self-funded flag vs FU tx) | FIXED | FU `83b80aba` spends a matching NAME_NEW; (f) has 0 contradictions in 9,316 flags |
| H-2 / slice D-01 (coherence claim) | FIXED for the 9 listed invariants | 0 non-exempt violations by my checker and by R22-7; 107 fixtures repaired, 8 flagged. Residue: D-01, D-02, D-05 |
| M-9 / D-02 (flag on positive; impossible txs) | NOT FIXED (re-labelled) | Flag deleted with the chain unchanged; 12 positives, +4 new → D-02 |
| M-10 / D-03 (OP_RETURN authority) | FIXED | RUNNERS.md:123 follows the SPEC-02:68 precedence; `d14-b12` is consistent |
| M-12 (D22-FIX-03/-06 isolation) | PARTLY | FIX-06 runner vectors added (3 `d23-fix04-*`). FIX-03 vectors unchanged → D-03; direct-suite conflict → D-04 |
| draft.21 M-12 (lineage vs `txs`) | FIXED | 0 contradictions apart from 1 designed negative |
| M-19 (seal after assent) | FIXED | (h) 0/221 pairs; `d18-dec7b` seal MTP is 1795218985 < `issued_at`, and `anchor_time` equals the chain MTP (1795219975) |
| L-5 / D-07 (timelines) | NOT FIXED | → D-06 |
| D-04 (OP_NOP-only CNameScript) | FIXED | SPEC-02:127; 0 divergences; vector `id/d23-cn` |
| D-05 (FIX-03 isolation) | NOT FIXED | → D-03 |
| D-06 (FIX-06 coverage) | PARTLY | Runner coverage added; the direct-suite clash remains → D-04 |
| Prior notes N-1 to N-9 | | **N-1** (`anchor_time`) fixed. **N-3** (empty-tail witness) persists → D-01 third instance. **N-4** (1024-byte confirmed values) persists in 2 negatives. **N-9**: `now` regresses in 3 step arrays. Remaining notes are tracked in other slices |

## 5. Notes (unconfirmed)
- **N-1 (witness policy).** `prev_input.witness_policy = unknown_unspent_spk` contradicts a witness that resolves the policy in `d17-mut-b2-unknown-spk-incomplete-refuse` (:1552). In 5 other cases the witness public key does not match the spent script. Not shown to be load-bearing.
- **N-2 (D23-FIX-02 coverage).** The sentence "When `b2_reg` is missing from `names[]` …" (SPEC-04:244 (iii)) is not exercised by any of the 5 D23-FIX-02 0x13 vectors: all keep `b2_reg` in `names[]` (`scan_0x13_b2reg_presence.log`). This is for the SPEC-04 slice.
- **N-3 (Go "missing corroboration" items).** My count:
  - 24 dangling `spent_by_txid` instances (20 negative fixtures, plus `d10-h4…` steps 3 and 5 in a positive case);
  - 1 spender without inputs;
  - 3 spent outputs without `spent_by_txid`.

  These are optional fields and unverifiable references, mostly the tested "missing tx" condition, so they are not contradictions.

  Separately, SPEC-02 §6.1 ("`gettxout == null` → adapter MUST report `absent_from_utxo = true`") is in tension with §2.2, which emits it only when no spender is found.
- **N-4 (vector note).** The note on `d20-fix23-risk-class2-agent-brief-4000s-tip-age-admit` says "Risk Class 2 7200s cap"; SPEC-02:181 sets Class 2 at 5400 s. 165 security notes still cite private implementation functions (e.g. `_verify_backing_grant_chain` ×15).
- **N-5 (cross-case reuse).** Across non-exempt fixtures: 8 block hashes have more than one height, 226 more than one MTP, 118 outpoints more than one script, and 24 txids different inputs. This is cosmetic, because cases are evaluated independently.

## 6. Files created
All in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/D-chainview-physics/`:
- **Checker:**
  - `pc_prims.py`, `cvload.py`, `physical_checker.py` (+ `.log`, `physical_checker_results.json.gz`)
  - `checker_selftest.py`, `prims_golden_check.py` (+ `.log`)
  - `coverage_stats.py` (+ `.log`)
- **Supplementary scans:**
  - `timeline_checker.py`, `global_consistency.py`, `tier2_txid_check.py`
  - `sighash_lineage_vs_witness.py`, `scan_0x13_b2reg_presence.py`
  - `survey_chainviews.py`, `diff_repaired_fixtures.py`
  - each with its `.log`
- **R22-7 comparison:** `r22_7_check_chainviews_verbatim.py`, `run_r22_7_checker.py` (+ `.log`).
- **Finding PoCs:**
  - D-01 `poc_lineage_sighash_vs_witness.py`
  - D-02 `poc_positive_consensus_impossible_name_txs.py`
  - D-03 `regress_d22_poc_fix03_vector_isolation.py`
  - D-04 `poc_cnamescript_dropform_direct_vs_runner.py`
  - D-05 `poc_unflagged_malformed_negatives.py`
  - D-06 `poc_step_timeline_rewrite_d23.py`
  - D-07 `poc_d23_fix10_claim_scope.py`
- **Regression and clean checks:**
  - `poc_regress_d04_cnamescript_nop_only.py`
  - `regress_d22_poc_{coherence_claim_false,opreturns_vs_outputs_authority,malformed_flag_positive_misuse,fix06_minimal_push_runner_coverage}.py`
  - `prior_d22_pocs/` (verbatim draft.22 copies)
- **Runner:** `run_all.sh` reruns everything from the repo root in about 90 s and writes `poc_run.log`.
