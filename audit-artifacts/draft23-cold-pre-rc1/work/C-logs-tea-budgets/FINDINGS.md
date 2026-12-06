<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice C (`C-logs-tea-budgets`): SealLink v1.0.0-draft.23 clean-room audit of 0x14 logs, TEA, catch-up proofs and wire budgets

**Bottom line:** 2 BLOCKER, 1 HIGH, 2 MEDIUM, 3 LOW.
- **BLK-6 is fixed on the TEA path only.** A compact multi-hop TEA now refuses `CHAIN_FRAME_INVALID`. The same false ADMIT still happens on the stateful warm-journal handover path (C-02).
- **Lead adjudication (C-01):** the text does not determine the ADMIT of `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit`. `CHAIN_FRAME_INVALID` is an equally literal reading. I sent the lead an early verdict message.
- **Prior findings:**
  - H-1, M-4, M-6 and C-09 are fixed.
  - M-5, M-7, M-8 and L-4 are partly fixed.
  - L-17 is unchanged.

## 1. Scope & method

**Clean-room boundary.** I read no `tools/*.py` or other implementation code, and did not read the draft.23 clean-room branches. The Rust result cited in C-01 comes from the lead's message.

**Corpus read:**
- `spec/SPEC-05-contracts-and-credentials.md` lines 91–229.
- `spec/SPEC-02-ledger-and-names.md:153`; SPEC-01 §7 (pipeline steps).
- `profiles/PROFILE-artifact-v1.md:23–39`.
- Schemas:
  - `schemas/log.schema.json` (TrustedEpochAnchor, Rfc9162ConsistencyProof, PredecessorTerminalCheckpoint);
  - `schemas/invocation.schema.json` (log-head JournalEntry, ClosureSubject log_seal);
  - `schemas/runner-contract.schema.json` (LogCtx, LogHeadSeed, ExecutorCfg);
  - `schemas/contract.schema.json`.
- `vectors/RUNNERS.md:90–110, :174, :236–:241`.
- `CHANGELOG.md:5–33` (informative only).

**Data:**
- `security-conformance.json`: 2,813 cases, of which 522 are in this domain (37 of them new d23 vectors).
- `wire-jcs-and-hashes.json`.
- The canonical NDJSON (sha `214c7a03…`) was used only to look up row numbers.

**Tools I wrote:**
- `cl23.py`: clean-room primitives (JCS, H_tag, log_id, MTH/peaks, RFC 9162 inclusion/consistency, SMT), plus a word-for-word implementation of draft.23 rule (v).
- `tea23.py`: cold lineage derivation of the draft.23 rules:
  - SPEC-05:155–160 (TEA);
  - :105 and SPEC-02:153 (custody-aware `0x0b`, `h_seg`, `min_log_root_height`);
  - :177 (UTXO spine).

**Reproduce:** `bash audit-artifacts/draft23-cold-pre-rc1/work/C-logs-tea-budgets/run_all.sh` runs sequentially in about 75 s. Logs go to `logs/`; the summary is `logs/run_all.log`.

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Rule (v) in SPEC-05:195 (H-1 fix), implemented literally | `run_rfc9162_d23.py` | 16/16 `rfc9162_consistency_proofs` rows (NDJSON 3244–3259). 780/780 honest proofs (0<m<n≤40) verify; 2,301/2,301 mutated proofs rejected. The draft.22 inverted wording scores 12/16. Note: no RFC 9162 verifier can authenticate a declared `second` size on its own (proof (1,3) also verifies as (1,4) against MTH3), so the text's size binding is what protects it. |
| V2 | `first < 1` guard (D23-FIX-07f F-10c) | `log.schema.json:405` (`first`/`second` are `PositiveUint53`), rule (i), new row `first-zero-refuse` | The new row is the honest m==0 input (empty root, empty proof). An RFC 6962-style reader fails 2/16 rows, which resolves prior slice note N2. |
| V3 | D23-FIX-05 claims are in normative text | SPEC-05:155 ("**`ancestor_log_ids` is MANDATORY whenever `predecessor_log_id` is present AND `predecessor_log_id != root_log_id`** … MUST fail closed **`CHAIN_FRAME_INVALID`**"), :156, :157 (strict stop), :158 (csid binding → `LOG_COMPROMISED` + durable closure) | All three are present. The mandatory rule is text-only: `log.schema.json:365–372` changed only the description, because JSON Schema cannot compare two values. |
| V4 | Text derivation of cold `log_checkpoint` vectors | `derive_tea_cases_d23.py` | 71/73 match: all 15 d23 vectors, all 39 older cold TEA vectors and 17 predecessor-only vectors. The 2 misses are pre-draft.23 non-TEA vectors (see N2). |
| V5 | BLK-6 scenario re-run on the TEA path | `poc_blk6_tea_variants_d23.py` | Compact TEA → `CHAIN_FRAME_INVALID` on both the freeze and the closure fixture. A reordered list gives the same CIC/LC as the complete list. An unrelated-lineage TEA → `CHAIN_FRAME_INVALID`. |
| V6 | D23-FIX-05 vectors exercise each rule | vector inventory | Mandatory list: `…multihop-no-ancestors-0x0b-l1-refuse`, `…-compromised-l1-refuse`. Strict stop: `…tea-trailing-pred-below-tea-refuse`. csid binding: `…nonterminal-forged-prev-cp-id-compromised`. Invariants: bad-first, bad-last, contains-self. Positives: `…multihop-seq1-valid-ancestors-admit`, `…1hop-seq4096-max-boundary-admit`. Each is discriminating in my derivation, except where C-05 says otherwise. |
| V7 | D23-FIX-03: all three claims are normative | SPEC-05:226 | (1) Rebound/origin pin is evaluated independently and before `parsed_cp`'s role signature. (2) Origin wire validity and `origin_id` are checked first → `ORIGIN_UNVERIFIED`. (3) The "**8-code** Mode-4 … minus `CRED_ISSUER_CLOSED`" set. The 4 vectors match the text: one origin signature byte 85→84, a different origin, `{"malformed": true}`, and a `0x0b` on the origin CA. Claim 3 on the log issuer's role-break path is unvectored (C-05c). |
| V8 | Catch-up proofs | `eval_catchup_proofs.py` | 70 embedded proofs. Every proof inside an ADMIT vector verifies under the text-bound sizes. |
| V9 | Prior M-4 (prefix retention) | SPEC-05:157 strict stop + `d23-fix05-tea-trailing-pred-below-tea-refuse` | A full TEA plus a genuine prefix [L4, L3] → `CHAIN_FRAME_INVALID`. draft.22's lenient retention would ADMIT, so the vector discriminates for `log_checkpoint`. |
| V10 | Prior M-6 (wire budgets) | SPEC-05:206, PROFILE-artifact:23; `measure_budgets_d23.py` | Examples are now "illustrative", with a MUST to size quorums and hops. Measurements: 24 zero-hop notaries = 178,779–1,784,307 B depending on role keys (1/16/32) and SMT size (16/32/256), so "~605 KB" is in range. One 64-hop 32-of-32 P2WPKH lineage = 845,664 B (fraud Mode 2a) / 848,280 B (ticket) vs "~841 KB" (≤0.9% off). 32 notaries (1,418,451 B) and release + notary dual 64-hop (1,693,667 B) exceed 1 MiB, as the text now says. |
| V11 | Prior M-8 (structured continuation) | `inventory_mode4_vout1.py` | 4 new structured seq-2 vectors convict: unlawful vout 1 for non-terminal, handover and EOL non-P2A, plus an EOL extra vout 3. |
| V12 | Prior C-09 editorial residuals | grep | 5/5 fixed: `log.schema.json:403` description; `TrustedNotaryPin` removed; :141 exemption now includes the frozen head; a single RUNNERS row (:275); "O(1) wire space" removed. |
| V13 | TEA field set, text vs schema | SPEC-05:155 vs `log.schema.json:343–398` | 17/17 fields equal. |
| V14 | Log-side D23-FIX-07b vectors | `derive_tea_cases_d23.py` | 4/4 under the "genesis-seal tx height" reading. The `< h_seg` boundary is consistent with the exact vector. See C-03 for the caveat. |
| V15 | Facts behind the C-01 vector | `poc_tea_inclusion_checkpoint_scope.py` | Every cryptographic element verifies (listed in C-01). |

## 3. Findings

| ID | Severity | Title | Anchors |
|---|---|---|---|
| C-01 | **BLOCKER** | Corpus never says which checkpoint walks a configured TEA governs; ADMIT of `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit` is one of two literal readings (lead adjudication) | SPEC-05:141, :155, :157, :158, :164; PROFILE-artifact:35; RUNNERS:104, :109; SPEC-06:121 |
| C-02 | **BLOCKER** | BLK-6 false ADMIT survives on the warm O(1) persisted-log-head handover: interior-ancestor `0x0b(log_seal)` / `LOG_COMPROMISED` are invisible to stateful verifiers | SPEC-05:107, :110, :176, :157, :162, :186, :189; `invocation.schema.json:921–958`; runner-contract `LogHeadSeed` (:7514) |
| C-03 | HIGH | D23-FIX-07b log side: `log_root_height` is undefined, cannot be computed on TEA/warm paths, and the on-chain vector does not exercise the rule | SPEC-05:105, :211, :220; SPEC-02:153; `invocation.schema.json:481,488`; `log.schema.json:343–398` |
| C-04 | MEDIUM | Catch-up size binding still largely unpinned: consistency `first` and inclusion `leaf_index`/`tree_size`; `reorg_prev_*` has 0 vectors at the 5 wire sites (prior M-5 residue) | SPEC-05:194–197; PROFILE-artifact:35, :38 |
| C-05 | MEDIUM | Normative MUSTs without a discriminating vector: Gatekeeper/credential/release TEA, structured Mode 4 seq==1 vout 1, D23-FIX-03 log-issuer role break, fraud-path strict stop, freezes on deeper ancestors | PROFILE-artifact:39; SPEC-05:220, :225, :226, :157, :186; RUNNERS:174 |
| C-06 | LOW | Superfluous consistency proofs: draft.23 pins only the `max_seq == 1` case, with an ambiguous refusal code; other cases remain "verify or ignore" (prior L-4 residue) | SPEC-05:195 (note), :196, :197; SPEC-01 §7 step 8 |
| C-07 | LOW | Normative check defined by implementation identifiers (`_verify_rebound_pin`, `ignore_role_break`); an ADMIT vector depends on a member the closed normative type forbids | SPEC-05:226; `log.schema.json` PredecessorTerminalCheckpoint; runner-contract SecurityCase |
| C-08 | LOW | `seallink-contract/1` with 32 parties holding 32-key policies cannot fit its 65,536 B cap (prior L-17, unchanged) | SPEC-05:24; `contract.schema.json`; `registry/object-types.json` |

### C-01 (BLOCKER): which walks does a configured TEA govern? (lead adjudication)

**Vector** (runner `invocation`, canonical NDJSON row 3051 = ADMIT):
- `executor_cfg.trusted_epoch_anchor` = TEA(notary log L `ae201425…`, seq 2, non-terminal).
- `bundle.notary_log_ctx`:
  - `checkpoint` = the inclusion checkpoint, L seq 1, whose `batch_root` contains the act;
  - `head_checkpoint` = L seq 4;
  - `checkpoints_proof` with leaf 0 and tree size 3;
  - no `predecessor_chain`.

**Anchors:**
- SPEC-05:155 scope: "Whenever a cold or warm checkpoint walk OR `verify_log_fraud` validates against a pinned `TrustedEpochAnchor`".
- SPEC-05:157: "The UTXO/handover walk **MUST actually encounter** the configured `TrustedEpochAnchor` … MUST NEVER silently walk past a configured `TrustedEpochAnchor` to genesis … (`CHAIN_FRAME_INVALID` if missed or bypassed!)".
- SPEC-05:158: "reject any non-exact checkpoint on `anchor.log_id` with `p.seq <= anchor.seq`".
- In favour of ADMIT:
  - SPEC-05:141: "optional `expected_log_id` / policy-only `trusted_epoch_anchor` check, verify `0x14` checkpoint inclusion, ancestor chain, heartbeat freshness".
  - PROFILE-artifact:35: "verify `0x14` batch inclusion, ancestor chain (honoring policy-only `trusted_epoch_anchor` …)".
  - SPEC-05:164 speaks only of "the verified head checkpoint's `log_id`".
- Nowhere does the corpus say how `LogCtx.checkpoint` is authenticated relative to `head_checkpoint`/`checkpoints_proof`. RUNNERS:104 and runner-contract `LogCtx` list fields only.

**The two readings:**
- **R1 (TEA governs only the head/handover "ancestor chain") → ADMIT.** The head spine meets `anchor.checkpoint_txid` at `rem == anchor.seq` = 2. The seq-1 checkpoint is authenticated by its 0x14 commitment and signature, its 0-hop spend of `genesis_seal_outpoint`, and `checkpoints_proof` into the head.
- **R2 (TEA governs every 0x14 checkpoint walk in the call, as :155 says literally) → `CHAIN_FRAME_INVALID`.** The seq-1 inclusion checkpoint sits on `anchor.log_id` with seq ≤ `anchor.seq` and is not the exact anchor (:158). Its walk reaches genesis without meeting the TEA (:157).
- The D23-FIX-05 trailing-entry rule is **not** involved, because there is no `predecessor_chain`.
- Per the lead, the Rust clean-room implementation follows R2.

**PoC:** `poc_tea_inclusion_checkpoint_scope.py`. All facts printed `True`: TEA valid; both checkpoints anchored and signed; head walk meets the anchor; seq-1 spends the genesis seal; `checkpoints_proof` (0,3) valid; sibling C_1 == leaf(2, TEA.csid); batch proof and act SMT absent proof valid.
```
R1 (TEA governs head/handover walk only):            log_ctx part -> ADMIT
R2 (TEA governs every checkpoint walk in the call):  log_ctx part -> REFUSE CHAIN_FRAME_INVALID (inclusion seq 1 on anchor.log_id, non-exact, <= anchor.seq 2: :158; walk to genesis never meets TEA: :157)
TEA x inclusion-checkpoint pairs in corpus: 5; pairs where R2's extra rule fires: ['d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit']
RESULT: CONFIRMED
```
No other vector separates R1 from R2. The only other same-log case, `d19-mc5-sri-cross-handover-tea-admit`, uses the exact anchor checkpoint, so both readings agree there.

**Verdict:** a finding, not verified-clean. I rate it BLOCKER under the brief's first bullet: an omission that has already caused a conforming clean-room implementation to diverge from a canonical row. It affects one row and needs a one-sentence fix.

**Fix:** state in SPEC-05 §6 that a configured TEA governs only the head/handover ancestor walk. Inclusion checkpoints at or below `anchor.seq` are then authenticated by 0x14 anchoring, the role signature and `checkpoints_proof` into the TEA-authenticated head, ideally also requiring `C_{anchor.seq-1} = leaf(anchor.seq, anchor.checkpoint_state_id)` in the same tree. Add a negative vector, e.g. a `checkpoints_proof` inconsistent with the anchor.

### C-02 (BLOCKER): the BLK-6 false ADMIT survives on the warm journal path

**Anchors:**
- The security property, SPEC-05:110 / :176: "ANY `0x14` checkpoint in the frozen log **or any handover descendant** confirmed at `h_cp >= h_c` … refuses `CRED_ISSUER_CLOSED`"; :186: "refusing `LOG_COMPROMISED` if any predecessor `log_id` is closed".
- The mechanism, SPEC-05:107: "`known_lineage_lids = {log_id} | valid_pred_lids | {root_log_id}` on BOTH cold AND warm `journal.log_heads` … paths".
- The O(1) handover, SPEC-05:162 and :186: "Whenever `FencedJournal` already holds a verified `terminal == true` `log-head` for `predecessor_log_id`, authenticating the successor handover … performs **`O(1)` UTXO/RPC ledger work** directly against that persisted terminal `log-head`".
- Persisted data: the log-head body (`invocation.schema.json:921–958`) is `additionalProperties: false`. Its only lineage fields are optional `root_log_id` and `predecessor_log_id` (SPEC-05:189); `LogHeadSeed` is the same.
- The "full set of authenticated ancestor log IDs" and "EVERY log ID in the lineage" MUSTs (:157, :160) sit inside the TEA-only bullet list (:155: "Whenever … validates against a pinned `TrustedEpochAnchor`").
- D23-FIX-05 did not change :107, :162, :186 or :189.

**Scenario.** I used the signed d22 6-epoch fixture: L0 → … → L5. There is an owner-authored `0x0b(log_seal, log_id=L1, h_c=749,800)`, confirmed at 749,950, and the head is L5 seq 1 at `h_cp` 749,860.
1. A stateful verifier earlier verified L4's terminal checkpoint and persisted a schema-valid `LogHeadSeed` for it, with `root_log_id = L0` and `predecessor_log_id = L3`.
2. It now verifies L5 through the blessed O(1) handover, with no TEA and no `predecessor_chain`.
3. The lineage it can know is {L5, L4, L3, L0}. L1 and L2 are not persisted anywhere, and there is no field that could hold them.
4. Result: ADMIT. The cold path with a complete TEA refuses the same checkpoint.

**PoC:** `poc_warm_interior_ancestor_bypass.py`
```
log-head JournalEntry body closed (additionalProperties false): True; lineage fields available: ['predecessor_log_id', 'root_log_id']
d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse: COLD + vector TEA -> REFUSE CRED_ISSUER_CLOSED; WARM persisted L4 terminal head -> ADMIT (lineage known: 035a8b44, 5834db17, 68151335, d62f5c0e)
d22-fix04-tea-interior-l1-closure-behind-tea-refuse: COLD -> REFUSE LOG_COMPROMISED; WARM -> ADMIT
LogHeadSeed schema errors: none; interior ancestors not knowable from the journal: ['1d255e7d', 'dff882c3']
RESULT: CONFIRMED
```
Only one warm vector in the corpus carries a `log_seal` frame (`d21-fix28-log-freeze-exact-hc-allows-rollback-admit`), and it is scoped to the head's own log. The warm interior case is unvectored.

**Fix:**
- Add `ancestor_log_ids` (or a lineage commitment) to the closed log-head body and `LogHeadSeed`. Populate it from the cold walk or TEA, propagate it across warm handovers, and include it in :107's `known_lineage_lids`.
- Alternatively, fail closed when a log-scoped `log_seal` frame, or an issuer/role `LOG_COMPROMISED` closure, cannot be ruled out against an incomplete lineage.
- Add two warm negative vectors: an interior freeze and an interior closure.

### C-03 (HIGH): `log_root_height` (D23-FIX-07b) is undefined and unavailable on TEA/warm paths

**Anchors:**
- SPEC-05:105: "any post-break `0x0b(role = "log_seal", h_c >= h_seg)` MUST NOT freeze logs whose genesis/anchoring root height `log_root_height < h_seg` — persisted `log_seal` closures … carry `min_log_root_height = h_seg` so stateful and cold verifiers agree identically!"
- `invocation.schema.json:488` (`min_log_root_height`).
- The term occurs nowhere else in the 41-file corpus.
- The TEA (`log.schema.json:343–398`) and the log-head body carry no root height and no root `genesis_seal_outpoint`.
- SPEC-05 itself calls the seq-1 checkpoint the log's "Genesis" (:211 "*Genesis `seq == 1`*", :220).

**PoC:** `poc_log_root_height_07b.py`. It covers three points.
1. **The durable "below" vector depends on the reading.** `d23-fix07b-durable-log-seal-min-root-height-below-admit` (NDJSON 3053) is ADMIT if the root height is the height of the tx creating the genesis seal (749,150). It is `REFUSE CRED_ISSUER_CLOSED` if the root height is the root's seq-1 checkpoint height (749,200).
2. **The on-chain vector does not test the rule.** `…post-theft-0x0b-log-seal-pre-hseg-root-inert-admit` has `h_cp` 749,200 < `h_c` = `h_seg` = 749,205, so it ADMITs with or without the rule.
3. **No TEA behaviour matches the cold verdict.** On the 6-epoch fixture I injected a custody break plus an unscoped post-break `0x0b(log_seal)`:
```
A pre-theft root (h_seg 749835)  cold=ADMIT                  TEA[freeze]=REFUSE CRED_ISSUER_CLOSED TEA[admit]=ADMIT TEA[anchor]=REFUSE CRED_ISSUER_CLOSED
B post-break root (h_seg 749795) cold=REFUSE CRED_ISSUER_CLOSED TEA[freeze]=REFUSE CRED_ISSUER_CLOSED TEA[admit]=ADMIT TEA[anchor]=REFUSE CRED_ISSUER_CLOSED
RESULT: CONFIRMED
```
   - Fail-open gives a false ADMIT in B.
   - Fail-closed, or using the TEA's own genesis-seal height, lets a thief freeze an honest pre-theft log in A. Preventing exactly that is the purpose of D23-FIX-07b.

This meets the BLOCKER letter if the lead considers the seq-1 reading as natural as the genesis-seal reading.

**Fix:**
- Define `log_root_height` precisely, e.g. "confirmation height of the transaction creating the root log's `genesis_seal_outpoint`".
- Carry it in the TEA and the log-head.
- Specify fail-closed behaviour when it is unknown.
- Add an on-chain vector with `h_cp ≥ h_c ≥ h_seg > log_root_height` (expect ADMIT) and a TEA-path vector.

### C-04 (MEDIUM): catch-up size binding mostly unpinned (prior M-5 residue)

**Anchors:**
- SPEC-05:194, :196: `{first = prev_head.max_seq - 1, second = cp.seq - 1, hashes}`.
- SPEC-05:197 (4): `leaf_index == reorg_prev.seq - 1`, `tree_size == cp.seq - 1`.
- SPEC-05:195: the catch-up fields are "propagated uniformly across **ALL 5**" sites.

**PoC:** `poc_catchup_binding_d23.py`, run over 51 proofs inside REFUSE vectors.
- An unbound consistency verifier is caught by exactly 1 proof: `d23-fix14-m5-consistency-second-size-mismatch-refuse`.
- A verifier that binds `second` but trusts `first` is caught by 0 proofs. `…first-size-mismatch-refuse` is invalid under its own declared sizes (2,3), so it only catches verifiers that substitute the bound sizes.
- An unbound inclusion verifier is caught by 0 proofs.
- `reorg_prev_*` occurrences at LogCtx / PredecessorTerminalCheckpoint / NotarizationTicketEntry / AbsentNotaryProof / ticket `release_*`: 0/0/0/0/0.
- The draft.22 prefix-rewrite attack (base `d21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit`): `second-only verifier accepts {first: 2, second: 4} = True; fully bound (3,4) = False` → RESULT: CONFIRMED.

**Fix:**
- Add REFUSE vectors whose proofs are valid only under a wrong declared `first` and under a wrong `leaf_index`/`tree_size`, at least one per wire site.
- Add `reorg_prev_*` vectors at the LogCtx and ticket sites.

### C-05 (MEDIUM): normative MUSTs without a discriminating vector

**PoC:** `poc_coverage_residues_d23.py` → RESULT: CONFIRMED. It checks five gaps.

**(a) Gatekeeper, credential and release TEA (prior M-7 residue).**
- 0 ADMIT `artifact_ticket` vectors have a Gatekeeper TEA.
- The only Gatekeeper TEA vector, `d23-fix05-gatekeeper-tea-multihop-missing-ancestors-refuse`, has a TEA from an unrelated lineage (TEA log `d5330f66`, root `7f500cd5`; the pinned notary log `3c5cf50d` is a root log). It therefore fails the PROFILE-artifact:39 binding and must-encounter as well, and does not isolate the new mandatory rule.
- 0 credential or release vectors have a TEA.

**(b) Structured Mode 4 at seq == 1 (prior M-8 residue).** SPEC-05:220 requires "canonical `vout 1` output legality". All structured genesis vectors carry a lawful vout 1: 0 convict.

**(c) D23-FIX-03 claim 3 on the log issuer's role-break path.** The 8-code set at SPEC-05:226 matters when the log issuer has an owner-authored `0x0b(role ∈ {cred, notary, release})`. 0 Mode 4 vectors have one. The only `CRED_ISSUER_CLOSED` Mode 4 vector puts the `0x0b` on the origin CA.

**(d) Strict stop in `verify_log_fraud`.** `d23-fix05-fraud-on-tea-trailing-pred-chain-refuse` (NDJSON 3061) is also refused by the :225 L2-attribution rule: the raw successor is `deadbeef`, `fraud.log_id == cp_prev.log_id`, and the computed L2 is `58da3bdf`. A fraud verifier without the strict stop still passes it.

**(e) Freezes on deeper ancestors.**
- RUNNERS:174 orders "`LOG_COMPROMISED` & `0x0b(log_seal)` closures" before "`predecessor_chain`".
- No vector's verdict depends on re-checking after the walk.
- Constructed case: full cold chain (no TEA) plus an L1-scoped freeze. Text derivation → `REFUSE CRED_ISSUER_CLOSED`; an implementation that only checks before the walk → ADMIT.

**Fix:** add single-defect vectors for each of (a)–(e). In RUNNERS:174, state that closure and freeze checks are (re)applied over all authenticated predecessors after the walk.

### C-06 (LOW): superfluous consistency proofs (prior L-4 residue)

**Anchors:**
- SPEC-05:195 adds: "*(Note: whenever a consistency proof is supplied on a `prev_head.max_seq == 1` jump … Step 8 / proof verification MUST reject it …)*". "Step 8" is the SPEC-01 §7 schema step (`WIRE_MEMBER`), while proof verification refuses `CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID`.
- SPEC-05:196 checks only "required" proofs.
- SPEC-05:197 verifies `reorg_prev_consistency_proof` "(or … is supplied)".

**PoC:** `poc_superfluous_proof_d23.py`. Base vector: `d18-dec3-stateful-peaks-advance-admit` (prev `max_seq` 2, peaks tracked, cp.seq 3, so no proof is required), plus a non-verifying `{first: 1, second: 2, hashes: [00…]}`.
- Under :196 (required proofs only) → ADMIT.
- Verifying whatever is presented, as :197 and the new :195 note do → `REFUSE CHAIN_FRAME_INVALID`.
- 0 vectors carry a non-required proof → RESULT: CONFIRMED.

**Fix:** one rule for every presented catch-up proof (verify against the bound sizes), one refusal code, and one vector.

### C-07 (LOW): implementation identifiers define a normative check; vector hygiene

**PoC:** `poc_editorial_d23.py` → RESULT: CONFIRMED.

**(i)** SPEC-05:226 defines the new check as "issuer rebound/origin pin verification (`_verify_rebound_pin`)" and refers to "`ignore_role_break = true`". Across all 41 corpus files, both identifiers occur only at that line.

**(ii)** ADMIT vector `d20-dec2-tea-nonterminal-handover-l1-to-l2-admit` (NDJSON 2638) carries `log_id` inside `predecessor_chain[0]`. The closed normative `PredecessorTerminalCheckpoint` rejects it ("Additional properties are not allowed ('log_id' was unexpected)"). Only the runner-contract SecurityCase types these items as bare objects. My first derivation run refused this vector for that reason.

**Fix:**
- Replace the identifiers with a normative definition (the SPEC-04 origin-binding verification for the issuer at `h_cp_next`).
- Drop the stray `log_id` from the two d20 vectors, or type the runner input as `PredecessorTerminalCheckpoint`.

### C-08 (LOW): 32-party contract cap (prior L-17, unchanged)

**Anchors:** SPEC-05:24 (`parties[2..32]`, "`<= 65536` bytes"); the schema and registry changed only their version strings in draft.23.

**PoC:** `poc_contract_32party_cap_d23.py` → `32 parties x 32-key policies = 71140 B > 65536 B (max 29 parties fit)` → RESULT: CONFIRMED.

**Fix:** raise `max_bytes`, or cap parties × policy keys.

## 4. Prior-finding regression

| draft.22 ID | Status at draft.23 | Evidence |
|---|---|---|
| BLK-6 / C-01 | **PARTLY** | The TEA path is fixed (V3, V5; compact TEA → `CHAIN_FRAME_INVALID`). The same false ADMIT remains on the warm journal path → C-02. TEA trust residual → N1. |
| H-1 / C-03 | **FIXED** | V1: 16/16 rows, 780/780 honest proofs. |
| M-4 / C-02 | **FIXED** | V9: strict stop plus a discriminating vector. On the fraud path the vector is not isolating (C-05d). Work below the TEA is now impossible, so the budget concern is moot. |
| M-5 / C-04 | **PARTLY** | Only the consistency `second` field is pinned (top-level runner) → C-04. |
| M-6 / C-05 | **FIXED** | V10: wording is honest, includes a MUST, and the numbers hold within about 1%. |
| M-7 / C-07 | **PARTLY** | Added: invariant negatives (bad-first, contains-self, bad-last, missing), expected_log_id negatives at notary_act and release, PROFILE:39 text now covers `ancestor_log_ids[]`. Still missing: a Gatekeeper TEA positive, an isolating Gatekeeper negative, credential/release TEA → C-05a. |
| M-8 / C-08 | **PARTLY** | V11 covers continuation. The structured seq == 1 case is still unpinned → C-05b. |
| L-4 / C-06 | **PARTLY** | Only the `max_seq == 1` case is covered, with an ambiguous code and no vector → C-06. |
| L-4 / C-09 (editorial) | **FIXED** | V12: 5/5. |
| L-17 | **NOT FIXED** | C-08. |
| L-14 (Tier-2 `coinbase_branch ≤ 1024`) | Unchanged (N/A for this slice) | Bound text is identical in PROFILE-artifact:50/:54. |
| Prior slice notes N1 / N2 / N3 | N1 open (N3 below) / resolved (V2) / became C-05e | — |

## 5. Notes (unconfirmed)

- **N1 (TEA trust residual).** A schema-valid TEA that under-states its lineage still ADMITs and passes every check the text makes verifiable. Two variants: an incomplete list `[L0, L3]`, and a false 1-hop claim (`root_log_id := predecessor_log_id`, list omitted). A reordered list gives the same verdict as the complete one. The text requires the TEA to be derived from verified lineage, so this is misconfiguration rather than a spec bypass (`poc_blk6_tea_variants_d23.py`).
- **N2 (pre-draft.23 handover vectors).** `d14-b07-predecessor-insufficient-depth-refuse` and `d19-mc5-pred-hop-wrong-role-refuse` were not derived. I found no §6 text giving a depth rule for predecessor terminal checkpoints, or role continuity across a handover (beyond the `role` used in the :225 L2 computation). Worth cross-checking against the clean-room transcripts.
- **N3.** In :197 step (3), "full `verify_log_checkpoint` authentication" still does not say `journal = None`.
- **N4 (strict-stop wording).** :157 "terminates immediately upon reaching `cur_pred_lid == anchor.log_id`" could be read as stopping before the anchor-log entry is consumed. Under that reading 5 ADMIT vectors flip, including both d23 positives. Reading :157 together with :158 and :159 consumes that entry and derives every vector; tightening the wording would remove the doubt.
- **N5.** Because `maxItems` is 4096, a lineage longer than 4,097 epochs cannot carry the now-mandatory `ancestor_log_ids` and cannot be TEA-anchored. This fails closed, so it is a liveness issue only.

## 6. Files created

All in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/C-logs-tea-budgets/`:
- **Libraries:** `cl23.py`, `tea23.py`, `wirelib.py`, `bip340.py`, `wire_builders_d22.py` (the last three copied from the draft.22 slice C).
- **Checks:** `extract_log_cases.py`, `case_dump.py`, `run_rfc9162_d23.py`, `derive_tea_cases_d23.py`, `eval_catchup_proofs.py`, `inventory_catchup_sites.py`, `inventory_tea_logctx.py`, `inventory_tea_coverage_d23.py`, `inventory_mode4_vout1.py`, `measure_budgets_d23.py`.
- **PoCs** (each prints RESULT: CONFIRMED and exits 0):
  - `poc_tea_inclusion_checkpoint_scope.py` (C-01)
  - `poc_warm_interior_ancestor_bypass.py` (C-02)
  - `poc_log_root_height_07b.py` (C-03)
  - `poc_catchup_binding_d23.py` (C-04)
  - `poc_coverage_residues_d23.py` (C-05)
  - `poc_superfluous_proof_d23.py` (C-06)
  - `poc_editorial_d23.py` (C-07)
  - `poc_contract_32party_cap_d23.py` (C-08)
  - `poc_blk6_tea_variants_d23.py` (BLK-6 regression / N1)
- **Runner and data:** `run_all.sh`, `logs/` (19 logs plus `run_all.log`), `measurements_wire_budgets_d23.json`, `prior_d22/` (read-only copies of the draft.22 slice scripts).
- **Scratch (not durable):** `/tmp/claude-1001/s/276296953222/scratchpad/c-slice/log_cases.json` and `/tmp/claude-1001/s/276296953222/scratchpad/c-slice/catchup_hits.json`.
