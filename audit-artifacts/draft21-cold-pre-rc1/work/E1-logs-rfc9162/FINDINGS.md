# Slice E1: 0x14 logs / RFC 9162 / clean-room implementability (SealLink v1.0.0-draft.21, tag bd4e015)

## 1. Scope & method

- Read (normative corpus only; no tools/*.py or other implementation code): SPEC-05 in full (focus on §4.1-4.2, §5, §6 lines 148-227); SPEC-01 §1 and §3 (Restricted JCS, H_tag, object_id, content_addr); SPEC-02 §5.2-5.3 (SLNK framing, Merkle batch); PROFILE-artifact-v1 §1-2; schemas/log.schema.json, profile-artifact.schema.json, runner-contract.schema.json (LogCtx, LogHeadSeed, CorruptLogHeadFaultSeed); conformance/schemas/chainview.schema.json; RUNNERS §1, §2, §2.2, §3.3, §4.5, §5.1, §7; the CONFORMANCE.md artifact row. I also read CHANGELOG draft.21 (informative) for published claims. RFC 9162 §2.1.1-§2.1.4 algorithms were implemented from the RFC text.
- Built a clean-room implementation, `cleanroom_logs.py`: Restricted JCS, H_tag, RFC 9162 MTH, peaks, fold_right, append_rfc9162_leaf, inclusion (§2.1.3) and consistency (§2.1.4) generate/verify, checkpoint_state_id, compute_log_id, log_entry_digest, batch_root, and the Fixed-Depth-256 SMT (root, prove, verify). It also includes a runner that prints per-row results. Supporting code: pure-Python BIP-340 (`bip340.py`, checked against BIP-340 test vectors 0 and 1) and `sigcheck.py`.
- Ran the implementation against wire-jcs-and-hashes.json `artifact_and_log_primitives`. Cross-checked it against all 854 checkpoint objects in security-conformance.json. Re-derived 31 cases from spec text (`check_d21_cons_cases.py` covers 9, `spotcheck_cases.py` covers 22). Ran mechanical coherence checks over 22 items. Wrote 6 PoCs.
- To reproduce everything from the repo root: `bash audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162/run_all.sh` (about 20 s; logs go to `logs/`).

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| 1 | Primitive rows: `log_entry_digests#entry_0x01..03`, `log_id_golden#0`, `log_id_with_predecessor#0`, `rfc9162_checkpoints_tree#0` (12/12 sub-checks: empty_root, mth_3/4/5, peaks_3, fold, 2x append, inclusion verify+regenerate, consistency verify+regenerate), `smt256_fixed_depth#0` (8/8), `smt256_multi_leaf#0` (10/10) | `cleanroom_logs.py` -> logs/cleanroom_logs.log | **8/8 PASS**. `rfc9162_consistency_proofs[]` is absent, so 0 rows (see F4) |
| 2 | RFC 9162 self-consistency: fold_right(peaks)==MTH, append==MTH, inclusion and consistency round-trip for every 0<m<n<=40 | `cleanroom_logs.py` self-test | PASS |
| 3 | `compute_log_id` against the corpus | `corpus_crosscheck.py` | 807/854 checkpoints reproduce exactly. All 22 mismatches are REFUSE vectors. The 25 remaining seq>=2 successor-log checkpoints take `predecessor_terminal_denials_root` from the authenticated predecessor terminal or TEA; reproduced for all 7 sampled (6 of them from ADMIT cases) |
| 4 | `checkpoint_state_id` against persisted heads | `corpus_crosscheck.py` | 18/23 heads equal csid(committed checkpoint). The 5 mismatches are exactly the 5 LOG_COMPROMISED equivocation vectors |
| 5 | Persisted `checkpoints_peaks` | `corpus_crosscheck.py` | fold_right(peaks)==checkpoints_root for 132/132 well-formed heads |
| 6 | BIP-340 signatures of every distinct checkpoint envelope | `index_checkpoints.py` | 399/399 verify |
| 7 | D21-FIX-02/28 consistency-proof `log_checkpoint` cases re-derived from SPEC-05:194-197 | `check_d21_cons_cases.py` | 9/9 agree |
| 8 | 22 further spot-checks (Mode 4 raw x5 incl. `L2=compute_log_id(...)` attribution, Mode 3 cross-handover delta x2, 0x0b back-date guard x2, TEA x5, freeze rollback, tracked-peaks equivocation, cumulative-count reset, Gatekeeper x2, reorg x3) | `spotcheck_cases.py` | 19 MATCH, 2 DIFF (F1, F2), 1 UNDERIVABLE (F1) |
| 9 | One-way `dependentRequired` (`reorg_prev_consistency_proof` -> reorg_prev triple) at all 5 sites. The REQUIRED trigger is semantic (prev_head state and seq delta, SPEC-05:194-197), so omitting a field cannot bypass it per the text. Missing-proof negatives exist for the non-reorg jump, empty-peaks seq+1, and reorg jump | `coherence_checks.py`, `check_d21_cons_cases.py` | PASS (at the `log_checkpoint` site; see F5 for the other sites) |
| 10 | Caps coherent: seq<=4096 with #4096 terminal (SPEC-05:154, log.schema seq description, TEA schema); `max_total_0x14_steps=16384` (SPEC-05:162/177, RUNNERS §2); `predecessor_chain` maxItems 64 at all 6 wire-schema sites; TEA field set SPEC-05:155 == schema | `coherence_checks.py` | PASS |
| 11 | Domain separation: distinct tags for ckpt leaf/node/empty, SMT leaf/node/empty, batch leaf/node/empty; C_i binds `uint64_be(i+1)` | text + primitives | PASS |
| 12 | RFC 9162 §2.1.4 power-of-two branch is exercised positively (first=1); the non-power branch too (first=3) | `check_d21_cons_cases.py` | PASS |
| 13 | With first/second bound to protocol values: m==n is unreachable (same-seq rule, SPEC-05:198); m>n is unreachable (stale rule, :199); m==0 occurs only for max_seq==1, where no proof is required (:196) | text analysis | PASS (edge handling still unspecified; see F4) |
| 14 | Same-seq split view (different csid at the same (log_id, seq)) -> durable LOG_COMPROMISED (SPEC-05:198); matches the 5 equivocation vectors | `corpus_crosscheck.py` | PASS |
| 15 | CONFORMANCE.md "4-site stateful catch-up" for the artifact module equals the 4 sites reachable inside `seallink-ticket/1` | `coherence_checks.py` | PASS |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| E1-F1 | **BLOCKER** | `reorg_prev_checkpoint` is not bound to (log_id, seq = prev_head.max_seq, leaf position). The literal rule lets any third party durably close an honest log, and the text contradicts `d19-mc5-cp-reorg-prev-wrong-lid-refuse` | SPEC-05:194, :196, :197 |
| E1-F2 | HIGH | The stateful UTXO walk cannot terminate at an orphaned head that was re-broadcast in a new tx; the ADMIT in `d17-mut-log-reorg-same-state-id-admit` cannot be derived from the text | SPEC-05:167, :177, :189, :190, :198; runner-contract.schema.json:6845 |
| E1-F3 | MEDIUM | Proof-size binding is untested: the "first/second-mismatch" negatives fail cryptographically regardless of binding, and an unbound-`first` verifier admits a rewritten prefix | SPEC-05:194, :196, :197; log.schema.json:394 |
| E1-F4 | MEDIUM | RFC 9162 §2.1.4 edge domain is unspecified; primitive `rfc9162_consistency_proofs[]` is absent; RUNNERS §5.1 gives `LOG_COMPROMISED` where SPEC-05 says non-closing `CHAIN_FRAME_INVALID` | RUNNERS.md:16, :282; SPEC-05:194/196/197; log.schema.json:394 |
| E1-F5 | MEDIUM | D21-FIX-02 consistency proofs are tested only as top-level `log_checkpoint` inputs; 0 vectors at LogCtx, PredecessorTerminalCheckpoint, NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket.release_* | SPEC-05:195; PROFILE-artifact-v1:31, :35, :38; CHANGELOG.md:11 |
| E1-F6 | MEDIUM | RUNNERS §5.1 `log_entry_digests` `#<sorted_key>` also covers the input member `input_content_addr`: 4 literal rows vs 3 canonical | RUNNERS.md:266, :277, :385 |
| E1-F7 | LOW | Editorial: the schema description says "first <= second enforced semantically in code"; PROFILE names a non-existent `TrustedNotaryPin`; SPEC-05:141 heartbeat exemption omits the 0x0b(log_seal) frozen head | log.schema.json:394; PROFILE-artifact-v1:39; SPEC-05:141 vs :110/:176 |
| E1-F8 | LOW | runner-contract `LogCtx` is untyped (14 bare `{"type":"object"}` members; `predecessor_chain` has no maxItems 64 and untyped items), unlike the 4 typed sites | runner-contract.schema.json:691; SPEC-05:162 |

### E1-F1 (BLOCKER): unbound `reorg_prev_checkpoint` enables third-party durable LOG_COMPROMISED, and the text contradicts a canonical vector

**Anchors**
- SPEC-05:196 (non-reorg advance): the presenter "MUST supply EITHER `head_inclusion_proof` ... OR `reorg_prev_*` (verifying `reorg_prev_checkpoint` matches `prev_head.checkpoint_state_id` and its RFC 9162 inclusion in `cp.checkpoints_root`)" ... "any operator-signed `checkpoint_state_id` mismatch on `reorg_prev_checkpoint` ... MUST immediately persist durable **`LOG_COMPROMISED`** closure".
- SPEC-05:197 (reorg): "proving `C(reorg_prev)` is included in `cp.checkpoints_root`" ... "if the authenticated operator-signed `reorg_prev_checkpoint` has `checkpoint_state_id != prev_head.checkpoint_state_id` ... immediately persist durable **`LOG_COMPROMISED`**".
- SPEC-05:194 design goal: "preventing unauthenticated third-party presenters from DoS-closing an honest log".
- No line in SPEC-05 binds `reorg_prev_checkpoint.payload.log_id`, its `.seq`, or `reorg_prev_checkpoints_proof.leaf_index/tree_size` (the PoC searches mechanically and finds none). All 5 sites accept any `LogCheckpoint` there.

**Failure scenario**
1. Start from the honest ADMIT vector `d21-fix02-log-jump-with-consistency-proof-admit`: log 22d04acf, persisted head at max_seq 2, presented cp4 with valid inclusion and consistency proofs.
2. A third party with no keys adds `reorg_prev_checkpoint` = the log's own honest cp1. cp1 is operator-signed, published in another vector, and anchored at tx d618a50e, which lies on cp4's seal-chain walk. The party also adds its txid and the true inclusion proof `{leaf_index:0, tree_size:3, hashes:[C1, C2]}`, which verifies against cp4.checkpoints_root.
3. Spec intent (:194): no closure. Literal :196: csid(cp1) != prev_head.checkpoint_state_id, so the verifier writes a **durable LOG_COMPROMISED on an honest log**.
4. Reachability: NotarizationTicketEntry and AbsentNotaryProof carry `reorg_prev_*`, so any untrusted ticket submitter can do this to a Gatekeeper and permanently block 100% of that notary's acts (SPEC-05:227).
5. Text contradicts a vector: in `d19-mc5-cp-reorg-prev-wrong-lid-refuse` the head is on the active chain, and reorg_prev is a sibling-log checkpoint (a6441218) that is signed under the same role policy, anchored, and whose inclusion verifies. Literal text gives REFUSE/LOG_COMPROMISED; the vector expects **REFUSE/CHAIN_FRAME_INVALID**. A text-conforming clean-room therefore cannot reproduce this NDJSON row.
6. `d17-mut-log-reorg-wrong-seq-prev-refuse` sets csid(rp) == prev_head csid by construction, so it cannot detect a closure-first implementation. Its CHAIN_FRAME_INVALID is only reachable through an unstated walk or seq rule.

**PoC**: `poc_reorg_prev_unbound_dos.py`. Observed:
```
SPEC-05 lines binding reorg_prev seq/log_id/leaf_index: none
SPEC-05 lines mandating LOG_COMPROMISED on reorg_prev csid mismatch: [196, 197]
(a) ... cp1 operator-signed: True | anchored tx d618a50e830e on cp4 seal-chain walk: True
    literal SPEC-05:196 outcome -> LOG_COMPROMISED (durable closure)
(b) d19-mc5-cp-reorg-prev-wrong-lid-refuse: ... literal SPEC-05:196 outcome -> LOG_COMPROMISED (durable closure) | vector expects REFUSE CHAIN_FRAME_INVALID
RESULT: CONFIRMED
```

**Fix**: Before any csid comparison, require all of the following, and refuse non-closing CHAIN_FRAME_INVALID (TICKET_PROOF_INVALID in tickets) if any fails:
- `reorg_prev.payload.log_id == cp.log_id`
- `reorg_prev.payload.seq == prev_head.max_seq`
- `reorg_prev_checkpoints_proof.(leaf_index, tree_size) == (max_seq-1, cp.seq-1)`
- a valid `link.<role>` signature
- `reorg_prev_checkpoint_txid` confirmed on cp's seal-chain walk

Only a reorg_prev that passes all of these and has a different csid proves equivocation. Add an honest different-seq vector with `expect_closure_written: false`.

### E1-F2 (HIGH): orphaned-head catch-up walk termination is unstated; `d17-mut-log-reorg-same-state-id-admit` is not derivable

**Anchors**
- SPEC-05:177: the walk runs "until reaching the persisted `log-head` [enforcing ... exact `prev_head.next_log_outpoint`, `prev_head.checkpoint_id`, `prev_head.checkpoint_state_id` ...] ... (`CHAIN_FRAME_INVALID`)".
- SPEC-05:167 permits the operator to "re-broadcast a transaction carrying the exact original `checkpoint_state_id` (varying only `prev_log_outpoint` / fee inputs if needed)", which yields a new txid.
- SPEC-05:190 applies the consecutive rules to "an orphaned persisted head with matching `reorg_prev_checkpoint` state ID".
- SPEC-05:198 re-anchors ("atomically update ONLY the physical anchor") only for the same-seq case.
- SPEC-05:189 says the log-head records "mandatory `checkpoint_id` ... `checkpoints_peaks` ... `cumulative_entries_count`". `LogHeadSeed.required` (runner-contract:6845) omits these, and 8 d17 seeds omit them.

**Failure scenario** (`d17-mut-log-reorg-same-state-id-admit`, expected ADMIT)
- The persisted head (max_seq 1, tx e21c7331) is orphaned. The operator re-broadcast identical cp1 as tx 2fcd7395; cp2 spends 2fcd:1.
- The literal walk (1 hop) reaches 2fcd:1, which is not prev_head.next_log_outpoint (e21c:1), so the result is CHAIN_FRAME_INVALID.
- Rule (2) is undefined when prev_head.cumulative_entries_count is absent (here cp2.cec = 1 and batch_count = 0).
- In general, a literal implementation can never advance past a head that was re-mined with a new txid, and Gatekeepers would refuse TICKET_PROOF_INVALID.
- A careful implementer may infer from :190/:198 that the walk should stop at (reorg_prev_checkpoint_txid, 1). That inference also makes `d17-mut-log-reorg-wrong-seq-prev-refuse` come out CHAIN_FRAME_INVALID. The text does not state it.

**PoC**: `poc_reorg_walk_termination.py`. Observed:
```
walk reaches 2fcd73956b0a:1 ; target prev_head.next_log_outpoint=e21c7331a373:1 -> reached=False
re-broadcast reorg_prev: ... csid==prev_head.csid=True, same payload object_id=True
RESULT: CONFIRMED
```

**Fix**: State that when prev_head.block_hash is off the active chain and a bound reorg_prev (see F1) has an equal csid, the walk terminates at (reorg_prev_checkpoint_txid, 1) (or the handover vout) with hops == cp.seq - max_seq, and the anchor is re-pointed as in :198. Make LogHeadSeed require the :189 fields (or define legacy defaults) and regenerate the d17 seeds.

### E1-F3 (MEDIUM): consistency/inclusion proof size binding is not discriminated by any vector

**Anchors**
- SPEC-05:196/:197: "`Rfc9162ConsistencyProof`, `first = prev_head.max_seq - 1`, `second = cp.seq - 1`".
- SPEC-05:196: "`head_inclusion_proof` proving `C(prev_head.max_seq, prev_head.checkpoint_state_id)`".
- log.schema.json:394: "(first <= second enforced semantically in code; D21-DEC-2)".

**Failure scenario**
- Base: `d21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit` (prev_head max_seq 4, 3-leaf root R3, peaks []).
- The operator signs cp5 with `checkpoints_root = M(R3, M(X, C3))` and presents `{first:2, second:4, hashes:[M(X,C3)]}` plus inclusion `{3, 4, [X, R3]}`.
- A bound verifier refuses. A verifier that binds only `second`, or neither, ADMITs and persists a head whose tree drops the real cp3 (real C_2 becomes unprovable; the forged X is provable at index 2).
- `d21-fix28-log-consistency-{first,second}-mismatch-refuse` and `d21-fix02-log-jump-bad-consistency-proof-refuse` fail even for unbound verifiers. All 6 consistency sites and all 7 `head_inclusion_proof` sites give identical outcomes for bound and unbound verifiers.

**PoC**: `poc_consistency_first_unbound.py`. Observed: "variants agree on 6/6 vector sites"; "bound verifier accepts consistency: False"; "second-only verifier accepts: True"; `RESULT: CONFIRMED`.

**Fix**: Make the size binding an explicit verifier MUST for both proof kinds. Add negatives that are cryptographically valid for the declared sizes but use the wrong sizes, built as in the PoC.

### E1-F4 (MEDIUM): RFC 9162 edge domain unspecified and untested; RUNNERS refusal code contradicts SPEC

**Anchors**
- RUNNERS.md:282: "`rfc9162_consistency_proofs[]` (`#<item.id>`, `PASS` or `REFUSE / LOG_COMPROMISED`, when present)".
- SPEC-05:194: a failing proof refuses "non-closing **`CHAIN_FRAME_INVALID`** ... with ZERO journal closure" (likewise :196, :197).
- RUNNERS.md:16 inventory claims "RFC 9162 (`checkpoint_state_ids` & §2.1.4 consistency proofs)".
- wire-jcs-and-hashes.json has no `rfc9162_consistency_proofs` key; the only §2.1.4 primitive is the positive `consistency_3_in_5`.
- log.schema.json:394 says "first <= second".
- SPEC-05 states nothing about first==0, first==second, or trailing hashes.

**Failure scenario**: three verifiers pass all 7 corpus consistency proofs: RFC 9162 §2.1.4.2 verbatim, RFC 6962/transparency-dev style, and a trailing-tolerant variant. They split on edge inputs:
- (3,3,[]) with equal roots: reject vs accept.
- (0,5,[]): reject vs accept.
- A valid proof plus one trailing hash: reject vs accept.

In-protocol, a jump from max_seq==1 with a superfluous `{first:0,...,hashes:[]}`, or a proof carrying an extra hash, yields ADMIT in one implementation and CHAIN_FRAME_INVALID in another. Any future primitive negative would be scored LOG_COMPROMISED under RUNNERS but CHAIN_FRAME_INVALID under SPEC.

**PoC**: `poc_rfc9162_edge_domain.py`. Observed: "all variants agree with expected outcome on 7 corpus proofs: True"; 3/5 edge inputs show `<-- DIVERGES`; "rfc9162_consistency_proofs present: False"; `RESULT: CONFIRMED`.

**Fix**:
- Publish `rfc9162_consistency_proofs[]` with ± vectors: first==0, first==second, first>second, truncated, trailing hash, power-of-two.
- State "RFC 9162 §2.1.4.2 verbatim, 0 < first < second; superfluous proofs ignored (or rejected)".
- Change RUNNERS §5.1 to `REFUSE / CHAIN_FRAME_INVALID` and the schema description to first < second.

### E1-F5 (MEDIUM): 4 of the 5 catch-up sites have no consistency-proof vectors

**Anchors**
- SPEC-05:195: the catch-up fields "are propagated uniformly across **ALL 5** head/handover sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` `release_*`)".
- PROFILE-artifact-v1:31/:35/:38 ("mandatory 5-site stateful catch-up ...").
- CHANGELOG.md:11 (published claim): added "across `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` ... preventing stealth prefix rewriting".

**Data** (security-conformance + refusal-coverage-matrix): `head_consistency_proof` appears 5 times and `reorg_prev_consistency_proof` once, all as top-level `log_checkpoint` inputs. Every other site has 0. The only catch-up field exercised at any other site is `head_inclusion_proof` (2 uses, in NotarizationTicketEntry).

**Failure scenario**: an implementation that skips the consistency requirement at tickets, log_ctx, or predecessor hops passes 100% of vectors while admitting rewritten prefixes. One example is a predecessor terminal checkpoint whose checkpoints_root drops history after a persisted predecessor head.

**PoC**: `poc_5site_consistency_coverage.py` (prints the per-site table); `RESULT: CONFIRMED`.

**Fix**: Add per-site ± vectors for each of the five sites:
- valid proof -> ADMIT;
- missing or tampered proof -> non-closing CHAIN_FRAME_INVALID or TICKET_PROOF_INVALID, with zero closures.

### E1-F6 (MEDIUM): `log_entry_digests` row-id rule includes the input member

**Anchors**
- RUNNERS.md:277: "`log_entry_digests` (`#<sorted_key>`, `PASS`)".
- RUNNERS.md:385: "sorted member key order for dict sections like ... `log_entry_digests`".
- The only stated non-vector skip is for `device_signature_algorithms` (:266, "skipping non-vector `"rule"`").

**Failure scenario**: the dict keys are `entry_0x01..03` plus `input_content_addr`. A literal runner emits 4 rows; the canonical NDJSON (sha256 a785619c...) has 3. The extra row changes the row count to 3051 and changes the file hash.

**PoC**: `poc_log_entry_digests_rowid.py`. Observed: "literal rows (4) ... canonical NDJSON rows (3)"; `RESULT: CONFIRMED`.

**Fix**: Specify "one row per `entry_0x0N` key (skip `input_content_addr`)", or nest the input.

### E1-F7 (LOW): editorial

- (a) log.schema.json:394 defers to "code" and says first <= second, while SPEC requires a strict prefix.
- (b) PROFILE-artifact-v1:39 says "Whenever the `TrustedNotaryPin` entry configures ...", but no such `$defs` exists (the pin is an anonymous object in `GatekeeperPolicy.trusted_notaries`).
- (c) SPEC-05:141 says "exempt ONLY for permanent EOL `terminal == true` without `handover_next_policy`", but :110/:176 and PROFILE:35 also stop heartbeat enforcement for a 0x0b(log_seal) frozen head.

Fix: align the wording. Evidence: `coherence_checks.py` DIFF rows.

### E1-F8 (LOW): `LogCtx` typing

runner-contract.schema.json:691 types 14 LogCtx members as bare `{"type":"object"}`, and `predecessor_chain` has no `maxItems: 64` and untyped items. The same members are typed and capped at the ticket and fraud sites. A malformed proof or a >64-hop chain is WIRE_MEMBER inside a ticket, but in log_ctx it must be caught semantically (CHAIN_FRAME_INVALID per SPEC-05:119/:162). Fix: `$ref` the log.schema.json defs and add `maxItems: 64`. Evidence: `coherence_checks.py`.

## 4. Notes (unconfirmed)

- **N1 (cold-path ancestry):** SPEC-05:119/:141 ("verify 0x14 checkpoint inclusion, ancestor chain") does not say whether the item checkpoint must lie on the head's seal-chain walk, or whether a `checkpoints_proof` into the head's (cold, unverified) `checkpoints_root` is enough. If the latter, a side-branch 0x14 tx could be accepted cold until a Mode 4(4d) conviction. No vector tested this.
- **N2:** In both back-date-guard vectors (`d21-fix05-*`), h_intro == h_b, so the `<= h_b` vs `<= h_intro` distinction in SPEC-05:217(iii) is untested.
- **N3:** SPEC-05:185 "Given `N = k - 2` leaves" describes cp_{k-1}'s tree right after defining cp_k's tree as having k-1 leaves. It is easy to misread as an off-by-one; it is consistent once read that way.
- **N4:** The PROFILE §2.4 pre-check "`absent_notary_proof.log_id ∈ {trusted_notary.log_id, head_checkpoint.log_id}`" is trivially satisfied by the presenter. The effective binding is the separate "valid_log_ids includes the pinned log_id" clause; `d21-fix26-...-log-id-mismatch-refuse` derives correctly from it.
- **N5:** RUNNERS §3.3 orders the issuer `link.<role>` check after the ex_head equivocation checks. That is consistent with Mode 4 attributing anything anchored by `log_seal` to the operator (SPEC-05:225), so I did not raise it as a finding.

## 5. Files created

All in `/home/agent/seallink-spec-d21-cold-66/audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162/`:
- Implementation: `cleanroom_logs.py`, `bip340.py`, `sigcheck.py`
- PoCs: `poc_reorg_prev_unbound_dos.py`, `poc_reorg_walk_termination.py`, `poc_consistency_first_unbound.py`, `poc_rfc9162_edge_domain.py`, `poc_5site_consistency_coverage.py`, `poc_log_entry_digests_rowid.py`
- Analysis: `check_d21_cons_cases.py`, `spotcheck_cases.py`, `coherence_checks.py`, `corpus_crosscheck.py`, `index_checkpoints.py`, `inventory_proofs.py`, `inventory_reorg_prev.py`, `case_summary.py`, `_d21_case_index.txt`
- Runner and logs: `run_all.sh`, `logs/*.log` (11 files), `FINDINGS.txt`
- Scratch (not durable): `/tmp/claude-1001/s/447856876254/scratchpad/e1_sec_subset.json`, `/tmp/claude-1001/s/447856876254/scratchpad/e1_ckpt_index.json`

---
## Lead addendum (reference-verifier check of E1-F1)
- `../lead/poc_ref_reorg_prev_honest_cp.py` (log: `../lead/poc_ref_reorg_prev_honest_cp.log`) injects E1-F1's exact third-party payload into the ADMIT vector `d21-fix02-log-jump-with-consistency-proof-admit` and evaluates it with the **reference** verifier.
  - Payload: honest same-log cp1 (seq 1) as `reorg_prev_checkpoint` + its real anchoring txid + its TRUE RFC 9162 inclusion proof in cp4.
  - Harness: `tools/build_security_suite.execute_security_case`, plus a direct `Tier1Verifier.verify_log_checkpoint` call with an explicit `FencedJournal`.
- Result:
  - V1 (`head_inclusion_proof` kept) → `REFUSE CHAIN_FRAME_INVALID`;
  - V2 (reorg_prev branch only) → `REFUSE CHAIN_FRAME_INVALID`;
  - 0 closures persisted in both; the control (unmodified) still ADMITs.
  - `RESULT: NOT-CONFIRMED` for exploitability in the reference.
- Lead conclusion:
  - The reference implementation binds the reorg_prev checkpoint (log/seq) *before* the state-id comparison, so it is not DoS-closable this way.
  - The binding exists only in code. SPEC-05:196/:197 as written mandate the durable `LOG_COMPROMISED` closure, and the canonical vector `d19-mc5-cp-reorg-prev-wrong-lid-refuse` contradicts that literal text.
  - E1-F1 therefore stands as a **normative-text** BLOCKER: the row cannot be reproduced from the clean-room corpus, and a spec-literal independent implementation is third-party-DoS-closable. It is not an exploit against the Python reference.
