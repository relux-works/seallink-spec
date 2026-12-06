<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I couldn't write `FINDINGS.md` because the harness blocks report files, so the complete report is below.

**Bottom line:** no BLOCKER. The draft.21 reorg_prev blocker (BLK-5) and the reorg-walk HIGH (H-4) are genuinely fixed in the text. One HIGH in the new TEA machinery (C-01): it is a false ADMIT that is reachable under a configuration the spec allows, so it arguably meets the brief's BLOCKER letter; you may want to escalate it. Also 6 MEDIUM and 2 LOW.

**Your question on the five draft.21 PoCs that still print CONFIRMED:**

| draft.21 PoC | Still a defect under draft.22? |
|---|---|
| `B/poc_logfraud_64x32of32.py` (variants E, G, G-min, H) | **No, reclassified.** Every variant over the cap uses 15-of-15 policies, which SPEC-05:206 now carves out with a MUST. At the new P2WPKH 64 × 32-of-32 bound, all 7 Mode-2/3/4 variants fit even with every other field at schema maximum; the largest is 1,023,253 B. Only the carve-out wording remains (in C-05). |
| `B/poc_ticket_maxima.py` (T2, T3, T5, T6) | **Partly.** T5/T6 (hop sweeps) are now covered by the PROFILE's TEA MUST. Still real: T2 (release + 1 notary, two 64-hop P2WPKH lineages, 1,693,667 B, not covered by the new MUST); T3/T32 (zero-hop quorums, where TEAs cannot help); and the "≤ 24 notaries" example. All in C-05. |
| `B/poc_tier2_auxpow_ceilings.py` | **Still LOW, unchanged.** The text, unchanged since draft.21, declares `coinbase_branch ≤ 1024` a transport bound with mandatory Tier-1 fallback. A third-party merge-miner can still force that fallback. |
| `E1/poc_consistency_first_unbound.py` | **Yes, still valid.** 0 of 47 proofs in REFUSE vectors discriminate the proof-size binding, across all 5 sites (C-04a). |
| `E1/poc_reorg_walk_termination.py` | **No, the PoC is stale.** It hard-codes the draft.21 stop target. The draft.22 stop rule (SPEC-05:177) derives the ADMIT of `d17-mut-log-reorg-same-state-id-admit`. |

---

## 1. Scope and method

**Clean-room.** No `tools/*.py` or other implementation code was read. I read SPEC-05 §4.1, §5 and §6 (lines 148–228), SPEC-01 `SL-WIRE-001`/`SL-WIRE-011` and §7, SPEC-02 §5.2 (`0x0b` frame), SPEC-00:103, PROFILE-artifact-v1 §1–§3, and these schemas: `log`, `profile-artifact`, `credential` (`CredentialBreak`, `NotaryAct`), `common`, `runner-contract` (`LogCtx`, `LogHeadSeed`, log-head entry). Also `registry/object-types.json`, RUNNERS §2.2, §4 and §5.1, and CONFORMANCE:33. Informative: ADR-026, ADR-035, CHANGELOG lines 5–37. I checked RFC 9162 §2.1.4.2 against the rfc-editor.org text.

**Clean-room implementation, `cl22.py`:** Restricted JCS, `H_tag`, `log_id`, batch root, csid (`checkpoint_state_id`), `C_i`, MTH, peaks/fold/append, RFC 9162 inclusion and consistency (generation and verification under SPEC-05:195 rules (i)–(v)), and the SMT. `bip340.py` and `wirelib.py` were copied read-only from the draft.21 audit artifacts.

**Derivation checks (text only):**
- `derive_reorg_cases.py`: 34 stateful jump/reorg vectors.
- `derive_tea_cases.py [--all]`: 25 / 39 cold TEA `log_checkpoint` vectors.
- `eval_catchup_proofs.py`: 66 embedded catch-up proofs.
- `run_rfc9162_primitives.py`: 15 consistency rows + 8 primitive rows.
- `poc_wire_budgets_d22.py`: 30 wire configurations.

**Reproduce:** `bash audit-artifacts/draft22-cold-pre-rc1/work/C-logs-tea-budgets/run_all.sh` (sequential, about 2 minutes, logs in `logs/`).

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | `rfc9162_consistency_proofs[]` (15 rows): rules (i)–(iv) + RFC 9162 verbatim | `run_rfc9162_primitives.py` | **15/15**. An RFC 6962-style verifier scores 14/15 (`m-zero-non-empty-root-refuse` catches it). Refusal code `CHAIN_FRAME_INVALID` matches canonical NDJSON rows 3132–3146. |
| V2 | `artifact_and_log_primitives` | same | **8/8 rows** (`log_entry_digests` ×3, `log_id` ×2, checkpoints tree 12/12 sub-checks, SMT ×2). Self-test: 780/780 generated proofs verify. |
| V3 | 66 embedded catch-up proofs (5 sites, top-level, multi-step) | `eval_catchup_proofs.py` | Every proof in an ADMIT vector verifies under the sizes the text binds. All 8 forged proofs fail cryptographically. |
| V4 | Where the 5-site list lives | SPEC-05:195 | `LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, `ArtifactTicket` `release_*`. "5-site" wording is consistent in SPEC-00, PROFILE, RUNNERS and CONFORMANCE; no "4-site" remains. |
| V5 | Per-site `head_*` vectors | `inventory_catchup_sites.py` | Each site has admit + missing + forged vectors (`d22-fix19-cons-site1..5`). Draft.21 H-7's "4/5 sites have 0 vectors" is closed for `head_*`. |
| V6 | reorg_prev binding before state-id comparison; post-reorg stop rule | `derive_reorg_cases.py` | **34/34**, including `d19-mc5-cp-reorg-prev-wrong-lid-refuse`, `d17-mut-log-reorg-same-state-id-admit`, `d22-fix19-reorg-prev-diff-seq` and every `LOG_COMPROMISED` reorg case. Bindings (1)–(4) mean only the unique active-chain checkpoint at `max_seq` can pass, so a third party cannot DoS-close a log. |
| V7 | TEA, cold `log_checkpoint` | `derive_tea_cases.py --all` | **39/39**, including all 17 `d22-fix04` `log_checkpoint` vectors (6-epoch, interior freeze/closure, Trap #3A, wrong root, bad last entry). |
| V8 | TEA field set: text vs schema | SPEC-05:155 vs `log.schema.json:343-398` | 17/17 fields equal; `ancestor_log_ids` constraints match CHANGELOG:10. |
| V9 | `LogCtx` (draft.21 E1-F8) | runner-contract | Closed, 22 `$ref` members, `predecessor_chain` `maxItems` 64. Fixed. |
| V10 | Log-head seeds | 179 seeds | 178 carry `cumulative_entries_count`; the one that doesn't is the corruption fault seed `d19-mc1-j-lh-bad-peaks-type`. |
| V11 | RUNNERS §4 input keys, 6 log/ticket runners | `check_runner_input_parity.py` | 0 undocumented keys. |
| V12 | Fraud proof at the stated bound (P2WPKH, 32-of-32, 64 hops) | `poc_wire_budgets_d22.py` | All 7 mode variants fit (14 configurations). Largest is 1,023,253 B (Mode 3 with 64 KiB `rec_b_raw_hex`). Typical Mode 2a is 845,664 B, matching the text's "~846 KB". |
| V13 | Ticket: one 64-hop 32-of-32 P2WPKH chain | same | 848,280 B typical; 902,467 B with every other field at maximum. |
| V14 | Ticket: hardened n=32, 0 hops (1 notarization + 31 absent proofs) | same | 509,184 B typical; 1,012,744 B at maximum. Fits. |
| V15 | Tier-2 4 MiB transport bound + Tier-1 fallback | PROFILE:50/:54/:97, registry:451/:454, CONFORMANCE:33, SPEC-01:17/:198, schema | Consistent across all five. |
| V16 | RFC 9162 §2.1.4.2 steps 2 and 5 | rfc-editor.org | If `first` is a power of two, prepend `first_hash`; then `fr = sr = path[0]`. |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| C-01 | **HIGH** | A compact TEA (no `ancestor_log_ids`) drops interior ancestors from the `0x0b(log_seal)` freeze check and the `LOG_COMPROMISED` closure check, so a frozen or closed descendant is admitted | SPEC-05:155, :157, :160, :107, :186, :228; `log.schema.json:365-372` |
| C-02 | MEDIUM | Prefix retention is specified only for "compact TEA + full prefix"; neighbouring inputs get opposite verdicts, and work below the anchor is outside the 64-hop / 16,384-step budgets | SPEC-05:157, :159, :162, :177 |
| C-03 | MEDIUM | SPEC-05:195 rule (v) states the RFC 9162 `fr`/`sr` initialisation backwards | SPEC-05:195 |
| C-04 | MEDIUM | 0/47 REFUSE-vector proofs test the proof-size binding; `reorg_prev_*` has 0 vectors at all 5 wire sites | SPEC-05:194–197; PROFILE:31/:35/:38 |
| C-05 | MEDIUM | The 1 MiB ticket "operational bounds" are inaccurate and incomplete, with no numeric MUST or refusal code | SPEC-05:206; PROFILE:23; ADR-035:31; CHANGELOG:14, :24 |
| C-06 | LOW | Whether a superfluous (not-required) consistency proof is checked or ignored is unspecified, and the rule differs between `head_*` and `reorg_prev_*` | SPEC-05:195(i), :196, :197 |
| C-07 | MEDIUM | TEA MUSTs outside the `log_checkpoint` runner have no vectors | PROFILE:39; SPEC-05:156, :164; CONFORMANCE:33 |
| C-08 | MEDIUM | Structured Mode 4 vout-1 checks from D22-FIX-02 have no convicting vector | SPEC-05:220, :226, :227; CHANGELOG:17 |
| C-09 | LOW | Editorial residuals | `log.schema.json:403`; PROFILE:39; SPEC-05:141, :155; RUNNERS:269/:287 |

### C-01 (HIGH): compact TEA silently skips interior freezes and closures

**Anchors**
- SPEC-05:155 makes `ancestor_log_ids` optional ("enumerating all pre-anchor interior epochs"); the schema doesn't require it.
- SPEC-05:157: a compact TEA "without a presented prefix authorizes ONLY `{root_log_id, predecessor_log_id?, anchor.log_id .. head.log_id}`". This sentence only addresses `expected_log_id`.
- SPEC-05:160: the freeze check runs "across EVERY log ID in the lineage (... every intermediate handover ancestor, ... all `anchor.ancestor_log_ids[]` ...): a `0x0b(role = "log_seal")` freeze on **ANY** ancestor freezes all descendants confirmed at `>= h_c`!"
- SPEC-05:107: a log-scoped freeze is matched only against candidate digests built from the known lineage IDs.
- SPEC-05:186: "refusing `LOG_COMPROMISED` if any predecessor `log_id` is closed". SPEC-05:228: "unconditionally blocking 100%".
- ADR-026:35 (informative) states `ancestor_log_ids` exists precisely for interior freezes and persisted closures.

**Failure scenario**
1. Start from `d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse`: the head is L5 at `h_cp` 749,860; TEA(L4) carries ancestors L0..L3; an owner-authored `0x0b(log_seal, log_id=L1, h_c=749,800)` sits in the name history. Expected: REFUSE `CRED_ISSUER_CLOSED`.
2. Drop `ancestor_log_ids`, which the schema and SPEC-05:157 allow.
3. The lineage set becomes {L5, L4, L3, L0}. No candidate digest matches the on-chain frame (the L1 candidate does).
4. Every other input matches the ADMIT vector `d22-fix04-tea-6epoch-ancestors-expected-l1-admit` (same head, predecessor chain, TEA and spine transactions, `block_time` aside).
5. Result: **ADMIT** of a checkpoint the text says is frozen.
6. The durable closure on L1 (`d22-fix04-tea-interior-l1-closure-behind-tea-refuse`) behaves the same: `LOG_COMPROMISED` with the vector's TEA, ADMIT with the compact one.

No vector combines a compact TEA with an interior freeze or closure. The two compact-TEA freeze vectors freeze the root or anchor, which stay in the set.

Two aggravating factors:
- `maxItems 4096` means a lineage longer than 4,097 epochs (operator-controlled, one transaction per epoch) can never carry a complete list.
- RUNNERS:168 runs the closure checks before `predecessor_chain` authentication, so IDs retained from a presented prefix are never re-checked if that order is followed literally.

I rate this HIGH rather than BLOCKER only because it needs the verifier to configure a compact TEA and the owner to issue a log-scoped freeze or have an interior closure. By the brief's letter it is a spec-reachable false ADMIT, so you may want to escalate.

**PoC:** `poc_compact_tea_interior_bypass.py`
```
compact TEA (ancestor_log_ids omitted) lineage=['035a8b44','5834db17','68151335','d62f5c0e'] -> matching 0x0b candidates: NONE
derive(...interior-l1-0x0b-freeze-refuse): vector TEA -> REFUSE CRED_ISSUER_CLOSED ; same inputs with compact TEA -> ADMIT
derive(...interior-l1-closure-behind-tea-refuse): vector TEA -> REFUSE LOG_COMPROMISED ; same inputs with compact TEA -> ADMIT
RESULT: CONFIRMED
```

**Fix:** Either
- require `ancestor_log_ids` whenever `predecessor_log_id != root_log_id` (and lift or chunk `maxItems`), or
- when interior lineage is unknown (compact TEA and no full prefix), fail closed with `CHAIN_FRAME_INVALID` on any owner-authored `0x0b(log_seal)` frame with `h_c ≤ h_cp` whose digest matches no known candidate, and on journal log closures that cannot be ruled out.

Add negative vectors for both. Either option is consistent with every existing vector.

### C-02 (MEDIUM): prefix retention below a TEA is under-specified

**Anchors**
- SPEC-05:157 scopes retention to "a full genuine `predecessor_chain` prefix extending below a **compact** TEA" and requires "the verified bottom root to equal `anchor.root_log_id`".
- SPEC-05:162: "rejecting trailing unused entries with `CHAIN_FRAME_INVALID`".
- SPEC-05:159: the hop and step budgets count "strictly upward from the pinned anchor".
- SPEC-05:177: the budget scope mentions "hops above TrustedEpochAnchor".

**Failure scenarios**
- **V1 (full TEA + full genuine prefix):** under the literal reading (retention only for compact TEAs, and SPEC-05:162 rejects trailing unused entries) → REFUSE `CHAIN_FRAME_INVALID`; under the lenient reading → ADMIT.
- **V2 (compact TEA + partial genuine prefix `[L4, L3, L2]`, `expected_log_id = L2`):** literal → REFUSE (the bottom isn't the root); lenient → ADMIT.
- No vector covers either shape. A presenter can't know whether a given verifier's TEA is compact, so the same bundle can pass one Gatekeeper and fail another.
- Epochs below the anchor need their own seal-chain walks, which the :159 wording doesn't count: up to 63 × 4,095 = 257,985 UTXO steps against a 16,384 budget.

**PoC:** `poc_tea_prefix_semantics.py` prints `V1 … literal -> REFUSE CHAIN_FRAME_INVALID | lenient -> ADMIT` and the same split for V2, then `RESULT: CONFIRMED`.

**Fix:**
- Verify a presented prefix the same way under compact and full TEAs; with a full TEA, require the verified IDs to equal `ancestor_log_ids`.
- Decide whether partial prefixes are rejected or retained, and say so.
- Count steps below the anchor against `max_total_0x14_steps`.
- Add V1 and V2 vectors.

### C-03 (MEDIUM): rule (v) inverts RFC 9162 §2.1.4.2

**Anchors**
- SPEC-05:195 (v) says "executes exact RFC 9162 §2.1.4.2 decomposition (… initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root` …)".
- RFC 9162 does the opposite: if `m` is a power of two, `first_root` is prepended, so `fr = sr = first_root`; otherwise `fr = sr = proof[0]`.

**Failure scenario:** An implementation following the normative parenthetical:
- accepts 0/780 honest generated proofs;
- fails 4 of the 5 positive vectors;
- refuses the ADMIT vector `d21-fix02-log-jump-with-consistency-proof-admit` (`first = 1`) with `CHAIN_FRAME_INVALID`.

It fails closed and the vectors expose it, hence MEDIUM.

**PoC:** `poc_rfc9162_rule_v_inverted.py` prints `RFC reading 15/15, literal 11/15 … accepts 0/780 honest proofs`, then `RESULT: CONFIRMED`.

**Fix:** "If `m` is a power of two, prepend `first_root` to `proof`; set `fr = sr = proof[0]` and fold `proof[1:]` (RFC 9162 steps 1–7)."

### C-04 (MEDIUM): catch-up MUSTs with no discriminating vector (residual of draft.21 E1-F3 / H-7)

**Anchors**
- SPEC-05:194, :196, :197: `first = prev_head.max_seq - 1`, `second = cp.seq - 1`; reorg_prev step (4) binds `leaf_index` and `tree_size`.
- SPEC-05:195: catch-up fields are "propagated uniformly across ALL 5" sites.
- PROFILE:31, :35, :38 make the 5-site catch-up (including `reorg_prev_*`) mandatory.

**(a) Size binding is untested.** Every one of the 47 proofs in REFUSE vectors either fails under its own declared sizes or already carries the bound sizes. The `d21-fix28` first/second-mismatch proofs are valid only under the bound sizes. A verifier that trusts the declared `first`/`second` passes the whole corpus.

Attack on `d21-fix02-log-seq-plus1-after-empty-peaks-with-consistency-admit` (prev_head `max_seq` 4, empty peaks):
1. The operator re-signs cp5 with root `M(R3, M(X, C3))`, replacing the real cp₃ with X.
2. `head_inclusion_proof` under the bound sizes (3,4) is valid.
3. The consistency proof `{first: 2, second: 4, [M(X, C3)]}` is valid under its declared sizes, so an unbound verifier admits the rewritten prefix.
4. The same proof is invalid under the bound sizes (3,4).

**(b) `reorg_prev_*` is never exercised at the wire sites.** It appears in 14 top-level `log_checkpoint` vectors and 1 multi-step vector, and 0 times at `LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof` or `ArtifactTicket.release_*`. Those are the Gatekeeper sites where untrusted submitters supply it.

**PoC:** `poc_catchup_negative_coverage.py` prints `0/47 … binding-discriminating`, `'LogCtx': 0 … 'top:log_checkpoint': 14`, and `declared (2,4) valid=True; bound (3,4) valid=False`, then `RESULT: CONFIRMED`.

**Fix:**
- Add per-site negatives whose proofs are cryptographically valid for wrong declared sizes.
- Add `reorg_prev_*` vectors at the ticket, `LogCtx` and predecessor sites: wrong seq or log_id → non-closing refusal; bound equivocation → `LOG_COMPROMISED`.

### C-05 (MEDIUM): the 1 MiB "operational bounds" are not bounds

**Anchors**
- SPEC-05:206: "e.g., `<= 24` typical `32-of-32` notaries at `0` hops".
- PROFILE:23: "comfortably accommodates … (e.g., `<= 24` typical `32-of-32` BIP-340 notaries at `0` predecessor hops, or a single `64`-hop … P2WPKH chain at `~846 KB`). Deployments combining high notary quorums (`> 16`–`24` notaries) or large `15-of-15` multisig policies with deep handover chains MUST bound presented `predecessor_chain` hops using … TEAs".
- ADR-035:31 repeats this.
- CHANGELOG:14 and :24 claim "exact operational TEA/hop/notary-quorum bounds".
- The schema allows `notarizations[0..32]` and `quorum_m ≤ 32`.

**Measurements** (all schema-valid, 32-of-32 role, P2WPKH, separate fresh head checkpoint):

| Configuration | Bytes | Max that fits |
|---|---|---|
| 24 notaries, 0 hops, small proofs (SMT 16) | 989,331 | 25 |
| 24 notaries, 0 hops, the text's "typical" (11-char names, SMT 32) | 1,063,923 | 23 |
| 24 notaries, 0 hops, notary-controlled fields at schema max, SMT 40 | 1,294,971 | 19 |
| 24 notaries, 0 hops, SMT 256 | 1,989,627 | 12 |
| 32 notaries, 0 hops (`quorum_m` 32), typical | 1,418,451 | 23 |
| Release + 1 notary, both lineages 64-hop P2WPKH | 1,693,667 | 38 hops per lineage |

What this means:
- **"≤ 24 notaries" is a best case.** With notary-controlled fields at schema maximum only 12–19 fit; 24 fit only if every act sits in its log's current head (743,691 B with no separate head checkpoint).
- **TEAs can't help zero-hop quorums.** At 0 hops there are no hops to shorten, and quorums above about 23 notaries don't fit.
- **Release + one notary is not carved out but is over the cap.** It is neither a high quorum nor 15-of-15, yet comes to 1,693,667 B.
- **No numeric MUST and no specific refusal.** "> 16–24" is a range, and the only refusal is the generic `WIRE_SIZE`.
- **Fraud-side wording.** The carve-out names only "15-of-15 + 64 KiB raw-hex Mode 4". Two 15-of-15 cases it doesn't literally name also exceed 1 MiB: Mode 3d (1,052,105 B) and Mode 2c with `rec_b_raw_hex` (1,138,661 B). Mode 4 raw at 15-of-15 is 1,091,831 B.

**PoC:** `poc_wire_budgets_d22.py` (data in `measurements_wire_budgets_d22.json`) reports 5 configurations the text says fit that exceed the cap and 1 zero-hop quorum case with no remedy, then `RESULT: CONFIRMED`.

**Fix:**
- Replace the examples with verifier-checkable formulas and a dedicated refusal, or give tickets a `max_bytes` exception like Tier-2's.
- Correct the "≤ 24" example to the measured ranges and carve out multi-lineage tickets.
- Cap `quorum_m` × signer size, or raise the ticket cap.
- Reword the fraud carve-out to "15-of-15 policies in any mode, or raw-hex payloads of 64 KiB".

### C-06 (LOW): superfluous consistency proofs

**Anchors:**
- SPEC-05:195 rule (i): "`m == 0` in a presented `Rfc9162ConsistencyProof` is ALWAYS invalid".
- SPEC-05:196: only "required" proofs are verified.
- SPEC-05:197: `reorg_prev_consistency_proof` is verified "whenever `prev_head.max_seq > 1` (or … is supplied)".

**Scenario:** Take the ADMIT vector `d20-fix15-gatekeeper-gossip-superseded-and-4site-catchup-admit` (head jumps from `max_seq` 1 to seq 3) and add `head_consistency_proof {first: 0, second: 2, hashes: []}`. Reading :196 gives ADMIT; reading :195(i) gives `TICKET_PROOF_INVALID`. No vector carries a non-required proof.

**PoC:** `poc_superfluous_proof_ambiguity.py` prints `RESULT: CONFIRMED`.

**Fix:** Pick one rule for all catch-up proofs and add a vector.

### C-07 (MEDIUM): TEA MUSTs outside the `log_checkpoint` runner have no vectors

**Anchors:**
- PROFILE:39: the Gatekeeper "MUST bind" the TEA to the pinned notary's lineage (`TICKET_PROOF_INVALID`). It doesn't say whether `ancestor_log_ids` counts toward that lineage.
- CONFORMANCE:33: "binding absent-notary TEA check to `log_id`".
- SPEC-05:156: the ancestor invariants.
- SPEC-05:164: `expected_log_id` at notary/release/Gatekeeper.

**Coverage gaps:**
- 0 of 71 `artifact_ticket` vectors configure a Gatekeeper TEA.
- `ancestor_log_ids` is used only by the `log_checkpoint` runner (9 cases).
- Of the 5 ancestor invariants, only "last entry ≠ predecessor" has a negative vector; first ≠ root, log_id in list, duplicates, and list without predecessor have none.
- `expected_log_id` is never used in a notary_act or release vector.

**PoC:** `poc_tea_coverage_gaps.py` prints `RESULT: CONFIRMED`.

**Fix:**
- Add Gatekeeper TEA vectors in both directions, including an interior ancestor pinned via the list.
- Add `ancestor_log_ids` and `expected_log_id` vectors at notary_act, release and credential.
- Add the 4 missing invariant negatives.
- State whether list entries satisfy the PROFILE:39 binding.

### C-08 (MEDIUM): structured Mode 4 vout-1 checks are untested

**Anchors:**
- SPEC-05:220 (structured `seq == 1`) and :227 (structured continuation): an illegal vout 1 convicts.
- CHANGELOG:17 claims the vout-1 dead zones are "closed … on both raw-hex and structured Mode 4".

**Coverage:** There are 59 Mode 4 vectors (28 structured, 31 raw). All 28 structured `cp_next` have a lawful vout 1, including the 6 at `seq == 1`. Only the raw vector `d22-fix02-mode4-eol-non-p2a-vout1-convicts-admit` pins the rule. An implementation without the structured check passes every vector.

**PoC:** `poc_mode4_vout1_unpinned.py` prints `RESULT: CONFIRMED`.

**Fix:** Add structured convicting vectors:
- `seq == 1` with a `next_log_policy` mismatch;
- a continuation with a `handover_next_policy` mismatch;
- permanent end-of-life with a non-P2A vout 1;
- an honest P2A-plus-change control.

### C-09 (LOW): editorial residuals

1. `log.schema.json:403` still says "first <= second enforced semantically in code" (draft.21 E1-F7a, open).
2. PROFILE:39 refers to a non-existent `TrustedNotaryPin` (E1-F7b, open).
3. SPEC-05:141 says heartbeat is "exempt ONLY for permanent EOL …", but :176, :110 and PROFILE:35 also exempt the log_seal-frozen head (E1-F7c, open).
4. RUNNERS lists `rfc9162_consistency_proofs[]` both at top level (:269, which matches the data and NDJSON) and inside the `artifact_and_log_primitives` composite (:287), which has no such key.
5. SPEC-05:155 calls a list of up to 4,096 entries "O(1) wire space".

**PoC:** `poc_editorial_residuals.py` finds 5/5, then `RESULT: CONFIRMED`.

**Fix:** Align the wording and delete RUNNERS:287.

### Re-check of draft.21 findings

| Prior finding | Status in draft.22 |
|---|---|
| BLK-5 / E1-F1 | **Fixed** (V6). |
| H-4 / E1-F2 | **Fixed** (V6, V10); the lead's PoC is stale. |
| E1-F3 | **Still open** → C-04(a). |
| E1-F4 | **Mostly fixed** (rules, 15 rows, RUNNERS code). Residuals: C-03, C-06, N2. |
| E1-F5 | **Fixed for `head_*`**; `reorg_prev_*` remains → C-04(b). |
| E1-F6 / M-4 | **Fixed** (RUNNERS:282). |
| E1-F7 | **Open** → C-09. |
| E1-F8 | **Fixed** (V9). |
| M-2 | **Reclassified**: P2WPKH bound holds (V12); wording residual in C-05. |
| M-3 | **Partly fixed** → C-05. |
| L-4 | **Unchanged LOW** (documented fallback; a merge-miner can still force it). |

## 4. Notes (unconfirmed)

- **N1.** Step (3) of the reorg_prev binding, "full `verify_log_checkpoint` authentication", doesn't say whether it runs without the journal. If run statefully, the same-seq rule (:198) could re-anchor or close the log before step (4), contradicting "ZERO `log_heads` update" on failure. The text should say `journal = None`.
- **N2.** The honest `m == 0` input (empty-tree root, empty proof) isn't among the 15 rows. A rule "m == 0 is valid iff the root is empty and the proof is empty" passes all 15.
- **N3.** The RUNNERS:168 check order (closures before predecessor authentication) interacts with prefix retention; see C-01 and C-02.
- **N4.** `d19-dec1b-stateful-jump-equivocation-compromised` seeds a log-head whose `checkpoint_id` matches tx `85b9…` but whose csid doesn't match that checkpoint. An honest journal can't reach that state (slice D's area). The expected outcome still derives from the text.
- **N5.** `d22-fix04-tea-no-pred-root-ne-lid-refuse` and `…unrelated-not-in-seen-lids-refuse` also refuse via the "must encounter the TEA" rule, so they don't isolate the rule each is named for.
- **N6.** Outside this slice, the lead's re-run still confirms `B/poc_fido2_session_open_24.py` (L-6) and `B/poc_type_sweep.py` (L-5).

## 5. Files created

All in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/C-logs-tea-budgets/`:
- **Libraries:** `cl22.py`, `bip340.py`, `wirelib.py` (the last two copied from the draft.21 audit).
- **Checks:** `run_rfc9162_primitives.py`, `eval_catchup_proofs.py`, `derive_reorg_cases.py`, `derive_tea_cases.py`, `inventory_catchup_sites.py`, `inventory_tea_cases.py`, `inventory_mode4_vout1.py`, `check_runner_input_parity.py`, `extract_log_cases.py`, `case_dump.py`.
- **PoCs:** `poc_compact_tea_interior_bypass.py` (C-01), `poc_tea_prefix_semantics.py` (C-02), `poc_rfc9162_rule_v_inverted.py` (C-03), `poc_catchup_negative_coverage.py` (C-04), `poc_wire_budgets_d22.py` (C-05), `poc_superfluous_proof_ambiguity.py` (C-06), `poc_tea_coverage_gaps.py` (C-07), `poc_mode4_vout1_unpinned.py` (C-08), `poc_editorial_residuals.py` (C-09). Each exits 0 and prints `RESULT: CONFIRMED`.
- **Runner and output:** `run_all.sh`, `logs/` (`run_all.log` plus one log per script), `measurements_wire_budgets_d22.json`.
- **Scratch (not durable):** `/tmp/claude-1001/s/461165892664/scratchpad/c-slice/log_cases.json`, `/tmp/claude-1001/s/461165892664/scratchpad/c-slice/catchup_hits.json`, `/tmp/claude-1001/s/461165892664/scratchpad/c-slice/tea_rows.json`.
