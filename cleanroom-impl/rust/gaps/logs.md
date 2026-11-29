# Spec gaps — `0x14` logs, credentials, notary acts, releases

Work stream: `src/logs.rs`, `src/credentials.rs`, `src/runners/logs_r.rs` (runners `log_checkpoint`,
`log_fraud`, `credential`, `notary_act`, `release`). Clean-room rule: behaviour is derived from
`spec/`, `schemas/`, `registry/`, `conformance/schemas/chainview.schema.json` and `vectors/RUNNERS.md`;
every item below is a place where a vector forced a choice those documents do not state (or
contradict). Format per bullet: **citation** — exposing vectors — what was guessed — minimal patch.
`L-xx` ids are referenced from code comments.

## ChainView encoding

- **L-01 `block_hash` vs `blocks`.** SPEC-02 §2.2 / `chainview.schema.json` (`blocks`,
  `ChainViewTx.block_hash`) — every `0x14` transaction of the log vectors carries a `block_hash`
  that is absent from `chain.blocks` (which holds one unrelated entry), yet the cases admit, e.g.
  `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`, `d15-cred-log-tracked-valid-admit`
  — guessed: inside the log verifier a tx is confirmed iff `1 <= confirmed_height <= tip_height`;
  `block_hash` is only required to be present (64-hex) when a `log-head` is persisted
  (`d12-mut-cp-missing-block-hash-chain-unhealthy`). The `0x09` / `0x04` anchors keep the strict
  `blocks` cross-check of `Chain::confirmed_height` — patch: either populate `blocks` in the vectors
  or state that `block_hash` is an unverified adapter hint except where SPEC-05 §6 requires it.
- **L-02 output layout of a tx.** `chainview.schema.json` `ChainViewTx` has no description of where
  the OP_RETURN sits — `d14-b12-0x14-opreturn-at-vout1-refuse` (frame given twice: `opreturn_hex`
  plus `opreturns[{vout: 1}]`, the latter without the schema-required `value_sat`),
  `d14-b12-0x14-vout0-non-opreturn-refuse` (`opreturn_hex` plus a non-OP_RETURN `outputs["0"]`) —
  guessed: `opreturn_hex` is the vout-0 script, `outputs` is keyed by decimal vout, and a `0x14`
  frame is misplaced when any `opreturns[]` SLNK entry names `vout != 0` or `outputs["0"]` is not an
  SLNK script — patch: document the three representations and their precedence in the schema.
- **L-03 unconfirmed transactions.** `ChainViewTx.confirmed_height` is `Uint53`, and both
  `in_mempool` and `mempool` exist — `d14-b12-maturing-0x14-not-in-mempool-refuse` uses
  `confirmed_height: null` + `in_mempool: false` — guessed: `null` / absent means unconfirmed and
  either flag `true` means live mempool — patch: allow `null` in the schema or drop it from the
  vector; keep one mempool flag.
- **L-04 contradictory spend hints.** No rule says what wins when a tx input claims an outpoint whose
  `spent_by_txid` names another tx — `d11-mut-cp-prev-outpoint-wrong-spender` — guessed: the hint
  wins (`CHAIN_FRAME_INVALID`); for head freshness a hint naming a tx outside the view is a spend by
  an unknown tx (`CHAIN_FRAME_INVALID`) — patch: one sentence in SPEC-02 §6 / the schema.

## `verify_log_checkpoint`

- **L-05 predecessor chain shape.** SPEC-05 §6 item 1/2 ("iteratively … bottom-up ONCE",
  `predecessor_chain.maxItems <= 64`, "or persisted `terminal == true` `journal.log_heads[...]`",
  "stateful verifiers verify handovers in O(1)") — `d14-b07-log-handover-2hop-iterative-admit`
  (array is nearest-predecessor-first), `d11-0x14-o1-handover-seq1-admit`
  (`predecessor_terminal_checkpoint` = single hop), `d14-b07-journal-grandparent-missing-refuse`,
  `d14-b07-journal-grandparent-closed-refuse`, `d14-b07-journal-ancestor-cycle-refuse`,
  `d14-b07-pred-chain-257-hops-refuse` (64 presented + 1 persisted hop refuses) — guessed: array
  order nearest-first; `predecessor_terminal_checkpoint` is prepended to `predecessor_chain`;
  persisted ancestors are NOT O(1): the whole persisted ancestry is walked (closure, cycle, missing
  grandparent) and persisted hops count toward the 64-hop limit; a persisted terminal head without
  `handover_next_outpoint` (permanent EOL) cannot be handed over from — patch: state the array
  order, the combined hop budget and the persisted-ancestry walk explicitly.
- **L-06 seal-chain walk accounting.** SPEC-05 §6 item 2 (iterative walk, `max_total_0x14_steps`) —
  `d16-b06-max-total-0x14-steps-exceeded-refuse` only pins "3 ancestor txs > budget 2" — guessed:
  one step per `0x14` transaction examined behind the verified checkpoint, the budget is shared by
  every checkpoint of one verification call; additionally the hop count is tied to `seq` (the
  outpoint spent by `cp_s` was created by `cp_{s-1}`, only `cp_1` spends the genesis seal), which
  the text implies but never says — patch: define the step unit and state `hops == seq - 1`.
- **L-07 refusal precedence.** SPEC-05 §6 gives no order for a standalone checkpoint — all
  `log_checkpoint` cases are single-fault — chosen: wire -> `(network, genesis)` -> chain observation
  -> durable closure -> predecessor chain / `log_id` binding -> `0x14` anchor (`CRED_ANCHOR_MISSING`)
  -> depth -> output layout -> `link.<role>` signature / `0x0b` -> seal-chain walk -> content
  invariants -> `genesis_seal` -> head freshness -> journal — patch: a numbered order like §4.2.
- **L-08 `checkpoints_root` without history.** SPEC-05 §6 item 2 defines `MTH([C_0..C_{k-2}])` but a
  single checkpoint (plus optional `prev_checkpoint`) cannot recompute it for `k >= 4` in general —
  no vector — chosen: verified at `seq == 2` (`== C_0`) and, with `prev_checkpoint`, whenever
  `seq - 2` is a power of two (the previous root is the only peak); otherwise left to Mode 4 fraud
  proofs — patch: say which invariants a head verification must check.
- **L-09 persisted log-head issuer fields.**
  `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit` seeds a `log-head` whose
  `issuer_name` (`id/nlog1-op`) differs from the checkpoint issuer (`id/d12-ms-notary`) of the same
  `log_id` and must admit — guessed: the same-log `ex_head` issuer fields are not cross-checked
  (they are for predecessor heads: `d13-blk5-log-head-cross-issuer-hijack-refuse`) — patch: fix the
  vector seed or state the rule.
- **L-10 re-anchored identical state.** SPEC-05 §6 item 2 allows updating the head "if
  `ex_head.block_hash` was genuinely orphaned" — `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head`,
  `d16-h02-honest-rbf-same-checkpoint-state-id-admit` — guessed: an identical `checkpoint_state_id`
  at another txid updates the head without separately proving that the old block was orphaned (the
  new tx being on the verified seal chain implies it) — patch: say how orphaning is established.

## `log_tracked` items (`log_ctx`)

- **L-11 `log_ctx` is undefined.** RUNNERS.md §3 defines only `OriginBundle` keys; SPEC-05 §4.2
  step 4 / §5 item 3 step 2 list checks, not a container — `d15-cred-log-tracked-valid-admit`,
  `d11-bnd-log-stale-head-cp1-refused-when-journal-at-cp2` (no `head_checkpoint`: the including
  checkpoint is the head), `d13-blk5-handover-inherited-smt-revocation-refuse` (`checkpoints_proof`
  is relative to the predecessor's terminal checkpoint when the item lives in a predecessor log) —
  guessed the key set `{checkpoint, checkpoint_txid, batch_proof, checkpoints_proof?,
  head_checkpoint?, head_checkpoint_txid?, smt_proof, state_record?, state_record_inclusion?,
  predecessor_chain?}`, `leaf_index = seq - 1`, `tree_size = anchor.seq - 1` — patch: add a
  `LogContext` schema to `schemas/log.schema.json` and a RUNNERS.md §3.x table.
- **L-12 codes of the `log_tracked` step.** SPEC-05 names only `LOG_COMPROMISED` and
  `LOG_ENTRY_REVOKED` — `d15-cred-log-tracked-missing-ctx-refuse`,
  `d16-h03-expected-log-id-mismatch-credential-refuse`, `d11-smt-non-canonical-empty-sibling-refuse`,
  `d12-mut-state-rec-inc-bad-batch-proof-refuse`, `d12-mut-state-rec-inc-malformed-dict-refuse`
  (all `CHAIN_FRAME_INVALID`), `d11-release-heartbeat-stale-refuse`,
  `d16-h03-heartbeat-max-blocks-credential-refuse` (`CRED_WINDOW_CLOSED`),
  `d11-mut-release-compromised-log-without-log-ctx` (`LOG_COMPROMISED` wins over the missing
  `log_ctx`) — guessed additionally: errors of the head / including checkpoint propagate unchanged
  (`CRED_ANCHOR_MISSING`, `CHAIN_DEPTH_INSUFFICIENT`, `WIRE_*`), a state record that fails its
  `link.<role>` check propagates that code, order = closure -> head -> `expected_log_id` ->
  inclusion -> heartbeat -> SMT — patch: name the code of every sub-check and the order.
- **L-13 heartbeat boundary and terminal heads.** SPEC-05 §6 item 2 ("permanent EOL … heartbeat
  freshness stops") vs PROFILE-artifact-v1 §"log_tracked" ("unless `terminal == true`") —
  `d11-release-heartbeat-exact-boundary-admit` pins `tip - h_head == max` admits — guessed: refuse
  iff `tip - h_head > heartbeat_max_blocks`; only an EOL terminal (no `handover_next_policy`) is
  exempt, a handover-terminal head still ages — patch: align the two texts.
- **L-14 SMT leaf value.** SPEC-05 §6 item 3 defines `L(k, v)` but never `v` —
  `d15-cred-log-tracked-revoked-refuse` and every Mode 2/3 fraud vector — guessed
  `v = content_addr(state_record)` and `prev_record_id = content_addr(previous record)` (only
  implied by the (3c) wording) — patch: one sentence defining `v` and `prev_record_id`.
- **L-15 notary `target:<target_id>|*` veto.** SPEC-05 §5 item 2 ("optional `target:` veto") —
  no vector, and `log_ctx` has a single `smt_proof` — chosen: `verify_notary_act` checks only
  `act:<act_id>|*`; `LogSession::denial` is exposed so a ticket verifier can check `target:` with
  its own proof — patch: say whether standalone notary verification must check `target:`.

## `seallink-log-fraud/1`

- **L-16 runner verdict.** RUNNERS.md §4.5 ("on valid fraud writes `LOG_COMPROMISED` closure") —
  every `…-admit` fraud case — guessed: a completely proven fraud is `ADMIT`, an unproven proof is
  `CHAIN_FRAME_INVALID` (the spec says so only for a malformed `rec_b_inclusion`), authentication
  errors of the cited checkpoints propagate (`CRED_ANCHOR_MISSING`, `CHAIN_DEPTH_INSUFFICIENT`,
  transient name errors) — patch: state the verdict mapping.
- **L-17 policy window.** SPEC-05 §6 item 4 (iii) says "active across `(h_a, h_intro]`" —
  `d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse` (its note says `[h_a, h_hi]`)
  requires the policy in force AT `h_a` to count — guessed: evaluate at `h_a`, at every name update
  in `(h_a, h_intro]` and at `h_intro`; for genesis `seq == 1` the undefined `h_0` is taken as the
  confirmation height of the genesis seal transaction — patch: write `[h_a, h_intro]` and define
  `h_0`.
- **L-18 `rec_b_inclusion` range in Mode 2.** The range is given only for Mode 3 (rule (ii)) —
  `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit`, `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-b-admit`
  — guessed `seq_a <= seq_intro <= seq_b` (`1 <= seq_intro <= seq_b` for a cross-handover `cp_a`),
  anything else `CHAIN_FRAME_INVALID` — patch: state it.
- **L-19 Mode 2 preconditions.** (2a)–(2c) do not say that `revocation` itself must be valid —
  no vector isolates it (`d14-b13-fraud-forged-predecessor-issuer-refuse` is already refused by the
  `cp_a` issuer binding) — chosen: the revocation must be a `seallink-log-revocation/1` of the
  lineage issuer / role, batched in `cp_a` (`0x02`), and verify under `link.<role>` at `h_a`,
  otherwise the proof is not proven; a `rec_b` for another key / role / issuer / log lineage counts
  as conclusively invalid — patch: list the preconditions.
- **L-20 absent-slot transition is a kill switch as written.** SPEC-05 §6 item 4 Mode 3 treats
  "`absent` at `cp_a` -> `included` at `rec_b` with `state_seq != 1` or `type != revocation`" as
  fraud with no adjacency condition; across non-adjacent checkpoints a lawful `revoke(1)` then
  `reinstate(2)` produces exactly that pair, so any third party could close an honest log —
  `d16-h03-mode3-absent-slot-illegal-seq2-admit-fraud` only covers adjacent `seq_b == seq_a + 1` —
  chosen (stricter than the text): `type` / `state_seq` are judged only when `rec_b` is provably the
  first record of the slot (same log and `seq_b == seq_a + 1`, or `rec_b_inclusion` at
  `seq_a + 1`, or genesis `seq == 1`) — patch: add the adjacency condition to the absent-slot
  bullet (the anti-kill-switch rule (ii) currently covers signature checks only).
- **L-21 Mode 4 scope.** The mode lists `checkpoints_root` and `cumulative_entries_count` only —
  `d11-mut-fraud-chain-seq2-missing-prev-frame-invalid`, `d14-b13-fraud-mode-3d-history-unavailable-zero-closures`
  (a `NAME_HISTORY_UNAVAILABLE` on the issuer lineage surfaces before the malformed `peaks`) —
  guessed: `cp_prev` must be the on-chain predecessor (`cp_next` spends `(cp_prev_txid, 1)`,
  `seq_prev + 1 == seq_next`), malformed `peaks` -> `CHAIN_FRAME_INVALID`, checkpoint authentication
  precedes proof-shape checks, a wrong `prev_checkpoint_id` alone is not Mode 4 fraud — patch:
  state the `cp_prev` linkage and whether `prev_checkpoint_id != object_id(cp_prev.payload)` is
  provable fraud.
- **L-22 `post_fraud_*` inputs.** RUNNERS.md §4.5 lists `post_fraud_ticket`, `post_fraud_policy`,
  `post_fraud_release`, `post_fraud_log_ctx` without semantics —
  `d11-fraud-mode2-unified-100pct-close` (expects the ticket's `LOG_COMPROMISED`) — guessed: after a
  proven fraud the runner verdict is the verdict of the follow-up verification on the same journal;
  `post_fraud_release` is wired to `verify_release`, `post_fraud_ticket` belongs to the
  `artifact_ticket` runner and fails visibly here — patch: describe the follow-up contract.

## Credentials, notary acts, releases

- **L-23 contract-ruling clause index.** SPEC-05 §5 item 1 says an out-of-range
  `disclosed_clause_indices` entry is `CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH` —
  `d16-h13-contract-ruling-clause-index-oob-refuse` wants `WIRE_INTEGER` — implemented `WIRE_INTEGER`
  (id mismatch stays `CONTRACT_ID_MISMATCH`: `d16-h13-contract-ruling-contract-obj-mismatch-refuse`)
  — patch: align spec and vector.
- **L-24 artifact target mismatch code.** SPEC-05 §5 item 1 / §7 require
  `target_sha256 == H_tag("seallink-artifact-id/1", …)` without a code, and SPEC-01 §7 Step 8 does
  not list it — `d11-mut-notary-act-artifact-target-mismatch-wire-member`,
  `d11-mut-release-target-mismatch-wire-member` — implemented `WIRE_MEMBER` right after the wire
  pipeline — patch: add it to the Step 8 cross-field list.
- **L-25 withdrawal document mismatch.** SPEC-05 §4.1 item 3 ("validate its closed schema and exact
  `credential_id` / `typed_digest` match") names no code —
  `d7-r3h8-credential-withdrawal-mismatched-doc-refuse` (`CHAIN_FRAME_INVALID`; currently blocked on
  the origin stub) — implemented `CHAIN_FRAME_INVALID`, no closure written for a mismatching
  document — patch: name the code and say whether the `0x0a` closure is still written.
- **L-26 persisted closure cause.** SPEC-05 §4.2 step 8 / §5 item 3 step 4 ("persisted journal
  `credential` closure check") — `d8-mk-credential-persisted-closure`,
  `d8-mk-notary-persisted-closure` — guessed: subject key `credential:<object_id>` for credentials
  AND notary acts, the refusal is the recorded closure cause — patch: say so.
- **L-27 `supported_kinds` default and claim schemas.** SPEC-05 §4.2 step 2 —
  `branch-cred-unsupported-kind` — guessed: without a `supported_kinds` input every kind is
  supported; "claim schema compliance -> `WIRE_MEMBER`" is not implementable (no per-kind claim
  schema exists in `schemas/` or `registry/`) — patch: define the default and where claim schemas
  live.
- **L-28 subject name liveness at `h_anchor`.** SPEC-05 §4.2 step 5 lists only
  `NAME_OWNER_MISMATCH` / `NAME_NOT_FOUND` —
  `d7-d6-eternal-credential-subject-name-pin-at-h-anchor-admit`,
  `d16-b05-log-tracked-cred-historical-subject-expired-after-hcp-admit` — chosen: the pinned subject
  name must be live (not expired) and writer-verified at `h_anchor`; other resolver codes propagate
  — patch: enumerate the codes.
- **L-29 issuer / notary origin bundle.** RUNNERS.md §4.5 gives `origin_bundle` to `notary_act` and
  `release` and `issuer_origin_bundle` to `credential` without semantics —
  `d13-h1a-canceled-0x13-eternal-notary-act-with-origin-bundle-admit` — chosen: the bundle is
  consulted only when the issuer lineage cannot be judged without it (`ORIGIN_STATUS_INCOMPLETE`
  from a `0x13` at or before the evaluation height). That vector anchors the act BEFORE the `0x13`,
  so under the forward-only frame rule (SPEC-02 §5.2) it admits without the bundle ever being read
  and does not exercise the bundle — patch: say when the bundle is mandatory and add a vector
  anchored at / after the rebind.
- **L-30 release lifecycles.** RUNNERS.md §4.5 `release` row mentions "`log_tracked` / `eternal` /
  `revocable`" but `schemas/log.schema.json#/$defs/ReleaseRecord` allows only `eternal` and
  `log_tracked`, and SPEC-05 §7 has no persisted-closure step — no vector — implemented the schema
  (no `revocable`, no closure lookup) — patch: fix the RUNNERS.md row.
