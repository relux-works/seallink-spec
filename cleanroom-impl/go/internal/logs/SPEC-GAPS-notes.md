# internal/logs — SPEC-GAPS notes (clean-room, v1.0.0-draft.16)

Scope: `0x14` transparency/denial logs (`log_checkpoint`), the 3-mode `seallink-log-fraud/1` proof
(`log_fraud`), `log_tracked` / `eternal` / `revocable` credentials, notary acts and releases
(`credential`, `notary_act`, `release`), and the PROFILE-artifact-v1 Gatekeeper (`artifact_ticket`).
Each entry below is a place where the normative text was silent, ambiguous or contradictory, and the
behavior had to be taken from vector notes, input shapes or refusal precedence.

---

## L-01 — MEDIUM — Vectors violate the ChainView `blocks[block_hash]` contract for confirmed `0x14` txs

- **Citation:** `spec/SPEC-02-ledger-and-names.md` §2.2 table row `txs`, `blocks` (line 65): adapters
  "MUST populate `blocks[block_hash] = confirmed_height` for **ALL** confirmed transactions" and
  verifiers check `blocks[block_hash] == confirmed_height`. SPEC-02 §4 item 2 (line 163) says the same.
- **Exposed by:** almost every log case, for example `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`
  and `d11-0x14-checkpoint-seq2-chained-admit`. The `0x14` txs carry `block_hash` values (for example
  `802ccbf5…`, `d3d068b9…`) that are absent from `chain.blocks`, and the case still expects `ADMIT`.
  `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head` depends on a missing hash / missing tx
  to mean "orphaned".
- **Chosen:** a tx is confirmed when `confirmed_height <= tip`. `block_hash` disqualifies it only when
  `blocks` has an entry for that hash with a different height. A persisted head counts as orphaned
  when its txid is unconfirmed or its recorded height or `block_hash` disagree with the snapshot.
- **Patch:** regenerate the vectors so that `blocks` covers every confirmed tx. Alternatively, amend
  SPEC-02 §2.2 to say: "an absent `blocks[block_hash]` entry means the snapshot asserts no reorg
  check for that tx".

## L-02 — LOW — `is_head` has no stated default

- **Citation:** `vectors/RUNNERS.md` §4.5 `log_checkpoint` row (line 155) lists `is_head` as optional
  but gives no default. `spec/SPEC-05` §6 item 2 "Head freshness (`is_head = true`)" (line 151).
- **Exposed by:** `d12-b2-fresh-verifier-stale-cp2-head-rejected`, `d13-mk-checkpoint-head-vout1-absent-from-utxo-refuse`,
  `d13-m4-matured-0x14-successor-refuses-stale-head`, `d14-b12-maturing-0x14-not-in-mempool-refuse`.
  None of them passes `is_head`, yet each expects the freshness refusal.
- **Chosen:** `is_head` defaults to `true`. `log_ctx.head_checkpoint` and `AbsentNotaryProof.head_checkpoint`
  are always heads. Inclusion, predecessor and fraud checkpoints are never heads.
- **Patch:** add `is_head` with default `true` to the RUNNERS.md §2 table.

## L-03 — LOW — Persisted `log-head` body contradicts the `log_id` it is keyed by (vector defect)

- **Citation:** `spec/SPEC-05` §6 item 1 (log_id binds `issuer_name`, `issuer_registration`). Item 2
  lists the `log-head` fields (`checkpoint_id = content_addr(cp)`).
- **Exposed by:** `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit`. The journal
  `log-head` for `log_id 8cea38e0…` records `issuer_name = "id/nlog1-op"`, but that `log_id` was derived
  from `id/d12-ms-notary`. It also records a `checkpoint_id` that differs from the anchored commitment
  of the same `checkpoint_txid`.
- **Chosen:** the persisted `issuer_*` of the *same* log is not re-compared. The recomputed `log_id`
  already binds `(issuer.name, issuer.registration)`. Persisted `issuer_*` IS compared for
  *predecessor* logs (`d13-blk5-log-head-cross-issuer-hijack-refuse`).
- **Patch:** regenerate the vector's `log-head` from the anchored checkpoint. In SPEC-05 §6 item 2, state
  that `ex_head.issuer_*` is checked only for handover predecessors.

## L-04 — MEDIUM — The `0x14` seal-chain walk does not bind `seq`

- **Citation:** `spec/SPEC-05` §6 item 2, the "Iterative `log_seal` single-use-seal chain induction" bullet.
  It walks back to `ex_head` or `genesis_seal_outpoint`, but never says the number of `0x14` hops must
  match `seq`. Without that rule, a checkpoint can claim any `seq` (for example `seq = 3` at the
  10th hop). This also breaks the `C_i` / `checkpoints_root` numbering and the stale/equivocation
  journal rules, which compare `seq` against `max_seq`.
- **Exposed by:** nothing directly. `d13-blk2-deep-20-hop-0x14-chain-admit` and `d16-b06-max-total-0x14-steps-exceeded-refuse`
  are consistent with the rule.
- **Chosen:** the walk must visit exactly `seq − 1` confirmed `0x14` transactions to reach
  `genesis_seal_outpoint`, or `seq − max_seq − 1` to reach `ex_head.next_log_outpoint`.
- **Patch:** append to the bullet: "…and the walk MUST traverse exactly `seq − 1` `0x14` transactions
  (`seq − ex_head.max_seq − 1` when terminating at `ex_head`), else `CHAIN_FRAME_INVALID`."

## L-05 — MEDIUM — `contract-ruling` clause index out of range: spec says `CONTRACT_TERMS_MISMATCH`, vector says `WIRE_INTEGER`

- **Citation:** `spec/SPEC-05` §5 item 1, `contract-ruling` bullet (line 125): "every `idx` in
  `disclosed_clause_indices` satisfies `idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` /
  `CONTRACT_TERMS_MISMATCH`)".
- **Exposed by:** `d16-h13-contract-ruling-clause-index-oob-refuse`, which expects `WIRE_INTEGER`.
- **Chosen:** `WIRE_INTEGER`, the vector's code. It matches the analogous `machine_clause_indices` rule
  in SPEC-05 §2.1 item 3.
- **Patch:** change the parenthetical to "(`CONTRACT_ID_MISMATCH` / `WIRE_INTEGER`)".

## L-06 — LOW — Refusal code for the `artifact-notarization` / release `target_sha256` binding is unstated

- **Citation:** `spec/SPEC-05` §5 item 1 (`artifact-notarization` bullet) and §7 item 1 give no code.
  PROFILE-artifact-v1 §1 (`SL-ARTF-002`) gives only the ticket code (`TICKET_PROOF_INVALID`).
  SPEC-01 §7 Step 8 does not list this cross-field invariant.
- **Exposed by:** `d11-mut-notary-act-artifact-target-mismatch-wire-member` and `d11-mut-release-target-mismatch-wire-member`
  (both expect `WIRE_MEMBER`).
- **Chosen:** `WIRE_MEMBER`, checked right after the wire pipeline in `verify_notary_act` / `verify_release`.
- **Patch:** add "`target_sha256 != artifact_target_id(artifact_identity)` -> `WIRE_MEMBER` (Step 8
  cross-field)" to SPEC-05 §5 item 1 and §7 item 2.

## L-07 — HIGH — Fraud signature window `(h_a, h_intro]` excludes the policy active at `h_a`

- **Citation:** `spec/SPEC-05` §6 item 4, Mode 3 rule (iii) (line 171): "…against **EVERY**
  `(owner_policy, link.<role>)` policy active across `(h_a, h_intro]`". Mode 2 (2c) (line 166) uses
  the same form: "active during `(h_a, h_b]`".
- **Exposed by:** `d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse` (note: "K1 (active within
  `[h_a, h_hi]`)"). Here `h_a = 749994` and the routine K1->K2 rotation confirms at `749995`. Under the
  half-open window, an honest queued K1-signed record is judged conclusively invalid, and the
  verifier wrongly writes `LOG_COMPROMISED`. That is exactly the kill switch the rule is meant to
  prevent.
- **Chosen:** a closed window `[h_a, h_intro]`. The policy active at `h_a` and every policy introduced in
  `(h_a, h_intro]` are tried. The `0x0b` cutoff is evaluated at `h_intro`. At genesis, every policy
  up to `h_b` is tried.
- **Patch:** replace both intervals with `[h_a, h_intro]` / `[h_a, h_b]`.

## L-08 — LOW — Mode 2 `rec_b_inclusion` sequence bound is unstated

- **Citation:** `spec/SPEC-05` §6 item 4 gives `seq_a < seq_intro <= seq_b` (or `1 <= seq_intro <= seq_b`
  cross-handover) only for Mode 3 rule (ii). Mode 2 (2c) says only "evaluated using `rec_b_inclusion`
  when supplied".
- **Exposed by:** `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit` (Mode 2 `seq_ib == seq_a` admits)
  versus `d16-bnd-log-fraud-m3-rec-b-inc-seq-eq-seq-a-refuse` (Mode 3 refuses). Also
  `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-b-admit`.
- **Chosen:** Mode 2 uses `seq_a <= seq_intro <= seq_b` (`1 <= seq_intro` when `cp_a` is in a predecessor log).
  Mode 3 uses the strict lower bound.
- **Patch:** state the Mode 2 bound explicitly in (2c).

## L-09 — LOW — `seallink-log-fraud/1` has no issuer member, yet `log_id` must be recomputed from the proof

- **Citation:** `spec/SPEC-05` §6 item 1 ("verify `expected_log_id == log_id` on EVERY checkpoint and fraud proof").
  The `log_id` preimage needs `issuer_name` and `issuer_registration`. `schemas/log.schema.json#/$defs/LogFraudProof`
  carries `network`, `genesis`, `role`, `log_id`, `genesis_seal_outpoint` and `predecessor_log_id` only.
- **Exposed by:** `d11-mut-fraud-auth-cp-log-id-mismatch` and `d14-b13-fraud-forged-predecessor-issuer-refuse`.
- **Chosen:** the main checkpoint (`cp_b` / `cp_next`) must match the outer `log_id`, `role`,
  `genesis_seal_outpoint` and `predecessor_log_id`. Its own `log_id` is then recomputed from its
  issuer and its authenticated handover chain. Every other checkpoint must be in that lineage, and
  same-log checkpoints must share the outer `genesis_seal_outpoint`.
- **Patch:** in SPEC-05 §6 item 1, say that the fraud proof's `log_id` is recomputed using
  `cp_b.issuer` (`cp_next.issuer` in Mode 4).

## L-10 — MEDIUM — Gatekeeper mapping of nested `verify_notary_act` / `verify_release` refusals is incomplete

- **Citation:** PROFILE-artifact-v1 §2 items 3–4 name `TICKET_PROOF_INVALID` for proof failures,
  `ARTIFACT_POLICY_DENIED` for `LOG_ENTRY_REVOKED`, and unconditional propagation of `LOG_COMPROMISED` /
  `CRED_ISSUER_CLOSED`. They are silent on `CRED_WINDOW_CLOSED` (stale heartbeat), `CRED_REVOKED_FOR_CAUSE`
  / `SEAL_SPENT` (closures, `0x05`), `CRED_ANCHOR_MISSING`, `CHAIN_DEPTH_INSUFFICIENT` and `CHAIN_MISMATCH`.
- **Exposed by:** `d11-mut-ticket-absent-notary-stale-heartbeat-denied`, `d11-mut-ticket-revocable-notary-0x05-policy-denied`,
  `d12-mut-ticket-notary-act-journal-closed-denied`, `d11-mut-ticket-release-eternal-unanchored-proof-invalid`,
  `d11-mut-ticket-revocable-notary-unanchored-proof-invalid`, `d12-mut-ticket-notary-wrong-genesis-chain-mismatch`
  and `d12-h3-0x0b-cred-issuer-closed-propagated`.
- **Chosen:**
  - `LOG_COMPROMISED`, `CRED_ISSUER_CLOSED`, `CHAIN_MISMATCH` and `JOURNAL_*` propagate unchanged.
  - `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT` and `CRED_WINDOW_CLOSED` become `ARTIFACT_POLICY_DENIED`.
  - Every other refusal becomes `TICKET_PROOF_INVALID`.
- **Patch:** add this mapping table to PROFILE-artifact-v1 §2.

## L-11 — MEDIUM — SMT leaf value `v_32B` is never defined

- **Citation:** `spec/SPEC-05` §6 item 3 (line 160) defines `L(k, v) = H_tag("seallink-smt-leaf/1", k || v_32B)`
  but not what `v` is. Mode 3 (3c) implies `prev_record_id = content_addr(rec_a)`, but nothing says the
  leaf holds `content_addr(state_record)`. It could equally be `object_id(payload)`.
- **Exposed by:** `d15-cred-log-tracked-revoked-refuse` and `d15-cred-log-tracked-reinstated-admit`.
  In these, `smt_proof.value` equals the reinstatement's `prev_record_id`. All Mode 2 and Mode 3
  fraud cases depend on the same reading.
- **Chosen:** `v = content_addr(state_record)` (SHA256 of the signed envelope). A presented `state_record`
  must hash to `smt_proof.value`.
- **Patch:** in SPEC-05 §6 item 3, write "`v = content_addr(state_record)` of the current
  `seallink-log-revocation/1` / `seallink-log-reinstatement/1` for that key".

## L-12 — MEDIUM — `predecessor_chain` element order is undefined

- **Citation:** `spec/SPEC-05` §6 item 2, the "Authenticated log handover" bullet (line 157): "iteratively
  authenticate every predecessor log in the handover chain bottom-up ONCE (`predecessor_chain` `maxItems: 64`,
  rejecting trailing unused hops, or persisted `terminal == true` `journal.log_heads[predecessor_log_id]`…)".
  It does not say which end of the array is nearest, or how journal heads and presented entries interleave.
- **Exposed by:** `d14-b07-log-handover-2hop-iterative-admit`, where `[0]` is the immediate predecessor.
  Also `d14-b07-pred-chain-257-hops-refuse` ("64 presented + 65th in journal"),
  `d16-b06-trailing-unused-predecessor-chain-refuse`, `d14-b07-journal-grandparent-missing-refuse`
  and `d14-b07-journal-ancestor-cycle-refuse`.
- **Chosen:** `predecessor_chain[0]` is the terminal checkpoint of `cp.predecessor_log_id`, and `[i+1]`
  is that of `[i].predecessor_log_id`. Presented entries are consumed first, then
  `journal.log_heads` (which must be `terminal`). A persisted head's own `predecessor_log_id` keeps
  being followed.
  - At most 64 hops. A repeated `log_id` (cycle) or a leftover entry gives `CHAIN_FRAME_INVALID`.
  - A closed predecessor gives `LOG_COMPROMISED`.
  - Any other failure while verifying a predecessor gives `CHAIN_FRAME_INVALID`.
  - Each successor's `genesis_seal_outpoint` must equal `(T_pred_terminal, 1)`.
  - `(issuer.name, issuer.registration)` must match across every hop.
- **Patch:** state this ordering and these failure rules in SPEC-05 §6 item 2.

## L-13 — MEDIUM — Position of `opreturn_hex` in the canonical `0x14` layout

- **Citation:** `spec/SPEC-05` §6 item 2 ("`vout 0`: ALWAYS zero-value `SLNK 0x14` `OP_RETURN`").
  `conformance/schemas/chainview.schema.json#/$defs/ChainViewTx` defines `opreturn_hex` with no vout.
  Only `opreturns[].vout` is positional.
- **Exposed by:** `d14-b12-0x14-vout0-non-opreturn-refuse`, where `opreturn_hex` is present but
  `outputs["0"]` is a P2WPKH output. Also `d14-b12-0x14-opreturn-at-vout1-refuse`, where
  `opreturns[{vout: 1}]` coexists with `opreturn_hex`.
- **Chosen:** `opreturns[]` (with `vout`) wins. Otherwise `opreturn_hex` sits at vout 0. A conflicting
  non-`OP_RETURN` `outputs["0"]` gives `CHAIN_FRAME_INVALID`.
- **Patch:** chainview schema description: "`opreturn_hex` is the `OP_RETURN` output at vout 0;
  `opreturns[].vout` gives exact positions and takes precedence".

## L-14 — LOW — Credential height window `H` is undefined

- **Citation:** `spec/SPEC-05` §4.2 step 7 (line 110): "`not_before_height <= H < not_after_height`".
  `H` is never defined: it could be `tip_height` or `h_anchor`.
- **Exposed by:** `bnd-cred-exact-min-depth-and-not-before-eq-tip-admit` (`not_before_height == tip_height`
  admits) and `branch-cred-before-not-before-height`.
- **Chosen:** `H = tip_height`. The calendar bound is `chain.now < not_after_unix`.
- **Patch:** "H = `tip_height` of the observed chain".

## L-15 — LOW — Refusal codes for a missing `log_ctx` and a mismatched withdrawal document are unstated

- **Citation:** `spec/SPEC-05` §4.1 item 3 (`revocable`, line 94): verifiers "validate its closed schema
  and exact `credential_id` / `typed_digest` match against the `0x0a` frame", with no code given.
  §4.2 step 4 also gives no code for an absent `log_tracked` proof bundle.
- **Exposed by:** `d7-r3h8-credential-withdrawal-mismatched-doc-refuse` and `d15-cred-log-tracked-missing-ctx-refuse`
  (both expect `CHAIN_FRAME_INVALID`).
- **Chosen:** `CHAIN_FRAME_INVALID` for both. The persisted `LOG_COMPROMISED` check runs before the
  `log_ctx` presence check (`d11-mut-release-compromised-log-without-log-ctx`).
- **Patch:** add both codes to §4.1 item 3 and §4.2 step 4.

## L-16 — LOW — `revocable` issuer check: policy at tip, but which height for the `0x0b` cutoff?

- **Citation:** `spec/SPEC-05` §4.2 step 6 evaluates role policies "at tip for `revocable`", while the
  same step says "`h_anchor >= h_c` refuses".
- **Exposed by:** nothing directly (no revocable `0x0b` vector).
- **Chosen:** `link.cred` / `link.notary` is resolved at tip, and the cutoff is compared against `h_anchor`.
- **Patch:** "for `revocable`, the role policy is resolved at tip and the `0x0b` cutoff is compared
  against `h_anchor`".
