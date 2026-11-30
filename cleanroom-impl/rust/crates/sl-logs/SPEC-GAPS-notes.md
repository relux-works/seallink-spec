# sl-logs: SPEC gap notes

Each entry gives the citation with a short verbatim quote, the exposing vectors, the reading
`sl-logs` implements (marked `// SPEC-GAP <id>` in `crates/sl-logs/src/` or in
`crates/sl-conform/src/runners/logs.rs`), and a minimal spec patch.

---

## LOGS-G1: `block_hash` of `0x14` / anchor transactions missing from `blocks[]`

- **Citation:** SPEC-02 §2.2 (`txs`, `blocks` row): "verify `confirmations >= 1` and `blocks[block_hash] == confirmed_height` (adapters MUST populate `blocks[block_hash] = confirmed_height` for **ALL** confirmed transactions included in `txs`".
- **Vectors:** nearly every `log_checkpoint`, `log_fraud`, `artifact_ticket`, `release`, `notary_act` and `log_tracked` `credential` case (e.g. `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`: `block_hash 802ccb…` with `blocks = {543a75…: 749990}`). Only `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head` and `d16-h02-honest-rbf-same-checkpoint-state-id-admit` populate `blocks[]` for their checkpoint txs. Expected verdicts treat these txs as confirmed.
- **Interpretation:** `sl-logs` (`env::on_chain`) treats a transaction as confirmed on the active chain iff `confirmed_height` is present and `<= tip_height`, and a reported `block_hash` that `blocks[]` maps to a *different* height marks it reorged-out; a `block_hash` absent from `blocks[]` is not held against it. (`sl_chain::ChainView::is_confirmed` is stricter and is not used for log anchors.)
- **Patch:** vectors: populate `blocks[block_hash]` for every confirmed tx; or SPEC-02 §2.2: "a `block_hash` absent from `blocks` is unverified, not disconfirming".

## LOGS-G2: shape of `log_ctx` and other runner-only inputs

- **Citation:** RUNNERS.md §4.5 `credential` / `notary_act` / `release`: optional input "`log_ctx`" (no members given); `schemas/runner-contract.schema.json` declares every input as `{}`.
- **Vectors:** every `log_tracked` case (`d15-cred-log-tracked-valid-admit`, `d11-release-log-tracked-admit`, `d12-b8-routine-role-and-owner-rotation-state-inclusion-admit`, …).
- **Interpretation:** `log_ctx` carries the members of `NotarizationTicketEntry` (`checkpoint`, `checkpoint_txid`, `batch_proof`, `head_checkpoint`, `head_checkpoint_txid`, `checkpoints_proof`, `predecessor_chain`) plus `smt_proof`, `state_record`, `state_record_inclusion` for the item's own denial key. `checkpoint` is the confirming checkpoint (`h_anchor = h_cp`); a missing `head_checkpoint` makes it the head; `checkpoints_proof` places the confirming checkpoint under the head (or under an authenticated predecessor terminal when the item lives in a predecessor log).
- **Patch:** add a `LogTrackedContext` `$defs` entry to `schemas/log.schema.json` and reference it from RUNNERS.md.

## LOGS-G3: `seq == max_seq + 1` against the persisted head

- **Citation:** SPEC-05 §6 item 2: "until reaching `ex_head` [checking `!ex_head.terminal`, exact `ex_head.next_log_outpoint`, `ex_head.checkpoint_id`, and `compile(ex_head.next_log_policy)`]".
- **Vectors:** `d12-mut-cp-seq-plus1-mismatched-ex-head-refuse` (note: "mismatched persisted ex_head.checkpoint_id") mutates only the persisted `checkpoint_object_id`; `checkpoint_id` still equals the on-chain `0x14` commitment.
- **Interpretation:** at the persisted head, besides the four checks listed, a checkpoint at exactly `seq == max_seq + 1` must carry `prev_checkpoint_id == ex_head.checkpoint_object_id` (`prev_checkpoint_id = object_id(cp_{seq-1}.payload)`); additionally the walk length must equal `seq - max_seq - 1` (resp. `seq - 1` to genesis).
- **Patch:** SPEC-05 §6 item 2: "… `ex_head.checkpoint_id`, `ex_head.checkpoint_object_id == prev_checkpoint_id` when `seq == max_seq + 1`, …".

## LOGS-G4: `contract-ruling` clause index out of range

- **Citation:** SPEC-05 §5 item 1: "every `idx` in `disclosed_clause_indices` satisfies `idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)".
- **Vectors:** `d16-h13-contract-ruling-clause-index-oob-refuse` expects `WIRE_INTEGER`; `d16-h13-contract-ruling-contract-obj-mismatch-refuse` expects `CONTRACT_ID_MISMATCH`.
- **Interpretation (vector):** `id(contract_obj) != details.contract_id` → `CONTRACT_ID_MISMATCH`; an out-of-range disclosed index → `WIRE_INTEGER` (the code SPEC-05 uses for the ascending-order rule of the same array). Spec reading would be `CONTRACT_TERMS_MISMATCH`.
- **Patch:** SPEC-05 §5 item 1: "… (`CONTRACT_ID_MISMATCH` / `WIRE_INTEGER`)".

## LOGS-G5: `predecessor_terminal_checkpoint` runner input

- **Citation:** RUNNERS.md §4.5 `log_checkpoint` optional inputs "`predecessor_chain`, `predecessor_terminal_checkpoint`" (no semantics); SPEC-05 §6 item 2: "iteratively authenticate every predecessor log in the handover chain … (`predecessor_chain` `maxItems: 64` …, or persisted `terminal == true` `journal.log_heads[predecessor_log_id]`)".
- **Vectors:** `d11-0x14-o1-handover-seq1-admit`, `d11-0x14-o1-handover-seq1-mismatch-refuse`, `d12-mut-cp-handover-unanchored-pred-refuse`, `d12-b2-compromised-predecessor-o1-handover-refuse`.
- **Interpretation:** when `predecessor_chain` is absent, `predecessor_terminal_checkpoint` is a one-element `predecessor_chain` (fully authenticated: anchor, signer, `log_id`, layout, seal walk).
- **Patch:** RUNNERS.md: "`predecessor_terminal_checkpoint`: shorthand for a one-element `predecessor_chain`".

## LOGS-G6: fraud rule (iii) policy interval includes `h_a`

- **Citation:** SPEC-05 §6 item 4 rule (iii): "fails **conclusively** … against **EVERY** `(owner_policy, link.<role>)` policy active across `(h_a, h_intro]`"; Mode 2 (2c): "across every `(owner_policy, link.<role>)` policy active during `(h_a, h_b]`".
- **Vectors:** `d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse` (note: "signed by K1 (active within [h_a, h_hi])"): `cp_a` at 749994, `link.notary` K1→K2 at 749995, `cp_b` at 749998; K1 is active only at `h_a` itself, and the case expects *not fraud*.
- **Interpretation (vector):** the interval is closed at `h_a`: `[h_a, h_intro]` (Mode 3) / `[h_a, h_b]` (Mode 2 without inclusion). An honest record queued under the policy active at `cp_a` is never a conclusive failure.
- **Patch:** SPEC-05 §6 item 4: replace `(h_a, h_intro]` / `(h_a, h_b]` with `[h_a, h_intro]` / `[h_a, h_b]`.

## LOGS-G7: fraud-proof checkpoint precedence and anchor code

- **Citation:** SPEC-05 §6 item 4: "failing closed `CRED_ANCHOR_MISSING` whenever a supplied `cp_*_txid` fails `0x14` anchor verification"; §6 item 1: "verify `expected_log_id == log_id` on EVERY checkpoint and fraud proof (`CHAIN_FRAME_INVALID` …)".
- **Vectors:** `d16-mut-log-fraud-cp-genesis-outpoint-mismatch-refuse`, `d14-b13-fraud-cp-role-mismatch-refuse`, `d11-mut-fraud-auth-cp-log-id-mismatch` mutate a checkpoint payload (so its content address no longer matches the on-chain `0x14` commitment) and expect `CHAIN_FRAME_INVALID`; `d11-mut-fraud-omission-unanchored-cp-anchor-missing` expects `CRED_ANCHOR_MISSING`.
- **Interpretation:** static binding of every fraud checkpoint (`log_id`, `genesis_seal_outpoint`, `role`, issuer, lineage membership, `log_id` recomputation) runs first (`CHAIN_FRAME_INVALID`); anchors run after, and *any* anchor failure (unconfirmed tx or commitment mismatch) refuses `CRED_ANCHOR_MISSING`; depth `CHAIN_DEPTH_INSUFFICIENT`; signer refusals propagate (e.g. `NAME_HISTORY_UNAVAILABLE` in `d14-b13-fraud-mode-3d-history-unavailable-zero-closures`).
- **Patch:** SPEC-05 §6 item 4: "Checkpoints are first bound statically to `(log_id, genesis_seal_outpoint, role)` (`CHAIN_FRAME_INVALID`), then anchored (`CRED_ANCHOR_MISSING`)".

## LOGS-G8: `rec_b_inclusion` bounds in Mode 2

- **Citation:** SPEC-05 §6 item 4 rule (ii) (stated for "(3d) / absent-slot signature checks"): "a validly verified `rec_b_inclusion` (`seq_a < seq_intro <= seq_b` within `log_id` …)"; Mode 2 (2c): "evaluated using `rec_b_inclusion` when supplied".
- **Vectors:** `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit` (Mode 2, `seq_intro == seq_a`, fraud proven) vs `d16-bnd-log-fraud-m3-rec-b-inc-seq-eq-seq-a-refuse` / `d13-mk-fraud-rec-b-inclusion-seq-eq-seq-a-refuse` (Mode 3, refused).
- **Interpretation:** Mode 2: `seq_a <= seq_intro <= seq_b` (lower bound only when `cp_a` is in `log_id`) and `rec_b` is evaluated at `h_intro` exactly; Mode 3: rule (ii) as written. In both modes a supplied inclusion is verified (rule (i)): wrong log, bad batch proof, unanchored checkpoint → `CHAIN_FRAME_INVALID`.
- **Patch:** SPEC-05 §6 item 4 (2c): "… using `rec_b_inclusion` (`seq_a <= seq_intro <= seq_b`, signature evaluated at `h_intro`) when supplied".

## LOGS-G9: Gatekeeper mapping of nested refusals

- **Citation:** PROFILE-artifact §2 item 3: "propagating `LOG_COMPROMISED` and `CRED_ISSUER_CLOSED` unconditionally, and refusing `ARTIFACT_POLICY_DENIED` on active `LOG_ENTRY_REVOKED`"; item 4: "durable `credential` closure (`CRED_REVOKED_FOR_CAUSE` / `SEAL_SPENT`)", "(`TICKET_PROOF_INVALID` if matured successor exists)".
- **Vectors:** `d11-mut-ticket-absent-notary-stale-heartbeat-denied` (stale heartbeat → `ARTIFACT_POLICY_DENIED`), `d11-mut-ticket-revocable-notary-0x05-policy-denied`, `d12-mut-ticket-notary-act-journal-closed-denied`, `d11-mut-ticket-release-revoked-policy-denied`, `d12-mut-ticket-notary-wrong-genesis-chain-mismatch` (`CHAIN_MISMATCH` propagates), `d11-mut-ticket-*-unanchored-proof-invalid` (`TICKET_PROOF_INVALID`).
- **Interpretation:** `LOG_COMPROMISED`, `CRED_ISSUER_CLOSED`, `CHAIN_MISMATCH`, `JOURNAL_*` propagate; `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT`, `CRED_WINDOW_CLOSED` → `ARTIFACT_POLICY_DENIED`; every other nested refusal → `TICKET_PROOF_INVALID` (`map_gatekeeper`).
- **Patch:** PROFILE-artifact §2: add this table.

## LOGS-G10: Gatekeeper chain observation without a journal

- **Citation:** PROFILE-artifact §2 item 1: "If `journal` is supplied, `journal.check_continuity()` MUST run FIRST (…), followed immediately by `check_chain_observation()` (…) before reading ticket proofs".
- **Vectors:** every `artifact_ticket` case (none exercises an unhealthy observation without a journal).
- **Interpretation:** `check_chain_observation` (risk class 1 default) always runs; only the continuity check is conditional on a journal.
- **Patch:** PROFILE-artifact §2 item 1: "Continuity (if a journal is supplied) MUST run first, followed by `check_chain_observation()` (always) …".

## LOGS-G11: same `seq`, same `checkpoint_state_id`, different txid, persisted tx still active

- **Citation:** SPEC-05 §6 item 2: "if `ex_head.block_hash` was genuinely orphaned in a reorg and a re-anchored checkpoint with the **identical `checkpoint_state_id`** … confirms on the new active chain, the verifier atomically updates `log-head`".
- **Vectors:** none (`d13-h7b-…` and `d16-h02-…` only cover the orphaned case).
- **Interpretation:** when the persisted `checkpoint_txid` is still confirmed on the active chain, the head is left unchanged (zero writes, no refusal); only an orphaned persisted tx is re-anchored.
- **Patch:** SPEC-05 §6 item 2: specify the non-orphaned case.

## LOGS-G12: origin status of `name`-mode subjects

- **Citation:** SPEC-05 §4.2 step 5: "if `subject.mode = "name"`, verify `subject.name_pin` at `h_anchor` … ; if `subject.mode = "origin"`, require a verified `origin_bundle` … (`historical_existence_only` …)"; SPEC-04 §6.1 item 4: "MUST pass the subject's `origin_bundle` into origin status verification … and verify exact canonical `NamePin` equality (`ORIGIN_BINDING_INVALID` if superseded)".
- **Vectors:** `d12-mut-rebound-pin-superseded-b1-cred-refuse`, `d13-mk-rebound-pin-at-exact-h13-boundary-refuse`.
- **Interpretation:** a `name` subject is resolved at `h_anchor` (tip for `revocable`) and passed with its optional bundle to the origin gate with *full* status (`historical_existence_only` only for `origin` subjects). Note: in `d13-mk-rebound-pin-at-exact-h13-boundary-refuse` the expected `ORIGIN_BINDING_INVALID` arises here because the presented bundle lacks `name_binding` (required for full status), not from a dedicated "0x13 confirmed at `h_13 <= h_anchor`" rebound-pin rule (the note's `_verify_rebound_pin`, which no normative text defines).
- **Patch:** SPEC-05 §4.2 step 5: define the rebound-pin rule explicitly (e.g. "a `name_pin` whose binding carries an owner-authored `0x13` at `h_13 <= h_anchor` refuses `ORIGIN_BINDING_INVALID`") and fix the vector's bundle.

## LOGS-G13: evaluation height `H` of the credential height window

- **Citation:** SPEC-05 §4.2 step 7: "Height window (`not_before_height <= H < not_after_height`) AND calendar window (`now < not_after_unix` when present)".
- **Vectors:** `branch-cred-before-not-before-height`, `bnd-cred-exact-min-depth-and-not-before-eq-tip-admit`, `d7-bnd-credential-not-after-unix-eq-now-refuse`.
- **Interpretation:** `H = tip_height` and `now = chain.now` for every lifecycle (also eternal / `log_tracked`).
- **Patch:** SPEC-05 §4.2 step 7: "`H` is the verifier's tip height".

## LOGS-G14: default of the `is_head` runner input

- **Citation:** RUNNERS.md §4.5 `log_checkpoint`: optional input "`is_head`" (no default).
- **Vectors:** `d12-b2-fresh-verifier-stale-cp2-head-rejected`, `d13-m4-matured-0x14-successor-refuses-stale-head` (no `is_head`, freshness refusal expected).
- **Interpretation:** `is_head` defaults to `true`.
- **Patch:** RUNNERS.md §2 table: "`is_head` | `true`".

## LOGS-G15: `historical_rereg` "old holder live" lookup

- **Citation:** RUNNERS.md §4.4 `historical_rereg`: "old holder live `NAME_OWNER_MISMATCH`".
- **Vectors:** `accept-historical-eternal-credential-survives-expiry-and-reregistration`.
- **Interpretation:** the old holder's live lookup resolves `name` pinned only to `old_owner_policy` (the live lineage is registration #2 → `NAME_OWNER_MISMATCH`); pinning `old_registration` as well would select the expired lineage #1 (`NAME_EXPIRED`). The new holder resolves pinned to `(new_registration, new_owner_policy)`.
- **Patch:** RUNNERS.md §4.4: name the inputs of each of the four sub-checks.

## LOGS-G16: persisted head of the same `log_id` with a different issuer

- **Citation:** SPEC-05 §6 item 1: "Cross-height log consistency matches issuer identity strictly on **`(issuer.name, issuer.registration)`**"; SPEC-06 §6 `log-head` body carries `issuer_name` / `issuer_registration`.
- **Vectors:** `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit` (persisted head `issuer_name = id/nlog1-op`, checkpoint by `id/d12-ms-notary`, same `log_id`, ADMIT) vs `d13-blk5-log-head-cross-issuer-hijack-refuse` (predecessor head of another issuer, refused).
- **Interpretation:** for the checkpoint's own `log_id` the persisted issuer fields are not re-compared (the recomputed `log_id` already binds `(issuer_name, issuer_registration)`); for persisted *predecessor* heads used in a handover they must equal the successor's issuer (`CHAIN_FRAME_INVALID`).
- **Patch:** vectors: make the persisted head's issuer consistent; SPEC-05 §6 item 2: state which persisted members are authoritative.
