# Surface D — Phase-2 white-box results (SealLink `v1.0.0-draft.27`, commit `bff3788`)

*(Sub-reviewer D output, saved verbatim by the lead auditor; lead re-verification notes are in `REPORT.md`.)*

Scope: D-01 … D-25, X-08, X-09. All runs used the unmodified `tools/` reference (py312 venv, strict jsonschema 4.23.0).

Script conventions:
- `poc_<ID>_*.py` exits 0 iff the claim reproduces. Class I scripts include a negative control; Class II scripts show the reference refusing and a spec-literal model admitting.
- `check_<ID>_*.py` (Class III) exits 1 when the defence (or as-specified behaviour) is confirmed, and 2 on a harness error.
- `_util.py` wraps the reference's own fixture builders (`build_refusal_matrix`, `_mk_session_op_fx` logic) plus receipt and session helpers.

Journal model (D-02, D-04, D-20, D-NEW-1):
- The executor is a `FencedJournal` with an external CAS witness. The witness is modelled as a dict that stands in for the remote register (SPEC-06:212).
- A restart is `replay_persisted_entries`.
- "Start-anew" is a new `journal_id` plus a live `append("recovery")` whose boundary is authenticated on ChainView. This is the same shape as reference vector `d19-dec8a-recovery-cutoff-iat-exact-admit`.

### D-01 — Class I — MEDIUM
- **Test:** a contract-bound `agent/session` grant with only a count/starts quota. `start` without `max_wall_sec` is ADMITTED, so the run is unbounded.
- **Result:** the grantee's `halt` is then refused in five cases:
  - grant seal mempool-revoked → `SEAL_SPENT`
  - contract seal spent → `SEAL_SPENT`
  - runtime config drift → `CONTRACT_CONFIG_MISMATCH`
  - grant window ends one block later → `GRANT_WINDOW_CLOSED`
  - stale tip → `CHAIN_TIP_STALE`
- **Negative controls:** `halt` is ADMITTED on a live grant, with starts max "0", and on an open window.
- **Spec:**
  - PROFILE-agent-v1.md:104 applies the config hash to all three ops; :107 exempts halt from quota only.
  - SPEC-06:126, 147, 156, 159 and 162 put halt through the full fail-closed pipeline.
  - `max_wall_sec` is optional (profile-agent.schema.json:100).
  - No text requires terminating runs on grant or contract closure, despite SPEC-00:51 (SL-ARCH-003 "fast to halt").
- **Code:** `tools/seallink_verifier.py:20577` (config hash), :20697-20757 (Step 6), :3508 (tip age). No production line (1–24487) reads `session_slot`.
- **PoC:** `poc_D-01_halt_refused_after_closure.py`
- **Fix:**
  - Grant or contract closure or expiry MUST terminate the runs it started.
  - Add a halt-only fail-open path: keep signature, nonce and halt-cap checks; drop the closure, window, seal, config and freshness checks.

### D-02 — Class I — HIGH
- **Test:** a term quota with max 2 is exhausted; call 3 returns `QUOTA_EXCEEDED`. The local store is then rolled back to just after call #1; the witness is untouched.
- **Result:**
  - The rolled-back store returns `JOURNAL_FENCED`, and so does an in-place `append("recovery")`.
  - After the only normative exit (attended start-anew), the old call #2 returns `INVOKE_REPLAY`.
  - Fresh calls under the same grant are ADMITTED: 4 of max 2 on an empty new journal, 3 of 2 when the new journal is seeded with the restored balances.
- **Attacker:** a backup or storage operator who can roll back the store but not the witness (or an accidental restore), plus any grantee. The same reset also hits `seconds:*` watermarks, mempool-only closures, nonces and other watermarks.
- **Spec:**
  - SPEC-06:201 ("MUST guard against backup-restore").
  - :212 and :214(6) make a rolled-back store permanently fenced.
  - :215-218 list the only post-recovery invariants; none floors settled usage.
- **Code:** `tools/seallink_verifier.py:1516`, :1788, :2100-2127, :19733, :19985-20010.
- **PoC:** `poc_D-02_startanew_quota_double_spend.py`
- **Fix:**
  - Start-anew MUST either treat the quota accounts of pre-boundary grants as exhausted (`QUOTA_EXCEEDED`) or restore them from a witness-anchored balance root.
  - It MUST also re-arm closures from chain before admitting.

### D-03 — Class III — n/a
- **Test:** trace-01-shaped `executor_ref` grants and concrete-executor grants with a mempool revocation.
- **Result:**
  - Both return `SEAL_SPENT` with a durable closure that is still enforced after eviction.
  - Step 7c (mempool role rotation, vector d10-l1) leaves a durable role closure.
  - Foreign concrete executors and foreign `executor_ref` grants make zero writes.
- **Spec:** SPEC-06:157, :162, :203. Pinned by vectors `d26m-s7-grant-eref-spent-auth-fenced-refuse` and `…-preauth-*-0w`.
- **Code:** `tools/seallink_verifier.py:20629-20656` (an out-of-order read-only peek), `_grant_targets_this_executor` (:19177-19262).
- **Check:** `check_D-03_overlay_flush_executor_peek.py`
- **Editorial fix:** state that the 10d target binding is evaluated to decide the flush.

### D-04 — Class I — LOW
- **Test:** signed invocation X (long `exp`) is executed. The store is then rolled back to before X. A recovery with `fenced_at=0` and a real old block (749000) clears the fence immediately.
- **Result:** X is ADMITTED again, so it executes twice.
- **Controls:**
  - On the intact journal, X returns UNCERTAIN.
  - With an honest `fenced_at`, the journal stays `JOURNAL_FENCED`.
  - After a proper boundary, replaying X returns `INVOKE_REPLAY`.
- **Trust assumption:** the operator or tooling writes a stale `fenced_at`.
- **Spec:** SPEC-06:215 bounds `fenced_at` only by monotonicity and accepts any confirmed boundary block. :129 and invocation.schema.json:44 put no bound on `exp − iat`.
- **Code:** `tools/seallink_verifier.py:1623-1640`, :19577, :19733.
- **PoC:** `poc_D-04_recovery_fenced_at_unbounded.py`
- **Fix:** require `fenced_at ≥ clock_watermark − S` and a boundary near the tip, and bound invocation lifetime.

### D-05 — Class I — LOW
- **Test:** device A opens a session. Device B extends it and rotates the token to T_B. B's seal is then mempool-spent.
- **Result:** T_B is still ADMITTED, and A is locked out.
- **Controls:** spending A's seal, or a close from A, kills T_B. Exposure is bounded to 3600 s after the extend.
- **Spec:** SPEC-06:187, :189.
- **Code:** `tools/seallink_verifier.py:22005-22009`, :22633-22647.
- **PoC:** `poc_D-05_extender_token_survives_device_revocation.py`
- **Fix:** record and check every extender's seal, or allow token rotation only on an opener-signed extend.

### D-06 — Class III — n/a (informational)
- **Test:** R2 issues halt, checkpoint or start on R1's slot.
- **Result:** ADMITTED. The station target is the unit of authority, and there is no session registry.
- **Defences:** a `where.session_slot` predicate on the grant returns `INVOKE_CONSTRAINT_FAILED`; an unbound issuer returns `GRANT_TARGET_UNAUTHORIZED`.
- **Spec:** PROFILE-agent-v1.md:18, 49, 75, 104.
- **Code:** :19152-19165, :20149-20152.
- **Check:** `check_D-06_session-slot-crossgrant.py`
- **Fix:** clarify the spec only.

### D-07 — Class II — LOW
- **Test:** snapshot S of folder "Personal" is created under grant G1, and G1 is revoked. Page 1 is then requested under G2 (`folder eq "Invoices"`) with `snapshot_id=S`.
- **Result:**
  - The request is ADMITTED.
  - A host store built literally from PROFILE-mail §5 then leaks the revoked listing for 300 s.
  - `where.snapshot_id` cannot be constrained (`WIRE_CONSTRAINT`).
- **Why Class II:** the reference has no snapshot store. It refuses only if the host passes the snapshot's folder as `actual_message_meta` (:20153-20155), and nothing requires that.
- **Spec:** PROFILE-mail-v1.md:94-97, :86; SPEC-07:96.
- **PoC:** `poc_D-07_mail-list-snapshot-unbound.py`
- **Fix:** bind each snapshot to (grant_id, recipient, target, folder) and return `INVOKE_CONSTRAINT_FAILED` on mismatch.

### D-08 — Class III — n/a
- **Result:** `peer_ctx` is a pre-authenticated transport binding by design (SPEC-07:54).
- **Defences (all `FEDERATION_POLICY_DENIED`):** relays and untrusted peers; caps below `q.max`; Phase 2 without L2 approval, or via a relay hop.
- **Metering:** exactly +1 per admission, then `QUOTA_EXCEEDED`.
- **Code:** :24257-24422.
- **Check:** `check_D-08_federation_peer_ctx_transport_bound.py`
- **Hardening:** specify the proof obligation for the transport adapter.

### D-09 — Class I — HIGH
- **Algorithm:** the R8.5 DP memo key holds every parent capability's matched bit plus its pool signature. With n distinct parent caps, the number of states grows as Σ C(n,k) even with ≤ 8 classes. There is no node cap and no cache (SPEC-06:107).
- **Measured on NO-instances:**

| Parent caps | CPU time | Extra memory |
| --- | --- | --- |
| 12 | 1.1 s | — |
| 16 | 6.5 s | +144 MB |
| 18 | 19 s | +402 MB |
| 20 | 39 s | — |
| 64 | still running after 24 s | +600 MB |

- **End to end:** any Namecoin name owner can send a depth-2 request costing ~7 s of CPU at n=16. It needs no on-chain anchors (Step 9 runs before Step 10), makes zero writes, and can be replayed verbatim. A valid depth-1 grant with n=18 is admitted after 3.2 s of CPU on every use.
- **Code:** `tools/seallink_ref.py:3681-3726`. Callers in `seallink_verifier.py`: :20987, :19886, :20562, :21903, :22871, :22881.
- **PoC:** `poc_D-09_r85_dp_timing.py` (36 s)
- **Fix:** add a normative node or candidate-cap budget, pre-reject oversized `pool_max`, cache per `grant_id`, and run R8.5 after the anchor checks.

### D-10 — Class III — n/a
- **Test:** the full `release.yml:24-60` flow with real SSH-signed tags.
- **Result:** `repo_commit` is format-only (`verify_rc1_gate.py:1513`). A re-pointed tag, however, also needs the release key plus write access to `main`, and a mutable `main` is the documented trust root (CONFORMANCE:68). The sk alias is refused at :1484-1489 and :1565-1573.
- **Check:** `check_D-10_release_gate_trust_root_and_repo_commit.py`
- **Hardening:** bind `repo_commit` to the tag commit, and require signed changes to the signer files.

### D-11 — Class II — LOW
- **Test:** six hash-identical changes: a tools comment, an ADR, a drafts profile, GUIDE prose, `profiles/README.md`, and build_site logic.
- **Result:** the reference `verify_promoted_from` refuses all six (gate :113, :1276-1334); a check written literally from SPEC-00:121 admits all six.
- **Why Class II:** SPEC-00:121 contradicts CONFORMANCE.md:70, which is an SL-ARCH-010 defect (SPEC-00:113).
- **PoC:** `poc_D-11_release_freeze_rule_contradiction.py`
- **Fix:** make SPEC-00:121 point at the exact-path allowlist in CONFORMANCE §4.

### D-12 — Class III — n/a
- **Result:** activation with an empty predecessor list is ADMITTED by design (the source attests to it; published vectors use `[]`).
- **Defences:**
  - a swapped second fence → `SERVICE_MIGRATION_INVALID`
  - an old grant at the destination → `GRANT_EXECUTOR_MISMATCH`
  - a stale replica → `JOURNAL_FENCED`
- **Spec/code:** SPEC-07:37; :23433, :23640-23650.
- **Check:** `check_D-12_predecessor_list_source_attested.py`
- **Hardening:** have the holder sign a hash of the predecessor list.

### D-13 — Class I — LOW
- **Test:** a seal created 1010 blocks ago and spent at depth 1, with `operator_min_depth=6`. The cold adapter reports `absent_from_utxo` (no hint).
- **Result:** activation is ADMITTED.
- **Controls:** when the same spend is located, activation returns `SERVICE_MIGRATION_INVALID`; it passes with min_depth=1 and at depth 6.
- **Spec:** SPEC-07:40 applies the depth condition to seal creation, not to the spend.
- **Code:** :23455 vs :23467-23470; `nc_rpc_adapter.py:1075-1234`.
- **PoC:** `poc_D-13_absent_utxo_skips_spend_depth.py`
- **Fix:** require spend depth on every branch.

### D-14 — Class III — n/a (informational)
- (a) Refused halts decrement the cap, so 5 halts were admitted with a cap of 1. This is mandated (D26-FIX-16) and pinned by a vector.
- (b) A kill-only grant allows one executed halt per bucket, as specified.
- (c) A capability with a cost quota also fails `start`, so no run is left stranded.
- (d) Cap keys include kind and unit.
- **Code:** :19986-20010, :1885-1944.
- **Check:** `check_D-14_zero_debit_halt_cap.py`

### D-15 — Class III — n/a
- **Result:**
  - The cutoffs from recovery and boundary entries collapse into a single max (SPEC-06:215).
  - A spend in (H1, H2] returns `SEAL_SPENT`; a cleared recovery at H1 alone admits it.
  - A later boundary ratchets the cutoff forward, as specified.
  - A post-recovery reservation is still UNCERTAIN after replay; a pre-recovery one is burned.
- **Code:** :2100-2134, :3862, :19733.
- **Check:** `check_D-15_recovery_cutoff_semantics.py`
- **Editorial fix:** use one variable name, and define "pre-fencing".

### D-16 — Class III — n/a
- **Result:** after open, a mempool `link.grant` rotation makes the bearer use return `SESSION_INVALID` with a durable closure, even when `root_recent_height` is stripped.
- **Spec:** SPEC-03:44; SPEC-06:190.
- **Code:** :22344-22346, :4512-4600.
- **Check:** `check_D-16_bearer_role_rotation_continuity.py`

### D-17 — Class I — LOW
- **Test:** `close` without `quotas`, as the prose allows.
- **Result:** refused `WIRE_MEMBER`, so the token keeps working.
- **Control:** `close` with `quotas: []` is admitted.
- **Also:** session-state entries without `quotas` or `proof_path` replay cleanly, after which host behaviour diverges.
- **Spec:** SPEC-06:185(d) and :186 contradict invocation.schema.json:132 (SL-ARCH-010).
- **Code:** :21639-21645; branches :21864 and :22003 are unreachable.
- **PoC:** `poc_D-17_session_close_quotas_prose_vs_schema.py`
- **Fix:** require `quotas` only on open and extend.

### D-18 — Class II — LOW
- **Test:** a child act issued by a pinned but non-designated notary.
- **Result:** the reference returns `NOTARY_REQUIRED` (:21071 → :11448). A model written literally from SPEC-05:151 checks `parent.delegate.notary_name`, a field the schema forbids, and admits the act. No vector pins this case.
- **PoC:** `poc_D-18_notary_name_field_path.py`
- **Fix:** read `group.template.notary_name`, and add a two-notary vector.

### D-19 — Class II — LOW
- **Result:**
  - The reference copies the reservation's `bucket_id` into the settlement (:21506) and refuses a mismatched settlement (`WIRE_MEMBER` live at :1747, `JOURNAL_LOST` on replay).
  - A ledger written literally from the spec, which recomputes the bucket from `receipt.recorded_at`, admits 2 calls against max 1 (or bricks the bucket with wrapping uint64 arithmetic).
  - No published vector crosses a bucket boundary.
- **Spec:** SPEC-06:73, :77-80.
- **PoC:** `poc_D-19_settlement_bucket_derivation.py`
- **Fix:** specify that settlement lines inherit `bucket_id` and `grant_id` from the reservation.

### D-20 — Class I — MEDIUM
- **Test:** fault injection where the witness applies the advance but the response is lost.
- **Result:**
  - The mandated discard (SPEC-06:213) leaves the witness one entry ahead of an intact store.
  - That is a permanent `JOURNAL_FENCED`, which survives a restart.
  - The only exit is start-anew, after which an exhausted quota admits again (this chains into D-02).
- **Control:** a reliable witness keeps the journal intact.
- **Attacker:** an on-path network adversary or a benign timeout; no storage access is needed.
- **Code:** :1788, :1810, :1516.
- **PoC:** `poc_D-20_lost_cas_response_self_fence.py`
- **Fix:** on an indeterminate CAS, read back the witness and adopt the staged entry if it matches.

### D-21 — Class I — LOW
- **Result:** a relay that sees a signed `open` or `extend` can:
  - (A) front-run an `extend` with its own token, retiring the victim's token; the victim's extend then returns `INVOKE_REPLAY`
  - (B) front-run an `open` and take ownership of the session
  - (C) probe for in-use tokens: the response is `SESSION_INVALID` with zero writes and no nonce consumed, so the probe repeats indefinitely
- **Spec:** SPEC-06:186-187.
- **Code:** :21660-21662, :21969-21985, :22021-22026.
- **PoC:** `poc_D-21_unsigned_bearer_token_frontrun_and_oracle.py`
- **Fix:** sign `token_sha256` in the payload.

### D-22 — Class III — n/a
- **Result:** a non-applicable session quota is refused at open, and applicable ceilings are enforced.
- **Code:** :21928-21941, :22970-22986.
- **Check:** `check_D-22_session_quota_applicability.py`

### D-23 — Class I — LOW
- **Test:** migration M1 at source position 100 is admitted. The source journal then rolls over, and M2 arrives at position 10.
- **Result:** M2 is refused `SERVICE_MIGRATION_INVALID`.
- **Controls:** a fresh destination admits it, and so does position 101.
- **Spec:** SPEC-07:43 has no source `journal_id` in the watermark key.
- **Code:** :23376-23383.
- **PoC:** `poc_D-23_migration_watermark_no_lineage.py`
- **Fix:** key the watermark per source journal.

### D-24 — Class III — n/a (informational)
- **Result:** `prefix "/repo/src"` admits `/repo/src-secrets/...`, exactly as the registry `startswith` rule says.
- **Defences:** a trailing-`/` operand confines correctly, and the schema bans `..` and `//`.
- **Check:** `check_D-24_resource-path-prefix.py`

### D-25 — Class III — n/a (informational)
- **Result:** `suffix "corp.com"` admits `evilcorp.com`, as the registry specifies; operands `@corp.com` and `.bank.com` refuse it.
- **Check:** `check_D-25_suffix-label-boundary.py`

### X-08 — Class III — n/a
- **Result:** a real P-256 key registered as both `ecdsa` and `sk-ecdsa` is refused: gate :1559-1564 and :1574-1579, with point canonicalisation at :631-676. The sk/sk variant and an sk alias of a release key are refused as well.
- **Check:** `check_X-08_ssh_signer_alias_ecdsa_sk.py`

### X-09 — Class III — n/a
- **Result:**
  - Core-only host with a session-state entry in its journal → `JOURNAL_LOST`.
  - Core-only host with no session → no-op ADMIT.
  - Core-only host with an in-memory session → `ACTION_UNSUPPORTED` before the nonce is burned.
  - No case is applied halfway.
- **Code:** :6429-6462.
- **Check:** `check_X-09_session_terminate_core_only.py`

## New code-level findings

### D-NEW-1 — Class I — MEDIUM — Pending-completion tail injection
- **Attack:** an attacker who can write the local store (but not the witness) appends one forged `session-state(open)` entry with the correct `pos` and `prev_commitment`. Commitments are keyless hashes, so anyone can compute them.
- **Result:** on restart, `check_continuity` treats it as the pending entry and advances the witness, and the attacker's bearer token is ADMITTED on the victim's grant.
- **Controls:** tampering with an already-witnessed entry, or appending two entries, returns `JOURNAL_LOST`. One forged entry per restart is accepted, and this can be repeated.
- **Spec:** SPEC-06:203 says the check proves the entry came "from a prior authenticated operation"; also :214(4)(4), :219, :189.
- **Code:** :1499-1512, :1424-1446, :22612-22631.
- **PoC:** `poc_D-NEW-1_pending_completion_tail_injection.py`
- **Fix:** authenticate staged entries with a key held outside the storage domain, or use a two-phase witness prepare.

### D-NEW-2 — Class I — LOW
- **Result:** `session-terminate` for an unknown `session_id` is ADMITTED. It burns the nonce, writes nothing, and still returns `terminated_session_id`.
- **Code:** :6429-6448.
- **PoC:** `poc_D-NEW-2_session_terminate_noop_admit.py`
- **Fix:** refuse `SESSION_INVALID`, or return `closed=false`.

### D-NEW-3 — Code-level (reference ≠ spec) — LOW
- **Result:** the reference falls back from `station_slot_bindings[target]` to a bare slot key, and accepts a single dict as well as a list (:19158-19159). An explicit deny-all `[]` can therefore be overridden by a bare slot key (fail-open).
- **PoC:** `poc_D-NEW-3_station-binding-bare-slot.py`
- **Fix:** read the exact target key, require a list, and treat `[]` as deny.

---

| ID | Class | Severity | PoC file |
| --- | --- | --- | --- |
| D-01 | I | MEDIUM | `poc_D-01_halt_refused_after_closure.py` |
| D-02 | I | HIGH | `poc_D-02_startanew_quota_double_spend.py` |
| D-03 | III | n/a | `check_D-03_overlay_flush_executor_peek.py` |
| D-04 | I | LOW | `poc_D-04_recovery_fenced_at_unbounded.py` |
| D-05 | I | LOW | `poc_D-05_extender_token_survives_device_revocation.py` |
| D-06 | III | n/a | `check_D-06_session-slot-crossgrant.py` |
| D-07 | II | LOW | `poc_D-07_mail-list-snapshot-unbound.py` |
| D-08 | III | n/a | `check_D-08_federation_peer_ctx_transport_bound.py` |
| D-09 | I | HIGH | `poc_D-09_r85_dp_timing.py` |
| D-10 | III | n/a | `check_D-10_release_gate_trust_root_and_repo_commit.py` |
| D-11 | II | LOW | `poc_D-11_release_freeze_rule_contradiction.py` |
| D-12 | III | n/a | `check_D-12_predecessor_list_source_attested.py` |
| D-13 | I | LOW | `poc_D-13_absent_utxo_skips_spend_depth.py` |
| D-14 | III | n/a | `check_D-14_zero_debit_halt_cap.py` |
| D-15 | III | n/a | `check_D-15_recovery_cutoff_semantics.py` |
| D-16 | III | n/a | `check_D-16_bearer_role_rotation_continuity.py` |
| D-17 | I | LOW | `poc_D-17_session_close_quotas_prose_vs_schema.py` |
| D-18 | II | LOW | `poc_D-18_notary_name_field_path.py` |
| D-19 | II | LOW | `poc_D-19_settlement_bucket_derivation.py` |
| D-20 | I | MEDIUM | `poc_D-20_lost_cas_response_self_fence.py` |
| D-21 | I | LOW | `poc_D-21_unsigned_bearer_token_frontrun_and_oracle.py` |
| D-22 | III | n/a | `check_D-22_session_quota_applicability.py` |
| D-23 | I | LOW | `poc_D-23_migration_watermark_no_lineage.py` |
| D-24 | III | n/a | `check_D-24_resource-path-prefix.py` |
| D-25 | III | n/a | `check_D-25_suffix-label-boundary.py` |
| X-08 | III | n/a | `check_X-08_ssh_signer_alias_ecdsa_sk.py` |
| X-09 | III | n/a | `check_X-09_session_terminate_core_only.py` |
| D-NEW-1 | I | MEDIUM | `poc_D-NEW-1_pending_completion_tail_injection.py` |
| D-NEW-2 | I | LOW | `poc_D-NEW-2_session_terminate_noop_admit.py` |
| D-NEW-3 | code-level | LOW | `poc_D-NEW-3_station-binding-bare-slot.py` |
