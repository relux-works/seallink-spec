# Grants / journal / sessions / services domain — findings (recorded by the lead)

The domain sub-agent could not write this file itself (harness restriction on `.md` files for sub-agents); this is
its final report, transcribed by the lead auditor, who re-ran all 9 PoCs on 2026-12-02 (all exit 0 + `CONFIRMED`).
Detailed citations, scenarios and evidence are in each PoC's docstring. All PoCs: run from repo root as
`python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_<name>.py` (each ~1 s).

## Confirmed findings (agent's proposed severity)

- **G-1 HIGH — `single_use` (or any nonce-protected) invocation executes twice after the spec's own attended recovery.**
  `exp − iat` is unbounded (bare `Uint53`, `schemas/invocation.schema.json:43-44`; SPEC-06:60 only `iat <= now < exp`).
  SPEC-06:209 "Attended recovery (start anew)" waits only `fenced_at + 7200s`; its only fixture (`d8-g7-11…`) puts
  `recovery` at pos 1 of a fresh journal (nonces, `SINGLE_USE_CONSUMED` closures, receipts gone). Reference executes a
  30-day invocation (same `0x11` `use_txid`) on J1, replays from cache there, then on the recovered J2 admits it again
  (new `reservation{single_use:true}` + second settlement); quota balances reset. Contradicts SPEC-06:83 "MUST NOT … allow a
  second execution". Fix: normative invocation TTL (checked at Step 2a) and recovery wait ≥ TTL + S (decide pre-freeze), or
  after recovery refuse anything with `iat` before the boundary block and treat any `single_use` grant whose `0x11` confirmed
  before `fenced_at` as consumed. PoC `poc_recovery_replay_double_exec.py`.
- **G-2 MEDIUM — journal commitments not reproducible from normative text alone** (the `c(0)`/`c(n)` formula itself is
  clean). (a) trace-01's first published write is pos 4; pos 1–3 are unpublished `manifest-head` entries whose
  `anchoring_txid` is never defined (only used at SPEC-03:147-150); the natural reading gives a different `c_before`.
  (b) SPEC-03:147 skips a write only when `(seq, manifest_sha256, anchoring_txid)` is unchanged; the reference ignores
  `anchoring_txid` (`seallink_verifier.py:3454-3460`), so a renewal re-anchoring the same `m` pin appends 1 entry (spec) vs 0
  (reference). (c) SPEC-06:179 persists the session nonce "under scope = "session-open""; the reference embeds it in
  `session-state` and never writes that scope; no session vector pins journal bytes.
  PoCs `poc_journal_anchoring_txid.py`, `poc_session_nonce_persistence.py`.
- **G-3 MEDIUM — `revocation.construction = "L"` is wire-valid but undefined** (`grant.schema.json:177,188`, SPEC-06:45);
  reference always refuses `CHAIN_TX_CONSTRUCTION` (`seallink_verifier.py:12845`); no vectors. PoC `poc_construction_L_undefined.py`.
- **G-4 MEDIUM — refusal precedence: spec vs reference differ on two-defect inputs** (SL-ARCH-010; CONFORMANCE §2.1):
  (a) wrong network + expired window / wrong executor → reference `CHAIN_MISMATCH`, spec `INVOKE_TIME_INVALID` /
  `GRANT_EXECUTOR_MISMATCH` (SPEC-06:131-134, RUNNERS:119); (b) `proof_path = [child, absent]` → `WIRE_MEMBER` vs
  `GRANT_NOT_DELEGABLE` "before proof_path lookup" (SPEC-06:134); (c) session open replayed nonce + expired window →
  `SESSION_INVALID` vs `INVOKE_REPLAY` (SPEC-06:179); (d) migration activate wrong local pin + stale tip / lost witness →
  `CHAIN_TIP_STALE`/`JOURNAL_LOST` vs `GRANT_EXECUTOR_MISMATCH` "FIRST" (SPEC-07:39, RUNNERS:123). No vector covers these.
  PoC `poc_admission_order.py`.
- **G-5 MEDIUM — depth-1 R8.5 for a delegating root used directly is defined only by a vector; `root_cap` undefined.**
  Vector `d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse` expects `GRANT_CHILD_WIDER` citing undeclared
  `SL-AUTH-006`; prose (Step 9 depth-2 only, SPEC-06:157; ceiling `max(0, root_cap − pool_max)`, SPEC-06:69) yields
  `QUOTA_EXCEEDED`. `root_cap(q)` is never defined; reference uses MAX for R8.5 (`seallink_ref.py:2960`) but each
  capability's own max for the direct ceiling (`seallink_verifier.py:11222`). PoC `poc_r85_direct_root_and_root_cap.py`.
- **G-6 MEDIUM — bearer session outlives revocation of a named recipient's auth key.** Per-use recheck list
  (SPEC-06:183-188) has no recipient check; `session-state` schema has no field for one. After the `sets.auth` entry seal is
  spent, signed invocations/extend refuse `SEAL_SPENT`, but bearer uses keep being admitted and debiting quota until `exp`
  (≤ 3600 s). Not disclosed by SPEC-06:189; contradicts SL-ARCH-003. PoC `poc_session_survives_auth_seal_spend.py`.
- **G-7 LOW — mail/read `max_bytes`: profile/schema/vector disagree** (PROFILE-mail:85 vs schema; vector
  `d17-mut-where-maxbytes-arg-lt-actual-refuse` cites undeclared `SL-AUTH-004`). PoC `poc_mailread_maxbytes_vector_only.py`.
- **G-8 LOW (cross-domain) — `speclint`'s vector rule-ID gate checks nothing**: matches only back-ticked IDs
  (`speclint.py:69`, used at 1741-1752); 11 undeclared IDs (`SL-AUTH-*`, `SL-CRED-*`, `SL-LOG-002`) across 48 cases pass.
  PoC `poc_speclint_vector_rule_gate_noop.py`.
- Minor (no PoC): RUNNERS.md:1,3 still `v1.0.0-draft.17`; RUNNERS:251 asserts an `expected_journal_commitment` field
  trace-01 lacks; `executor_ref` + quotas/single_use/delegate is a schema `WIRE_MEMBER`, so `GRANT_EXECUTOR_REF_FORBIDDEN`
  (SPEC-06:31/164) is unreachable for those; `predecessor_grant_seals` has no `minItems` (`manifest.schema.json:652`) and is
  not covered by holder assent, so activation proof (a) can be vacuous; ADR-031:17 claims `source_journal_commitment`
  becomes verifiable but no journal entries are transferred; ADR-031:39 "epoch rollover" loses state like G-1.

## Verified clean
- Journal `c(0)`/`c(n)`: prose, RUNNERS and reference agree; recomputed with independent stdlib JCS + tagged hash against
  wire vectors, trace-03, trace-04, trace-01 (from pos 4).
- Constraint narrowing: brute force over 123 predicates × 2040 narrowing pairs found 0 holes; registry rules match reference.
- R8.5/R8.6: overflow handling, pairwise coin disjointness, children carrying every template quota; row-account ceiling ≤ R8.5 allocation.
- Single-use: state table matches reference incl. non-closing foreign `0x11`; reorg after execution cannot re-execute while the journal is intact.
- Two-phase admission & fencing: `uncertain` retained; identical receipts idempotent, conflicting refuse; 3-pass reconciliation; restart replay restores nonces/reservations/receipts/quotas; CAS write order sound.
- Bearer sessions: backing grant rechecked per use; own/row/session debits correct.
- Migration: label binding, destination pin, `migration_id` uniqueness, accept-statement signer; non-cooperative exit works.
- OQ-003 (open CAS witness protocol) leaves nothing needed for cross-implementation interop unspecified.

## Dropped leads
- Two executors racing a single-use grant (single_use forces a concrete executor); attacker stranding a reservation
  (only an executor crash can); session outliving backing-grant revocation (seal rechecked per use); migration replay to a
  different label/service/destination (bound); widening through multi-capability children (shared row account);
  `actual_message_meta.size_bytes` str vs int (harness typing only); `seconds:` bucket clock (no boundary-crossing vector).
