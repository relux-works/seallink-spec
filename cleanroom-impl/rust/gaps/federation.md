# Spec gaps — Federated Screening & PII Disclosure (`federation`; SPEC-07 §3, module `federated-screening`)

Work stream: `src/federation.rs`, `src/runners/federation_r.rs`, `tests/federation_mutations.rs`. Status:
`federation` 53/53 security + 1/1 matrix, plus the `federation` steps of `multi_step_journal`
`d10-l1-federation-pii-nonce-replay-refuse`. Entry format as in `gaps/sessions.md`.

- **FD-01 (HIGH) — `peer_ctx` and `policy` have no schema.**
  Where: RUNNERS.md §4.6 `federation` (names only); SPEC-07 §3 prose. Vectors: every `federation` case.
  Observed `peer_ctx`: `phase` (`screening` | `pii_disclosure`; also `unknown_phase` / `unknown`),
  `peer_id`, `peer_tier`, `issuance_txid`, `origin_bundle`, `contract`, `framework_contract`,
  `approval_command`, `device_proof`, `fields_sha256`, `manifests`, `route_hops[] {actor, role}`.
  Observed `policy`: `trusted_peers`, `allowed_peers`, `require_contour_a`, `pii_contour`, `federation_id`,
  `peer_min_tier`, `peer_policies`, `max_screening_cap`, `local_executor`. The meaning of `peer_tier`,
  `peer_min_tier`, `peer_policies`, `max_screening_cap`, `federation_id` is not stated anywhere.
  Chosen: tiers / per-peer policies only narrow admission (`FEDERATION_POLICY_DENIED`); `local_executor` is the
  vault pin (`GRANT_EXECUTOR_MISMATCH`). Patch: closed `FederationPeerContext` / `FederationPolicy` schemas.
- **FD-02 (LOW) — Code for deferred ward PII disclosure.**
  Where: SPEC-07 §3 Phase 2 ("defined for autonomous holders only; ... deferred"). Vector:
  `d10-l1-federation-ward-pii-deferred-refuse` (`WARD_AUTONOMOUS_FORBIDDEN`). Patch: name the code.
- **FD-03 (HIGH) — Contract-binding failures: spec codes vs vector codes.**
  Where: SPEC-07 §3 ("full `contract_id` / `framework_id` verification ... -> `CONTRACT_NOT_PRESENTED` /
  `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`").
  Vectors: `d16-mut-federation-missing-contract-refuse`, `d16-mut-federation-missing-framework-contract-refuse`,
  `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` — all `FEDERATION_POLICY_DENIED`.
  Chosen (vectors): every non-seal failure of the bound contract / framework -> `FEDERATION_POLICY_DENIED`;
  seal states keep `SEAL_SPENT` / `SEAL_UNAVAILABLE`. Patch: either change SPEC-07 §3 to "...refuses
  `FEDERATION_POLICY_DENIED`" or fix the three vectors.
- **FD-04 (HIGH) — Recency boundary `A == R`: two suites, two codes.**
  Where: SPEC-02 §4 item 4 (`R < A <= R + K`, else `CHAIN_RECENCY_INVALID`). Vectors:
  `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (`CHAIN_FRAME_INVALID`; its note cites a private
  reference function `_verify_issuance_anchor_live`) versus invocation `bnd-grant-recency-a-eq-r-refuse`
  (`CHAIN_RECENCY_INVALID`) and federation `d12-mut-fed-missing-recent-block-recency-invalid`
  (`CHAIN_RECENCY_INVALID` for an unknown `recent_block`).
  Chosen: in federation, an unknown `recent_block` is `CHAIN_RECENCY_INVALID`, an anchor outside `(R, R + K]`
  is `CHAIN_FRAME_INVALID`. Patch: one code for the same condition everywhere (SPEC-02 says
  `CHAIN_RECENCY_INVALID`); fix the federation vector and drop implementation names from vector notes.
- **FD-05 (LOW) — Unknown `phase`.**
  Vectors: the `unknown_phase` / `unknown` cases. Chosen: `FEDERATION_POLICY_DENIED`. Patch: enumerate phases.
