# Spec gaps — Artifact Gatekeeper tickets (`artifact_ticket`; PROFILE-artifact-v1 §2, module `artifact-notarization`)

Work stream: `src/artifact.rs`, `src/runners/artifact_r.rs` (also `historical_rereg`). Status:
`artifact_ticket` 42/42 security + 2/2 matrix, `log_fraud` `post_fraud_ticket` 1/1, `historical_rereg` 1/1.
PROFILE-artifact §2 is unusually explicit; the entries below are the residue.

- **AT-01 (MEDIUM) — Mapping of core refusals onto the two Gatekeeper codes.**
  Where: PROFILE-artifact-v1 §2 items 3–4 name the propagated codes (`LOG_COMPROMISED`,
  `CRED_ISSUER_CLOSED`, `CHAIN_MISMATCH`) and the denial cases (`LOG_ENTRY_REVOKED` -> `ARTIFACT_POLICY_DENIED`)
  but not what every other core refusal of `verify_release` / `verify_notary_act` / the `0x14` walk becomes.
  Chosen: journal faults, observation failures, `NAME_HISTORY_UNAVAILABLE` and `ORIGIN_STATUS_INCOMPLETE` keep
  their own code; `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT`, `CRED_WINDOW_CLOSED` ->
  `ARTIFACT_POLICY_DENIED`; everything else -> `TICKET_PROOF_INVALID`.
  Patch: a cause -> code table in §2.
- **AT-02 (LOW) — Origin bundles for notary / release-issuer lineages.**
  Where: RUNNERS.md §4.5 (`artifact_ticket` optional `origin_bundles_by_oid`); no rule says which bundle
  covers which notary when a `0x13` is pending on its lineage. Chosen: the bundle whose active or candidate
  binding names that notary / issuer. Patch: key the map by notary `(name, registration)` or require
  `link.origin`.
- **AT-03 (LOW) — `historical_rereg` runner has no result contract.**
  Where: RUNNERS.md §4.4 lists four simultaneous facts and twelve inputs, no entry point.
  Chosen: the case admits iff all four facts hold (see G-050 / G-051 for the two name-resolution rules the
  case forces). Patch: specify the four calls and their inputs.
