# SPEC-GAPS — SPEC-07 optional-module runners (`federation`, `migration`)

Clean-room findings from implementing `verify_federation_disclosure` (module `federated-screening`) and
`verify_migration` (module `service-migration`) against `v1.0.0-draft.16`.

---

## G-MIG-ACCEPT-SIGNER — `migration-accept` signer contradicts SPEC-03 (HIGH)

- **Citations:** SPEC-03 §3.1 statement_kind matrix (`"migration-accept"`: **`link.grant` (`bip340` `SignatureSet`) ONLY**);
  SPEC-07 §2.2 step 4(d) ("Verified `dest_executor`-signed `seallink-statement/1` (`statement_kind = "migration-accept"`)");
  SPEC-01 §4.2 item 4 (one authoritative expected policy).
- **Exposing vectors:** every migration case carrying `dest_accept_stmt` (20 cases) signs it with the destination's confirmed
  manifest `service.receipt_key`, e.g. `d10-h14-migration-spent-predecessor-seal-and-fence-admit`, `d7-obj-migration-4step-cutover-admit`
  (destination has no `link.grant` at all), `d8-2a-migration-activate-full-proofs-admit` (destination HAS a different `link.grant`).
- **Problem:** an implementation following SPEC-03 refuses every honest cut-over; one following the vectors verifies a key class the
  normative matrix forbids. Security-relevant: it decides whether a compromised hot service key (vs the actor's grant role) can
  accept a holder's migration.
- **Chosen:** `migration-accept` and `migration-fence` are both verified against the issuer's confirmed manifest `service.receipt_key`
  (`internal/identity/statement.go`).
- **Patch:** change the SPEC-03 §3.1 row to "Destination `service.receipt_key` (`bip340` `SignatureSet`) ONLY — NEVER device key" and say
  so in SPEC-07 §2.2(d); or re-sign the vectors with `link.grant`.

## G-FED-CONTRACT — federation "full contract verification" is not SPEC-06 Step 8 (MEDIUM)

- **Citations:** SPEC-07 §3 ("full `contract_id` / `framework_id` verification ... matching `SPEC-06 §4` Step 8 ... ->
  `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`"); SPEC-06 §4 Step 8
  (includes party assents `CONTRACT_ASSENT_INVALID`).
- **Exposing vectors:** `d16-mut-federation-missing-contract-refuse` and `d16-mut-federation-missing-framework-contract-refuse` (omitted
  contract / framework -> `FEDERATION_POLICY_DENIED`, not `CONTRACT_NOT_PRESENTED`); `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse`
  (`now == contract.window.not_after_unix` -> `FEDERATION_POLICY_DENIED`, not `GRANT_WINDOW_CLOSED`); `d16-mut-federation-local-executor-mismatch-refuse`,
  `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (contracts presented with NO party assents and no clause disclosures must pass Step 8).
- **Chosen:** a federation-specific Step 8 run at the Step 8 position of the backing admission: presence (`FEDERATION_POLICY_DENIED`),
  wire + chain pin, `CONTRACT_ID_MISMATCH`, framework presence (`FEDERATION_POLICY_DENIED`) / ID / depth, persisted closures and live
  contract/framework seals (`SEAL_SPENT` with closure / `SEAL_UNAVAILABLE`), height + calendar window (`FEDERATION_POLICY_DENIED`), machine
  clauses only when `peer_ctx.disclosed_clauses` is presented. Party assents are not required.
- **Patch (SPEC-07 §3):** enumerate the federation contract checks and codes exactly (as above), or add assents to the vectors and use the
  SPEC-06 codes.

## G-FED-RECENCY-CODE — `recent_block == anchor height` code differs between entry points (MEDIUM)

- **Citations:** SPEC-02 §5 item 4 (`R < A <= R + K` else `CHAIN_RECENCY_INVALID`); SPEC-06 §4 Step 10c.
- **Exposing vectors:** `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (`A == R` -> `CHAIN_FRAME_INVALID`) vs invocation
  `bnd-grant-recency-a-eq-r-refuse` (`A == R` -> `CHAIN_RECENCY_INVALID`) and `d12-mut-fed-missing-recent-block-recency-invalid` (unknown `R` ->
  `CHAIN_RECENCY_INVALID`).
- **Chosen:** federation only: when the shared admission reports `CHAIN_RECENCY_INVALID` with a known `R` and confirmed `A <= R`, report
  `CHAIN_FRAME_INVALID`.
- **Patch:** one code for `A <= R` across all live re-checks (spec text says `CHAIN_RECENCY_INVALID`); fix the federation vector.

## G-MIG-CODES — activation proof failure codes and proof order (MEDIUM)

- **Citations:** SPEC-07 §2.2 step 4 ("fail closed (`SERVICE_PROVIDER_UNBOUND` if holder's manifest does not pin `dest_executor`,
  `SERVICE_MIGRATION_INVALID` otherwise) unless ALL four ... proofs pass").
- **Exposing vectors:** `d7-6b-migration-origin-holder-missing-bundle-refuse` (`ORIGIN_UNVERIFIED`), `d10-l1-migration-unrelated-origin-bundle-refuse`
  (`ORIGIN_BINDING_INVALID`), `d8-mk-2a-migration-holder-manifest-rollback` (`MANIFEST_ROLLBACK`) contradict "`SERVICE_MIGRATION_INVALID` otherwise";
  `d7-6b-migration-holder-manifest-unbound-dest-refuse` (no `dest_accept_stmt`, expects `SERVICE_PROVIDER_UNBOUND`) and
  `d7-6b-migration-origin-holder-missing-bundle-refuse` (no `dest_accept_stmt`) fix proof (c)/(b) before (d).
- **Chosen:** pre-activation pipeline (module -> mode -> `local_executor_pin` -> chain -> migration wire -> observation / `CHAIN_MISMATCH` -> journal
  continuity -> closed `MigrationExportBundle` -> source name/manifest/`receipt_key` (`WIRE_SIGNATURE` on signer mismatch) -> inventory allowlist /
  binding / `inventory_sha256` / journal coordinates); then (a) fence + confirmed predecessor spends, (b) holder assent + origin binding, (c)
  provider pin, (d) `migration-accept` + `migration_id` uniqueness. Proof failures are `SERVICE_MIGRATION_INVALID` except
  `SERVICE_PROVIDER_UNBOUND`, origin-gate codes, and holder name / manifest resolution codes (incl. `MANIFEST_ROLLBACK`), which propagate.
- **Patch:** state the propagation exceptions and the (a)->(b)->(c)->(d) order in SPEC-07 §2.2 step 4.

## G-UNRELATED-ORIGIN-BUNDLE — presented bundle for a non-origin subject (LOW)

- **Citations:** SPEC-07 §2.2(b) ("if `holder` is origin-certified, `origin_bundle` MUST verify ..."); SPEC-07 §3 (ward status); SPEC-04 §1 item 1.
- **Exposing vectors:** `d10-l1-federation-unrelated-origin-bundle-refuse`, `d10-l1-migration-unrelated-origin-bundle-refuse` (non-origin
  issuer / holder + an unrelated bundle -> `ORIGIN_BINDING_INVALID`).
- **Chosen:** any presented `origin_bundle` is verified and its active binding must equal the subject's `(name, registration)`
  (`ORIGIN_BINDING_INVALID`), even when the subject's name history carries no origin.
- **Patch:** "A presented `origin_bundle` MUST verify and its `effective_binding` MUST equal the subject `NamePin` (`ORIGIN_BINDING_INVALID`)
  whether or not the subject is origin-certified."

## G-FED-ORDER — federation refusal precedence (LOW)

- **Citations:** SPEC-07 §3 (lists requirements, no order); CONFORMANCE.md §1.1 table.
- **Exposing vectors:** `d8-mk-2a-federation-wrong-network` (no journal -> `CHAIN_MISMATCH`, so chain pin precedes the mandatory-journal
  `FEDERATION_POLICY_DENIED` of `d10-m15-federation-missing-journal-refuse`); `d12-h5-federation-single-use-grant-refuse`,
  `d10-l1-federation-screening-window-only-refuse` (revocation-mode refusal precedes the issuance anchor); `d15-federation-grant-not-after-unix-refuse`
  (untrusted peer, expects `GRANT_WINDOW_CLOSED`) and `d14-h08-federation-missing-issuance-txid-refuse` (no quotas, expects `CHAIN_FRAME_INVALID`):
  the full backing admission precedes peer-trust / quota checks; `d10-l1-federation-ward-pii-deferred-refuse` (no `issuance_txid`, expects
  `WARD_AUTONOMOUS_FORBIDDEN`): the ward PII refusal precedes the chain admission.
- **Chosen:** module gate -> chain present -> grant wire -> observation / grant chain pin -> journal + policy + peer_ctx present -> phase ->
  concrete `executor` -> `revocation.mode == "seal"` & not `single_use` -> (pii) `guardian_context` -> `WARD_AUTONOMOUS_FORBIDDEN` -> presented-bundle
  binding -> SPEC-06 §4 backing admission (federation Step 8) -> phase gate. Phase 1: `peer_id` in `trusted_peers`, `peer_id == recipient.name`
  for named recipients, `peer_tier >= peer_min_tier`, every capability carries quotas. Phase 2: named recipient, `peer_policies.<recipient>.allow_pii`,
  single direct hop to the recipient (no `screening_agent`/`hub`/`relay`), `fields_sha256`, L2 `approve-pii-disclosure`, exact argument
  match, approval `owner == grant.issuer.name` (unspecified; `FEDERATION_POLICY_DENIED`), then `verify_owner_command` (target executor = grant
  executor, durable `owner-command` nonce).
- **Patch:** add this order to SPEC-07 §3 and document the `policy` / `peer_ctx` keys (`trusted_peers`, `peer_min_tier`, `peer_policies`,
  `local_executor`, `expected_target_executor`, `require_contour_a`, `phase`, `peer_id`, `peer_tier`, `issuance_txid`, `batch_proof`, `route_hops`,
  `fields_sha256`, `approval_command`, `device_proof`, `manifests`, `contract`, `framework_contract`, `origin_bundle`) in RUNNERS.md §4.6.

## G-MIG-MODE — `mode` domain mismatch between RUNNERS and SPEC-07 (LOW)

- **Citations:** RUNNERS.md §2 ("Migration verification mode | `mode` | `"activate"` (`"fence"` | `"activate"`)"); SPEC-07 §2.2 (`stage` | `activate`).
- **Exposing vectors:** `d8-2a-migration-stage-zero-writes-admit` (`stage`), `d8-mk-2a-migration-unknown-mode-refuse` (`bogus` -> `SERVICE_MIGRATION_INVALID`).
- **Chosen:** `{stage, activate}`, default `activate`; anything else `SERVICE_MIGRATION_INVALID`.
- **Patch:** RUNNERS.md §2: `"stage"` | `"activate"`.
