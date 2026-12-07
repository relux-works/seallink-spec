# ADR-033: Two-Phase Federated Screening (Contour A 1-Hop PII) and Live-Rechecked `bearer-sessions`

- **Status:** `Accepted (v1.0)` *(Optional modules `federated-screening` and `bearer-sessions`)*
- **Chapter:** E. Grants, Delegation, Quotas, Journal & Services (`SPEC-06` / `SPEC-07`)
- **History:** `draft.7`–`draft.8` (Decision 2A) -> `draft.16` (`contract_id` in federation, `not_after_unix`) -> `draft.17` (`D17-B12` full `own`/`row` quota debit on `session-use`, Step 8 contract validation in federation) -> `draft.19` (`D19-DEC-6` mandatory local `policy.trust_root_pin` + `seallink-pii-disclosure/1` `fields_sha256`; `D19-DEC-8B` restart-idempotent `session-open`/`extend`/`close` with `request_id`/`nonce`/`opener_auth_seal`) -> `draft.20` (`D20-FIX-17` `session-open(op="extend")` live check & immutability of `opener_auth_seal` + `framework_contract` `config_sha256`/`machine_clause_indices` enforcement; `D20-FIX-14` unconditional `require_runtime_config`, pre-auth journal/CAS guard, separate `issuer_origin_bundle`/`recipient_origin_bundle`, & mandatory verifier-local `disclosure_fields`/`peer_id` in `federated-screening`) -> `draft.21` (`D21-FIX-24` federated-screening & bearer-session hardening; `D21-FIX-32` / `L-18` `DOCS-03g` `route_hops` field name & `D20-FIX-14`/`D21-FIX-24` citation sync) -> `draft.22` (`D22-FIX-08`/`D22-FIX-12` non-exclusive `presented_manifests` cascade, conditional `member_entry_seal` / `config_sha256` scope, rotated-token retirement, raw-payload binding, & Phase-2 `local_executor_name`)
- **Normative Anchors:** [`SPEC-06 §5`](../spec/SPEC-06-grants-and-delegation.md), [`SPEC-07 §3`](../spec/SPEC-07-services-and-portability.md), `SL-GRNT-013`, `SL-SERV-004`
- **Related ADRs:** [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Two high-frequency operational patterns — (1) short-lived bearer tokens for non-signing clients (`bearer-sessions`) and (2) cross-provider screening before disclosing personally identifiable information (`federated-screening`) — are frequent sources of authorization bypasses when implemented as lightweight shortcuts around the main admission pipeline.

## Decision Drivers

- Never allow a bearer session to outlive its backing grant, ignore a spent seal/contract/revoked provider, or bypass `own`/`row` quotas via an empty `session.quotas: []` (`D17-B12`).
- Never allow federated screening to disclose PII through transitive relays, unverified `executor_ref`, or terminated contracts (`H-08` / `D17-H20`).

## Considered Alternatives (and Why Rejected)

- **Stateless JWT bearer sessions verified only at `open`:** Fails to halt when the owner spends the grant seal or contract seal mid-session, violating `SL-ARCH-003`.
- **Debiting ONLY `session.quotas` on `session-use` (`SPEC-06 §5:181` prose bug `D17-B12`):** Passing `session.quotas: []` completely bypassed all `own` and `row` backing-grant quotas!
- **Multi-hop PII forwarding or skipping contract verification in `verify_federation_disclosure`:** Exposed PII to intermediate screening hubs and permitted disclosure after a contract's seal was spent (`S12:H-09`).

## Decision

1. **`bearer-sessions` (`SPEC-06 §5`, `D19-DEC-8B`, `D20-FIX-17`, `D21-FIX-24`, `D22-FIX-08`, `D23-FIX-07c`):** `seallink-session-open/1` (`open`/`extend`/`close`, `exp <= decision_now + 3600` [with `op = "close"` exempt from the `+3600` ceiling], `exp <= grant.not_after_unix`, 64-lowercase-hex CSPRNG token stored hashed as `SHA256(UTF8(token))` with closed/superseded/active cross-session token reuse forbidden) runs the full `§4` backing-grant check on `open` and persists `request_id`, `nonce`, and (for `recipient.mode == "name"` backing grants) an immutable `opener_auth_seal` inside `JournalEntry(kind="session-state")` so network/crash retries are safely restart-idempotent without replay. On `op = "extend"`, the verifier MUST re-check that any persisted `opener_auth_seal` remains unspent on-chain (returning operational `SESSION_INVALID` while durably persisting a `SEAL_SPENT` closure if spent/closed), MUST preserve it immutably (never overwriting a revoked opener seal), keeps `member_class` sessions without `member_entry_seal` bounded to `<= 1 h`, allows idempotent non-rotating `extend` re-presenting the same session's active token, and supports optional `bearer_token` rotation while permanently rejecting superseded rotated `token_sha256`s. Every `use` MUST re-verify live root issuer/`0x0b`, backing leaf + depth-2 parent grant, seals, `stop` coin, `executor_ref` provider binding via the non-exclusive manifest cascade (`presented_manifests = None` defaults to `{}` and falls back to `chain.manifests`/cache; explicit inline keys fail closed), `contract`/`framework_contract` (including `config_sha256` and `machine_clause_indices`), host raw payload digests (`raw_body_hex`/`raw_brief_hex`/`raw_input_hex`), `where`, `required_quotas`, and `not_after_unix`, and MUST debit **every** quota of the matched capability on `own`/`row` (plus mirrored `session.quotas`).
2. **`federated-screening` (`SPEC-07 §3`, `D19-DEC-6`, `D20-FIX-14`, `D21-FIX-24`, `D22-FIX-12`):** Requires mandatory `ChainView` & `FencedJournal` (authenticating requests before request-triggered journal writes and CAS advances), concrete `executor` (no `executor_ref`), unconditional enforcement of `policy.runtime_config_sha256 == contract.config_sha256` whenever the contract declares `config_sha256`, separate `issuer_origin_bundle` and `recipient_origin_bundle`, grant window/recency, Profile W, full Step-8 `contract_id`/`machine_clause_indices`/`config_sha256` & live seal checks in **both** phases. Phase 1 enforces `external_mutation == false` and `all()` quotas; Phase 2 (`pii_disclosure`) requires an L2 `approve-pii-disclosure` owner command (verified holder manifest + `sets.devices` + **mandatory local `policy.trust_root_pin`** and **mandatory local `policy.local_executor_name`** — never attacker-supplied), verifier-local `disclosure_fields` and `peer_id` matching typed `seallink-pii-disclosure/1`'s `fields_sha256`, and strictly one direct hop (`len(route_hops) == 1`, `route_hops[0].actor == grant.recipient.name`).

## Consequences and Trade-offs

- **Benefits:** Instant seal-spend termination of active sessions, zero quota bypass via empty `session.quotas`, and strict direct-hop L2-gated PII protection.
- **Costs / Accepted Limits:** Bearer sessions save client-side signing overhead and request size, not local full-node checks on the executor.

## Reconsideration / Evolution Path (`v2` / SLIP)

Evolves within the respective optional modules via SLIP.
