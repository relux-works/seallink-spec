# ADR-032: Four-Proof Exclusive Service Migration (`stage` vs. `activate`) and Unified `service.receipt_key` Signer Parity

- **Status:** `Accepted (v1.0)` *(Optional module `service-migration`)*
- **Chapter:** E. Grants, Delegation, Quotas, Journal & Services (`SPEC-06` / `SPEC-07`)
- **History:** `draft.7`–`draft.8` (Decision 2A `stage`/`activate`) -> `draft.14` (`D14-B05` `migration-fence`) -> `draft.17` (`D17-H22` `migration-accept` unified on `service.receipt_key`) -> `draft.18` (`D18-DEC-6` mandatory `label` binding in `seallink-migration/1` + `MigrationInventory`; explicit cooperative cut-over & protocol-agnostic inventory scope) -> `draft.20` (`D20-FIX-33` per-`(service_type, label)` `source_journal_pos` anti-replay in `migration-applied` & exact inner refusal propagation for `MANIFEST_ROLLBACK`/`JOURNAL_*`/`CRED_ISSUER_CLOSED`) -> `draft.21` (`D21-FIX-23` 4-tuple watermark) -> `draft.24`–`draft.25` (`D24-FIX-12` / `D25-FIX-08` 6-tuple `(holder_name, holder_registration, service_type, label, source_name, source_registration)` watermark alignment)
- **Normative Anchors:** [`SPEC-07 §2`](../spec/SPEC-07-services-and-portability.md), [`SPEC-03 §3.1`](../spec/SPEC-03-identity-and-custody.md), `SL-SERV-002`, `SL-SERV-003`
- **Related ADRs:** [ADR-022](ADR-022-statement-model-foreign-devices-and-salted-profiles.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Sovereign users must be able to replace a hosting provider (e.g., moving mail or agent execution from Provider A to Provider B) without split-brain double-execution of grants or losing quota history. Through `draft.16`, `SPEC-03` required `link.grant` for `migration-accept` while `migration-fence`, `verify_migration`, and all 5 ADMIT vectors used `manifest.service.receipt_key` — and `verify_migration` silently fell back to `expected_policy = None` (`link.grant`) if `service.receipt_key` was absent (`D17-H22`)!

## Decision Drivers

- Guarantee **exclusive cut-over**: Provider B cannot activate until Provider A is fenced AND every predecessor grant seal is cryptographically spent on-chain.
- Allow safe pre-cutover data sync (`stage`) with zero journal mutations before fencing Provider A.
- Eliminate signer asymmetry and silent fallback between `migration-fence` and `migration-accept`.

## Considered Alternatives (and Why Rejected)

- **Single-phase live cut-over without spending `predecessor_grant_seals[]`:** Leaves Provider A able to keep executing old grants simultaneously with Provider B (split-brain quotas and actions).
- **Requiring `link.grant` for `migration-accept` (`SPEC-03:103` prose prior to `draft.17`):** Asymmetric with `migration-fence` (`D14-B05`), forced destination service providers that never issue grants to hold a `link.grant` key, and contradicted all 5 ADMIT conformance vectors.
- **Silent fallback to `link.grant` when `service.receipt_key` is missing:** Violated least-privilege signer binding (`D17-H22`).

## Decision

1. **Cooperative `stage` vs. 4-proof `activate` with mandatory `label` binding (`SPEC-07 §2`, `D18-DEC-6`):**
   - `seallink-migration/1` is explicitly scoped to **cooperative cut-over** (when `source_executor` is live/cooperating under SLA or data-portability obligations; for a dead or uncooperative provider, the holder performs unilateral cut-over by updating `manifest.providers[]` and spending predecessor grant seals on L1 without `seallink-migration/1`).
   - Both `seallink-migration/1` and `MigrationInventory` carry a mandatory **`label`** matching `manifest.providers[].label` and `executor_ref.label` (`^[a-z0-9][a-z0-9._-]{0,63}$`), disambiguating multi-label services (e.g. `("mail", "work")` vs. `("mail", "personal")`) on the same provider before `rc1` freeze.
   - `mode = "stage"` verifies `seallink-migration/1`, both `source_executor` and `dest_executor` origin/ward gates, and the protocol-agnostic zero-secret `MigrationInventory` (SHA-256 manifest of exported E2EE/byte blobs applicable to mail, IM, calendars, or storage) BEFORE source fencing with zero journal writes.
   - `mode = "activate"` requires all 4 proofs (`SPEC-07 §2.2`): (a) source & destination origin gate, `local_executor_pin` match, source signature, signed `migration-fence` (`source_journal_pos`/`commitment`), and confirmed on-chain spends of every `predecessor_grant_seals[]`; (b) verified holder `seallink-assent/1` (cryptographically committing the holder's approval of exact `inventory_sha256`, `label`, and `outstanding_exposure`) & exact origin binding; (c) confirmed holder `manifest.providers[]` matching exact `(service_type, label, provider == dest_executor)` (propagating exact inner refusals such as `MANIFEST_ROLLBACK`, `JOURNAL_FENCED`, and `CRED_ISSUER_CLOSED` rather than flattening them); and (d) destination-signed `migration-accept` & per-`(holder_name, holder_registration, service_type, label, source_name, source_registration)` monotonic `source_journal_pos` anti-replay -> appends one `migration-applied` `JournalEntry`.
2. **Unified `manifest.service.receipt_key` (`SPEC-07 §2.2`):** Both `migration-fence` (outgoing source) and `migration-accept` (incoming destination) MUST be signed strictly by the respective provider's BIP-340 `manifest.service.receipt_key` — both inside `verify_migration` AND in standalone `verify_statement`, with zero fallback when `service.receipt_key` is absent.

## Consequences and Trade-offs

- **Benefits:** Clean, zero-split-brain provider portability; symmetrical service-plane signing; zero secrets inside `MigrationInventory`.
- **Costs / Accepted Limits:** Participating services must advertise `manifest.service.receipt_key`, and exclusive cut-over requires one on-chain confirmation cycle for predecessor grant seal spends and the holder's manifest update.

## Reconsideration / Evolution Path (`v2` / SLIP)

Evolves independently within optional module `service-migration` via SLIP.
