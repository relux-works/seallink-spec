# ADR-018: `recipient.mode = "name"` via `manifest.sets.auth` (`AuthEntryProof` + `min_presence`) and Zero-Authority Top-Level `nostr`

- **Status:** `Accepted (v1.0)`
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.1`–`draft.15` (`link.nostr` / `nostr`) -> replaced in `draft.16` (`Q5`/`Q8`) -> hardened in `draft.17` (`forbid_ward = True`, early auth before backing-grant checks, local `expected_rp_id`) -> `draft.20` (`D20-FIX-21` `MANIFEST_MISMATCH` vs `AUTH_KEY_UNPINNED` alignment, `D20-FIX-23` mandatory `expected_account_id` in `auth-upgrade` & nameless-challenge refusal on upgraded cells, `D20-FIX-18` provisional `clock_watermark`) -> `draft.22` (`D22-FIX-12` top-level `nostr` path fix)
- **Normative Anchors:** [`SPEC-03 §1.1, §3.1`](../spec/SPEC-03-identity-and-custody.md), [`SPEC-06 §1, §4`](../spec/SPEC-06-grants-and-delegation.md), `SL-ARCH-006`, `SL-GRNT-002`
- **Related ADRs:** [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Prior to `draft.16`, a grant issued to `recipient.mode = "name"` verified `seallink-invocation/1` against the recipient's on-chain `link.nostr` key — directly contradicting `SPEC-03`'s invariant that `nostr` carries **zero protocol authority**, locking named recipients to a single BIP-340 key uncovered by `0x0b`, and preventing contract-bound grants (e.g., `PROFILE-rental-v1` smart locks) from using hardware/FIDO2 recipient keys.

## Decision Drivers

- Restore true zero-authority status to top-level `nostr` (`SL-ARCH-006`).
- Never escalate a daily client invocation key into an authority-issuing key (`link.grant`).
- Enable hardware keys (`p256`, `ed25519`, `ssh-ed25519`, `fido2-*` with `UP`/`UV`) and instant per-device revocation for named grant recipients — including contract-bound grants — without modifying `contract.schema.json`.

## Considered Alternatives (and Why Rejected)

- **Keeping `link.nostr` (`draft.1`–`draft.15`):** Violated `SL-ARCH-006`, pressured the 520 B `name_value` budget, required slow on-chain updates for rotation, and blocked hardware/FIDO2 keys.
- **Switching `recipient.mode = "name"` to `link.grant` (rejected during `draft.16` CAA review):** Catastrophic privilege escalation — compromising a phone/laptop used to invoke someone else's grant would let the attacker issue arbitrary grants *from* the victim's own identity!
- **Adding multi-algorithm `DeviceKeySpec` to `contract.parties[].signing_policy`:** Breaks the clean BIP-340 authority layer ([ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md)) and complicates contract schemas unnecessarily.

## Decision

Authenticate `recipient.mode = "name"` (in `admit_and_reserve` and `verify_session_open`) strictly through the recipient's **`manifest.sets.auth`** via an out-of-band presentation bundle **`recipient_auth_proof` (`AuthEntryProof`) + `recipient_manifest`**:

1. **Zero-authority top-level `nostr`:** top-level `nostr` confers zero authorization anywhere in Core.
2. **Hardware & contract symmetry (`Q5` + `Q8`):** Because `_party_matches_actor` matches `grant.recipient(mode="name")` against `contract.parties[].name_pin`, contract-bound grants natively support hardware/FIDO2 recipients via `sets.auth` + optional `min_presence ∈ {"up", "uv"}` (monotonically narrowed in `RecipientRule(exact_name | member_class)`), with zero changes to `contract.schema.json`.
3. **Hardening (`draft.17`–`draft.20`, `D20-FIX-23`, `D20-FIX-18`):** Named recipient authentication enforces `enforce_origin_if_bound = True, forbid_ward = True` (matching `verify_auth_challenge`), executes **before** backing-grant checks (preserving idempotent cached-receipt retrieval and blocking pre-auth DoS), aligns key-pinning refusal to `AUTH_KEY_UNPINNED` (separating manifest tampering `MANIFEST_MISMATCH`), requires locally configured `expected_rp_id` for `fido2-*`, requires `expected_account_id` on `auth-upgrade` (refusing nameless challenges on upgraded cells), and enforces `clock_watermark` in provisional auth mode too.

## Consequences and Trade-offs

- **Benefits:** True least-privilege separation, instant per-device seal revocation without on-chain name updates, seamless hardware/FIDO2 contract grants, and cleaner 520 B name values.
- **Costs / Accepted Limits:** Named invocations carry `recipient_auth_proof` + `recipient_manifest` (~2 KiB) in the presentation bundle; FIDO2 named access requires a per-RP entry in `sets.auth` matching `executor_cfg.expected_rp_id`; unemancipated wards receive narrow allowance/portal grants via `recipient.mode = "key"` instead of `mode = "name"`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible in v1.0.
