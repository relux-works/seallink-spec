# ADR-036: Canonical `DeviceKeySpec` / `DeviceEntryKeySpec` (Zero Dual Encodings) and Verifier-Owned Time Constants (`OQ-010`–`OQ-015`)

- **Status:** `Accepted (v1.0)` *(`OQ-010/011/012/013/014/015`: all `decided` in `draft.19`)*
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.1` -> `draft.7` (`OQ-012 K=432` decided) -> `draft.16` (`Q7c` `DeviceKeySpec`/`DeviceEntryKeySpec`, removed `presence: bool` & explicit `"declared"`) -> `draft.17` (`SL-LDGR-015` verifier-owned `LAG`/`S`) -> `draft.19` (`OQ-010/011/013/014/015` promoted to `decided` in `OPEN-QUESTIONS.md §2`; Tier-2 SPV default `max_tip_age_seconds = 5400s`) -> `draft.21` (`D21-FIX-32` / `M-33` removed stale pre-calibration phrasing; `OQ-010`–`OQ-015` locked for v1.0)
- **Normative Anchors:** [`schemas/common.schema.json`](../schemas/common.schema.json), [`SPEC-02 §4`](../spec/SPEC-02-ledger-and-names.md), [`OPEN-QUESTIONS.md §2`](../OPEN-QUESTIONS.md), `SL-LDGR-008`, `SL-LDGR-015`
- **Related ADRs:** [ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md), [ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md), [ADR-029](ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Two subtle consistency bugs surfaced during `draft.15` audits: (1) copying 6-algorithm `oneOf` blocks across 7 schema locations caused asymmetric rules (`"presence_attestation": "declared"` allowed on `AuthEntry`/`mode="group"` but rejected on `mode="key"`), while overlapping `presence: bool` and `presence_attestation` permitted nonsensical `{"presence": false, "presence_attestation": "uv"}` payloads; and (2) operational safety constants (`LAG = 1`, `S = 600s`, `tip_age = 3600s/5400s`, `D = 1008`, `delay >= 144`) must never be overridable by untrusted input snapshots.

## Decision Drivers

- Achieve **mathematically canonical wire encoding**: every logical key/presence state has exactly ONE legal JSON representation (zero dual encodings).
- Eliminate ~500 lines of duplicated schema `oneOf` boilerplate across `common`, `manifest`, `grant`, and `invocation`.
- Keep operational liveness/clock constants strictly verifier-owned (`SL-LDGR-015`) and locked as decided defaults for v1.0 (`OQ-010`–`OQ-015`).

## Considered Alternatives (and Why Rejected)

- **Keeping both `presence: bool` and `presence_attestation`:** Allowed contradictory combinations and produced 3 different refusal codes on failure (`WIRE_MEMBER` / `WIRE_SIGNATURE` / `DEVICE_UNAUTHORIZED`).
- **Allowing `"none"` on `AuthEntry` or `Grant.recipient(key)`:** Would have re-created dual encodings (`omitted` vs. `"none"`) for non-FIDO2 keys (`draft.16` CAA-1 Guardrail #2).
- **Allowing `ChainViewSnapshot` to carry `lag_limit` / `future_bound_s`:** Permitted a manipulated snapshot to loosen freshness checks (`SL-LDGR-015`).

## Decision

1. **Two canonical shared `$defs` in `schemas/common.schema.json`:**
   - **`DeviceKeySpec`** (`AuthEntry`, `Grant.recipient(key)`, `RecipientRule(exact_key)`): omits `alg` for `bip340`; **forbids** `presence` on non-FIDO2 algorithms; **requires** `rp_id` + `presence ∈ {"up", "uv"}` on `fido2-*`.
   - **`DeviceEntryKeySpec`** (`DeviceEntry` in `sets.devices`): **requires** `presence ∈ {"none", "declared"}` on non-FIDO2 (with `ceiling <= 1` enforced when `presence == "none"`), and **requires** `rp_id` + `presence ∈ {"up", "uv"}` on `fido2-*`.
   - Monotonic presence order `none (0) < declared (1) < up (2) < uv (3)` rejects delegation weakening across `exact_key` / `exact_name` / `member_class` with **`GRANT_CHILD_WIDER`** (`SPEC-06 §3`), rejects live assertion/presence violations with **`WIRE_SIGNATURE`**, and rejects unattended `presence == "none"` L2 device commands with **`DEVICE_UNAUTHORIZED`**.
2. **Verifier-owned decided constants (`OPEN-QUESTIONS.md §2`, promoted in `draft.19`):** `LAG = 1` (`OQ-010`), `S = 600s` (`OQ-011`), `K = 432` (`OQ-012`), Risk Class 1/2 `tip_age = 3600s/5400s` plus Tier-2 SPV default `max_tip_age_seconds = 5400s` (`OQ-013`), host override `D = 1008` (`OQ-014`), and `name_recovery` min delay `144` (`1008` recommended, `OQ-015`) are locked as `decided` local verifier defaults (never overridable by untrusted `ChainViewSnapshot` inputs per `SL-LDGR-015`).

## Consequences and Trade-offs

- **Benefits:** Zero dual wire encodings, ~500 fewer lines of schema duplication, uniform `WIRE_SIGNATURE` refusal semantics, and frozen verifier-owned operational defaults without snapshot tampering risk.
- **Costs / Accepted Limits:** Two distinct `$defs` (`DeviceKeySpec` vs. `DeviceEntryKeySpec`) reflect the genuine semantic difference between unattended daemons (`DeviceEntry`) and interactive auth/grant keys.

## Reconsideration / Evolution Path (`v2` / SLIP)

Key-spec schemas and v1.0 operational defaults `OQ-010`–`OQ-015` are decided for v1.0; future `LedgerBindingProfile` SLIPs can specify alternative block-time constants for non-Namecoin ledgers without wire-format changes.
