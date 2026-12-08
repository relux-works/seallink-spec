# ADR-030: Two-Phase Execution (`admit_and_reserve -> commit_result`), 1-to-1 Receipt Reconciliation, Injective Quotas, and Root-Only `window_only <= 12`

- **Status:** `Accepted (v1.0)`
- **Chapter:** E. Grants, Delegation, Quotas, Journal & Services (`SPEC-06` / `SPEC-07`)
- **History:** `draft.1` -> `draft.7`–`draft.8` (Decision 3: real receipts, unified `settlement`, no `single-use-consumed`) -> `draft.16` (separate `tokens`/`cost`/`coins` parser) -> `draft.17` (`D17-B12` injective quota keys, early `mode="name"` auth before Step 6–10) -> `draft.22` (`D22-FIX-12` Step 5.6 replay/crash wording & `seallink/count` `unit == "starts"` zero-debit condition)
- **Normative Anchors:** [`SPEC-06 §1.4, §2.2, §4, §6`](../spec/SPEC-06-grants-and-delegation.md), `SL-GRNT-006`..`SL-GRNT-008`, `SL-GRNT-014`
- **Related ADRs:** [ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-029](ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Executing a side-effecting action (sending email, spending coins, calling paid tools) on behalf of a grant introduces crash windows between checking authority, running the effect, and recording quota consumption. Early designs also faced subtle failure modes: synthetic receipt hashes instead of signed receipts, non-injective `|`-joined quota keys (`("book|vol","pages") == ("book","vol|pages")`), `seallink/cost` reading `max_tokens`, and `mode="name"` retries failing after grant expiry instead of returning cached receipts.

## Decision Drivers

- Guarantee **at-most-once** execution for `single_use` (`0x11`) and **zero double-spend** of quotas across process crashes and retries.
- Preserve idempotent cached-receipt retrieval (`ADMIT cached_receipt: True`) for already-executed `inv_id` even after grant expiry or revocation, without allowing unauthenticated cache probing or pre-auth DoS!
- Bound exposure when a grant intentionally omits an on-chain revocation seal (`window_only`).

## Considered Alternatives (and Why Rejected)

- **Stateless grant execution (no journal):** Impossible to enforce additive quotas, `nonce` anti-replay, or `single_use` crash safety.
- **Synthetic `sha256(invocation_id)` settlement placeholders & separate `JournalEntry(kind="single-use-consumed")`:** Created split-write crash windows and dead wire branches (deleted in `draft.8` / `draft.16`).
- **`|`-delimited quota keys (`D17-B12`) & shared `max_tokens or max_cost or amount` fallback (`S13:H7`):** Enabled quota-bucket collision attacks and silently reserved `max_tokens` (5) instead of `max_cost` (900) under `seallink/cost`!
- **`window_only` grants longer than 12 blocks or on depth-2:** Leaves an unrevocable grant alive for hours/days.

## Decision

1. **Two-phase atomic admission (`SPEC-06 §4`):**
   - **Step order (`D17-B11` + `Blind Spot #2`):** Verify wire -> chain observation (Step 4) -> `_check_journal` (Step 5) -> authenticate recipient (including `mode="name"` `sets.auth` **before** Step 6–10!) -> Step 5.6 local journal replay & crash-recovery check (`SPEC-06 §4`: `UNCERTAIN` if unsettled reservation exists, cached receipt if settled, `INVOKE_REPLAY` on duplicate nonce or missing receipt) -> backing grant chain & constraints -> closed-bracket `pre_effect_recheck` (checking `decision_now` against `inv.exp` AND all `grant`/`contract`/`framework` `not_after_unix`!) -> commit **one** atomic `reservation` journal entry.
   - **Phase 2 (`commit_result(receipt_env)`):** Reconcile signed `receipt.payload.settlements[]` 1-to-1 against the reservation, persist verified signed receipt bytes **first**, and commit **one** unified atomic `settlement` entry (carrying `single_use_consumed: true` when applicable; 2 total journal writes end-to-end).
2. **Strict quota accounting (`D17-B12`, `D24-FIX-12`, `D25-FIX-08` / `FORK #4`):** Injective tuple/JCS-structured quota keys (closing `D17-B12`), dedicated strict `_parse_quota_uint` branches for non-count kinds (`bytes`/`duration`/`tokens`/`cost`/`coins`, debiting their signed argument amounts and raising `QUOTA_EXCEEDED` on missing/non-uint arguments with zero Python `ValueError` leaks), and `agent/session` metering aligned across `SPEC-06`, `PROFILE-agent-v1`, and `registry/constraints.json`: both `start` and `checkpoint` reserve **`1` start** (`seallink/count`, `unit = "starts"`) plus `max_wall_sec` (`seallink/duration`), whereas emergency **`halt` reserves `0` starts and `0` duration** (permitted even when quota `max == "0"`, while still enforcing `arguments.config_sha256 == contract.config_sha256`), with per-bucket zero-debit `halt` anti-flood capped at **`max(1, starts_ceiling)`** when `seallink/count` (`unit = "starts"`) is declared and strictly **`1`** when only `seallink/duration` is declared (excess refuses `QUOTA_EXCEEDED`; all other `seallink/count` units debit `1`).
3. **Bounded `window_only`:** Strictly root grants **without `delegate`** only (`not_after_height - not_before_height <= 12` blocks, ~2 hours; `delegate` + `window_only` refuses `WIRE_MEMBER`), disabled unless executor opts in and `actions.json` `require_seal == false`.

## Consequences and Trade-offs

- **Benefits:** Crash-safe at-most-once execution, true idempotency across all recipient modes, collision-free multi-account (`own` + `row`) quotas, and zero pre-auth Step 6–10 DoS.
- **Costs / Accepted Limits:** Executors require durable transactional local storage; an unconfirmed crash mid-effect stays `UNCERTAIN` until reconciled with a signed receipt.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible core execution semantics in v1.0.
