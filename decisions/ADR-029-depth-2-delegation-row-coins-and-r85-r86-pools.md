# ADR-029: Strictly Bounded Depth-2 Delegation with Atomic `row` Coins, `R8.5`/`R8.6` Pool Algebra, and `K = 432` (`OQ-012`)

- **Status:** `Accepted (v1.0)` *(`OQ-012` `K = 432`: `decided`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** E. Grants, Delegation, Quotas, Journal & Services (`SPEC-06` / `SPEC-07`)
- **History:** `draft.1` -> `draft.4` (`row` coins, `R8.5`/`R8.6`) -> `draft.7` (`K = 432`, `recipient_rule`) -> `draft.15`–`draft.17` (`not_after_unix`, `min_depth`, `required_quotas`) -> `draft.19` (`D19-DEC-5` strict `0x02` `ph_i < a_h` funding; per-row `stop` coin alignment) -> `draft.20` (`D20-FIX-27` ban `stop` range when `notary_mode == "none"` & align per-row `stop` coin semantics) -> `draft.21` (`D21-DEC-6` `single_use` + `delegate` forbidden; `D21-FIX-32` / `L-5` per-row `stop` coin wording sync)
- **Normative Anchors:** [`SPEC-06 §1–§3`](../spec/SPEC-06-grants-and-delegation.md), `SL-ARCH-005`, `SL-GRNT-004`, `SL-GRNT-009`..`SL-GRNT-012`, [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-015](ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Organizations and users often delegate a bounded budget to an orchestrator or team lead who then mints narrower sub-grants to individual agents or employees. Unbounded delegation chains (Macaroons / UCAN) make global pool-cap enforcement, independent revocation, and bounded verification latency extraordinarily difficult without a centralized coordinator.

## Decision Drivers

- Guarantee mathematically that the **sum** of budgets across all sub-delegated child grants can NEVER exceed the parent's authorized pool (`R8.5` / `R8.6`), even across disjoint child grants.
- Allow instant one-transaction revocation of an individual delegated row (per-row `stop` coin), a single child (`child.revocation.seal`), OR the entire delegation subtree (`root.revocation.seal`).
- Keep grant verification strictly `O(1)` in chain depth with monotonic attenuation across every axis (`SL-ARCH-005`).

## Considered Alternatives (and Why Rejected)

- **Arbitrary-depth delegation chains (`depth = N`, Macaroons/UCAN):** Linearly growing presentation bundles, cycle/fan-out DoS, and inability for an independent executor to bound aggregate quota spend across unseen sibling sub-branches.
- **Allowing `0x02` batch Merkle anchoring for depth-2 child grants:** Breaks atomic single-use uniqueness of the parent's pre-allocated `row` coin, enabling duplicate child issuance at the same ordinal!
- **Optional `required_quotas` on depth-2 templates (`D17-H01`):** Allowed a delegate to omit a quota from a child grant and gain `max = 2^64 - 1`.

## Decision

Freeze **strictly bounded depth-2 delegation** (`root -> child`, `SPEC-06 §3`):

1. **Atomic `row` coins + per-row `stop` coins & `single_use` + `delegate` ban (`D21-DEC-6`):** A delegatable root grant commits `delegate.groups[]`, each defining a finite disjoint ordinal range of `row` coins (under `R8.5`/`R8.6`) and optional per-row `stop` coin ranges (`stop_txid`, `stop_first`, `stop_script_policy`, mapping each row's `offset` to its dedicated stop coin `(stop_txid, stop_first + offset)`: spending a row's `stop` coin permanently closes that row with `GRANT_ROW_STOPPED`, while spending the root grant's own `revocation.seal` halts the entire delegation tree; `stop` ranges are forbidden when `notary_mode == "none"`, aligning `SPEC-06` and `schemas/grant.schema.json`). Combining `revocation.kind = "single_use"` with `delegate` on a root grant is strictly forbidden (`D21-DEC-6`, `schemas/grant.schema.json` -> `WIRE_MEMBER`). Every depth-2 child MUST atomically spend a distinct `row` coin via **`0x01`** (batch `0x02` forbidden; and standalone `0x02` enforces strict `ph_i < a_h` funding without sibling-linkage exceptions per `D19-DEC-5`) and satisfy optional `required_act` notary attestation.
2. **Total monotonic attenuation (`SL-ARCH-005`):** Child grants MUST narrow capabilities, predicates (`narrows_predicate`), quotas (enforcing `required_quotas`), whole-parent pool sums (`R8.5`/`R8.6`), `recipient_rule` (`exact_key` / `exact_name` / `member_class` with monotonic `presence`/`min_presence`), confirmation depth (`leaf.min_depth >= root.min_depth`), height window (`not_after_height <= issuer_name_expiry_at_issuance`, `SL-GRNT-004`), and calendar `not_after_unix`.
3. **Frozen recency ceiling (`OQ-012`):** `K = 432` blocks (~72 hours) balances offline cold-signing ceremonies against bounded replay/history walks.

## Consequences and Trade-offs

- **Benefits:** `O(1)` verification, provable whole-pool budget ceilings without a global server, one-tx per-row kill via per-row `stop` coin (`GRANT_ROW_STOPPED`), one-tx full-subtree kill via root `revocation.seal`, and instant per-child kill via `child.revocation.seal`.
- **Costs / Accepted Limits:** Depth `> 2` chains are unsupported in v1.0 (organizations needing 3+ tiers issue a separate root grant from an intermediate named department actor).

## Reconsideration / Evolution Path (`v2` / SLIP)

Depth `> 2` delegation would require a new pool-accounting model in v2. `K = 432` and depth-2 `row`-coin semantics are frozen for v1.0.
