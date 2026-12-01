# ADR-017: 520-Byte `name_value` Budget Without Indirect `role_table`, and `owner_policy` / `{"p": H}` Stability

- **Status:** `Accepted (v1.0)` *(Indirect `role_table`: `Deferred to v2 / SLIP`)*
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.1` -> `draft.15` (`64-hex` vs `{"p": H}`, `owner_policy` stability guidance) -> `draft.16` (semantic 1-of-1 equality)
- **Normative Anchors:** [`SPEC-02 §2.1`](../spec/SPEC-02-ledger-and-names.md), [`SPEC-03 §1.1–§1.2`](../spec/SPEC-03-identity-and-custody.md), [`guides/GUIDE-01-custody-and-signers.md`](../guides/GUIDE-01-custody-and-signers.md), [`schemas/name-value.schema.json`](../schemas/name-value.schema.json)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-035](ADR-035-bounded-stateless-walk-ceilings-without-compaction.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Namecoin consensus allows up to `1,023` bytes (`MAX_VALUE_LENGTH`) on `OP_NAME_UPDATE` values, while Namecoin Core's wallet UI enforces `MAX_VALUE_LENGTH_UI = 520` bytes; SealLink fixes **`520` bytes** as its protocol limit (`SPEC-02 §2.1`, `SPEC-03`) for universal wallet compatibility. Actors must store their active role pins (`origin`, `grant`, `cred`, `notary`, `release`), optional `nostr` messaging key, and manifest head pin `m: {"h", "s"}` inside this budget — while maintaining `NamePin` continuity across Namecoin's 36,000-block (~250-day) renewal cycle.

## Decision Drivers

- Allow any verifier observing a single `OP_NAME_UPDATE` transaction to authenticate an actor's role policy without an extra mandatory off-chain indirection file.
- Prevent routine renewals from breaking every outstanding `NamePin` held by counterparties (`grants`, `contracts`, `providers`, `origins`).
- Keep `name_value` compact enough for actors using up to 4–5 concurrent roles plus `m`.

## Considered Alternatives (and Why Rejected)

- **Indirect `link: {"t": H(role_table)}` off-chain role table (`S13 #13`):** Frees on-chain bytes but adds an extra off-chain availability dependency to *every* single name resolution (breaking standalone on-chain `link.grant`/`link.cred` verification) and complicates historical `at_height` evaluation.
- **Routine `owner_policy` rotation on every renewal:** Invalidates all pinned `NamePin.owner_policy` references across existing grants, manifests, and contracts (`NAME_OWNER_MISMATCH`).
- **Wire-exact continuity comparison between `64-hex` and `{"p": H}` (`draft.15`):** Caused switching a 1-of-1 key from plaintext `64-hex` to hashed `{"p": H}` to falsely trigger `NAME_ROLE_CHANGED`.

## Decision

1. **Direct inline `link.*` pins within 520 B:** Store role policies directly in `name_value.link` using compact 64-hex strings for 1-of-1 BIP-340 keys (saving ~14 B/role) or `{"p": H(JCS(ThresholdPolicy))}` for multisigs/privacy, with semantic policy equality so re-encoding the same 1-of-1 key between `64-hex` and `{"p": H}` never triggers false role-change errors. Freeing `nostr` from grant-recipient duty ([ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md)) further relieves the 520 B budget.
2. **Stable `owner_policy` across renewals:** `SPEC-03 §1.2` and `GUIDE-01` recommend preserving `owner_policy` on renewals, with an explicit operational warning that stock `namecoin-cli name_update` rotates the destination address unless `destAddress` is explicitly passed!

## Consequences and Trade-offs

- **Benefits:** Self-contained single-transaction role authentication, durable `NamePin` liveness across years of renewals, and zero extra off-chain hops for role resolution.
- **Costs / Accepted Limits:** Budget caps simultaneous inline roles at ~4–5 on Namecoin (`520 B`); unsalted `{"p": H}` hides an unknown policy but can be tested against a known candidate key; non-rotating `owner_policy` exposes the L1 public key after its first renewal spend (long-term PQ trade-off documented honestly in `GUIDE-01`).

## Reconsideration / Evolution Path (`v2` / SLIP)

An optional indirect `role_table` (`"t"`) or expanded value ceiling can be introduced in v2 or under a new `LedgerBindingProfile` SLIP without breaking v1 Namecoin bindings.
