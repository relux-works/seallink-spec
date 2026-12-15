# ADR-017: 520-Byte `name_value` Budget Without Indirect `role_table`, and `owner_policy` / `{"p": H}` Stability

- **Status:** `Accepted (v1.0)` *(Indirect `role_table`: `Deferred to v2 / SLIP`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.1` -> `draft.15` (`64-hex` vs `{"p": H}`, `owner_policy` stability guidance) -> `draft.16` (semantic 1-of-1 equality) -> `draft.20` (`D20-DEC-5` unified `SPEC-02 §3.3` historical-value rule, non-retroactive `16384` prefix counting, NIP-05 `names._` scope) -> `draft.22` (`D22-FIX-12` exact 6 B/role JCS saving)
- **Normative Anchors:** [`SPEC-02 §2.1`](../spec/SPEC-02-ledger-and-names.md), [`SPEC-03 §1.1–§1.2`](../spec/SPEC-03-identity-and-custody.md), [`schemas/name-value.schema.json`](../schemas/name-value.schema.json)
- **Informative / Evidence Refs:** [`guides/GUIDE-01-custody-and-signers.md`](../guides/GUIDE-01-custody-and-signers.md)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-035](ADR-035-bounded-stateless-walk-ceilings-without-compaction.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Namecoin has a subtle creation-vs-spend consensus asymmetry (`namecoin-core nc28.0`): `CheckNameTransaction` (`src/names/main.cpp:200`) permits mining a name output with values up to `MAX_VALUE_LENGTH = 1023` bytes (`src/names/main.h:23`), **but** spending or updating that output runs the full `scriptPubKey` through `VerifyScript -> EvalScript` (`src/script/interpreter.cpp:444-445, 1978`), where `MAX_SCRIPT_ELEMENT_SIZE = 520` (`src/script/script.h:27`) unconditionally rejects any push `> 520` bytes with `SCRIPT_ERR_PUSH_SIZE`. Thus any `521..1023`-byte name value becomes **consensus-unspendable dead weight** (locked out of updates, renewals, transfers, and `0x0b` compromise breaks) until expiry after `36,000` blocks — which is why Namecoin Core enforces `MAX_VALUE_LENGTH_UI = 520` (`src/names/main.h:26`) and SealLink hard-caps owner-authored `name_value` at **`520` bytes** (`SPEC-02 §2.1, §3.2–§3.3`, `SPEC-03`; rejecting `521..1023`-byte owner-authored pushes as `NAME_VALUE_INVALID` while keeping non-owner-authored pushes strictly inert). Actors must store their active role pins (`origin`, `grant`, `cred`, `notary`, `release`), optional `nostr` messaging key, and manifest head pin `m: {"h", "s"}` inside this 520-byte spendability ceiling — while maintaining `NamePin` continuity across Namecoin's 36,000-block (~250-day) renewal cycle.

## Decision Drivers

- Allow any verifier observing a single `OP_NAME_UPDATE` transaction to authenticate an actor's role policy without an extra mandatory off-chain indirection file.
- Prevent routine renewals from breaking every outstanding `NamePin` held by counterparties (`grants`, `contracts`, `providers`, `origins`).
- Keep `name_value` compact enough for actors using up to 4–5 concurrent roles plus `m`.

## Considered Alternatives (and Why Rejected)

- **Indirect `link: {"t": H(role_table)}` off-chain role table (`S13 #13`):** Frees on-chain bytes but adds an extra off-chain availability dependency to *every* single name resolution (breaking standalone on-chain `link.grant`/`link.cred` verification) and complicates historical `at_height` evaluation.
- **Routine `owner_policy` rotation on every renewal:** Invalidates all pinned `NamePin.owner_policy` references across existing grants, manifests, and contracts (`NAME_OWNER_MISMATCH`).
- **Wire-exact continuity comparison between `64-hex` and `{"p": H}` (`draft.15`):** Caused switching a 1-of-1 key from plaintext `64-hex` to hashed `{"p": H}` to falsely trigger `NAME_ROLE_CHANGED`.

## Decision

1. **Direct inline `link.*` pins within 520 B & unified `SPEC-02 §3.3` historical rule (`D20-DEC-5`):** Store role policies directly in `name_value.link` using compact 64-hex strings for 1-of-1 BIP-340 keys (saving 6 B/role vs. `{"p":"<H>"}`) or `{"p": H(JCS(ThresholdPolicy))}` for multisigs/privacy, with semantic policy equality so re-encoding the same 1-of-1 key between `64-hex` and `{"p": H}` never triggers false role-change errors. Across `resolve_name`, grant role walks, and Tier-2 SPV, superseded historical owner-authored values enforce strictly `<= 520 B` + valid Restricted JCS while full `name-value.schema.json` + `SL-IDEN-003` disjointness (with NIP-05 disjointness across every `nostr.names.*` value and `nostr.relays` key) apply to the evaluated target update; non-owner-authored values are ignored unconditionally regardless of `require_writer`; and `max_name_history_entries = 16384` counts strictly entries of the target registration with `confirmed_height <= at_height` (eliminating retroactive cliffs for eternal credentials). Freeing `nostr` from grant-recipient duty ([ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md)) further relieves the 520 B budget.
2. **Stable `owner_policy` across renewals:** `SPEC-03 §1.2` and `GUIDE-01` recommend preserving `owner_policy` on renewals, with an explicit operational warning that stock `namecoin-cli name_update` rotates the destination address unless `destAddress` is explicitly passed!

## Consequences and Trade-offs

- **Benefits:** Self-contained single-transaction role authentication, durable `NamePin` liveness across years of renewals, and zero extra off-chain hops for role resolution.
- **Costs / Accepted Limits:** Budget caps simultaneous inline roles at ~4–5 on Namecoin (`520 B`); unsalted `{"p": H}` hides an unknown policy but can be tested against a known candidate key; non-rotating `owner_policy` exposes the L1 public key on chain after its first renewal spend (long-term post-quantum exposure trade-off: once spent, a `P2WPKH` or `P2WSH` public key is revealed on L1, so high-value cold identities SHOULD prefer `P2WSH` multisig custody and plan deliberate cold migrations when migrating to future post-quantum L1 scripts).

## Reconsideration / Evolution Path (`v2` / SLIP)

An optional indirect `role_table` (`"t"`) or expanded value ceiling can be introduced in v2 or under a new `LedgerBindingProfile` SLIP without breaking v1 Namecoin bindings.
