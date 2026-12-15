# ADR-019: Guardianship (`SPEC-04`) Inside Core v1.0 and Strictly One-Way Legal Capacity (`ward -> autonomous`)

- **Status:** `Accepted (v1.0)` *(Reversible adult conservatorship: `Deferred to v2 / SLIP`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.1` -> `draft.8` (Decision 1B unified emancipation) -> reaffirmed in Core `draft.15`–`draft.17` -> `draft.18` (explicit operational separation between autonomous guardians vs. `disposer`/`arbiter`) -> `draft.19` (`D19-DEC-3` unified custody continuity & sticky adult State-4 privacy without `OQ-001` or disclosing `majority_unix`; `D19-DEC-7A` `max_slots = 8` + `128 KB` ward envelopes) -> `draft.20` (`D20-FIX-04` State-4 `0x10`-during-`pending_rec` `majority_unix` disambiguation, `D20-DEC-7` spent `status_seal`/`roster_seal` `0x0b(cred)` isolation, `D20-FIX-07` uniform `origin_bundles_by_oid` forwarding + cycle/depth-8 guard, `D20-FIX-37` 64 KB raw origin cap) -> `draft.22` (`D22-FIX-12` `D21-FIX-15` `capacity/1`-only State-4 exemption & withheld-majority fail-closed rule)
- **Normative Anchors:** [`SPEC-00 §1.1, §3.1`](../spec/SPEC-00-architecture.md), [`SPEC-04 §1, §5, §7`](../spec/SPEC-04-origin-and-guardianship.md), `SL-ORIG-001`..`SL-ORIG-011`, [`OPEN-QUESTIONS.md §4`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-002](ADR-002-institutional-neutrality-and-no-global-ca.md), [ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

`SPEC-04` (6 object types, `status_seal` / `roster_seal` / `recovery_seal` continuation spines, guardian slot/roster automata) is one of the heaviest parts of Core. External reviewers repeatedly asked whether `SPEC-04` should be moved into an optional conformance module to lighten simple SSH/SSO verifiers — and conversely whether adult conservatorship (reversible `autonomous -> ward`) should be added in v1.0.

## Decision Drivers

- A ward (minor child or non-autonomous AI agent) must NEVER be able to bypass guardianship simply by presenting its identity to a verifier that opted out of a guardianship module.
- Emancipation of a minor at calendar majority `T` must work even if guardians or civil authorities refuse to cooperate (`State 3: GUARDIAN_TRANSFER_PENDING`).
- Keep Core state transitions finite, acyclic, and verifiable without judicial appeal loops in v1.0.

## Considered Alternatives (and Why Rejected)

- **Moving `SPEC-04` into an Optional Module:** Catastrophic fail-open security bug — any verifier without the optional module would treat a ward's `link.grant` or `sets.auth` as fully autonomous, silently violating `WARD_AUTONOMOUS_FORBIDDEN` (`S7` audit conclusion).
- **Reversible adult legal capacity (`autonomous <-> ward`) in v1.0:** Requires contested judicial revocation of previously autonomous grants, cyclic `status_seal` loops, and complex retroactivity boundaries before real-world deployment experience exists.

## Decision

1. **Keep `SPEC-04` permanently inside Core v1.0:** Every Tier-1 verifier enforces the universal origin/ward/end/rebind gate (`enforce_origin_if_bound = True`) across all authority entrypoints (with `forbid_ward = True` on autonomous actions, named recipients, guardians, and role issuers; `forbid_ward = False` on credential subjects and `guardian_approvals`-backed ward assents). Even untrusted-certifier origins run in fail-closed constraints-only mode so an unverified ward cannot slip past guardianship.
2. **One-way legal capacity & sticky adult State-4 privacy (`D19-DEC-3`, `D20-DEC-7`, `D20-FIX-07`, `D21-FIX-15`, `D22-FIX-12`):** Capacity transitions at most once (`ward -> autonomous`), unifying calendar majority `T` (`person` only, automatically revoking former-guardian `0x10` veto) and `seallink-capacity/1` (`person` or `agent`) through `State 3 (GUARDIAN_TRANSFER_PENDING)` -> `State 4 (autonomous)`. Once sticky State-4 emancipation completes via **`capacity/1` + handover or post-`capacity/1` `0x0c`** (with `origin_id` continuity across unified custody), adult verifications remain **permanently autonomous without requiring `OQ-001` time intervals or opening `majority_unix`**; by contrast, calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T` (`block_times[h_promo] >= T`), and `0x10` cancellation fails closed `ORIGIN_STATUS_INCOMPLETE` whenever `majority_commitment` is withheld and pre-`h_cancel` State-4 cannot be established without `T` (`D21-FIX-15`). Per `D20-DEC-7`, once an authority-controlled single-use `status_seal` or `roster_seal` has been lawfully spent on-chain, a later content-key `0x0b(role="cred")` on the certifying authority's name does not retroactively brick that already-spent UTXO transition. All ward domain entrypoints uniformly forward `origin_bundles_by_oid` with a `_visited_oids` cycle and depth-8 guard (`D20-FIX-07`).
3. **Institutional-neutral separation of everyday guardians vs. `disposer`/`arbiter` (`draft.18`–`draft.19`):** Active guardians in slots `1..N` (`max_slots = 8`, paired with `128 KB` ward envelope `max_bytes` so `8 × 32`-key policies fit cleanly per `D19-DEC-7A`) operate **completely autonomously** on everyday ward approvals (`guardian_approvals[]`) with zero `disposer`/`arbiter` involvement. The two-key `both_of_2(disposer_pk, arbiter_pk)` pair (`disposer` initiating administrative/custody changes; key-disjoint `arbiter` countersigning) governs strictly roster and emergency actions (`0x0c`, `0x0d`, `0x0f`), serving symmetrically for AI-agent oversight and human guardianship. Institutional `status_seal` / `recovery_seal` key resilience uses native `BranchKeySpec` `m-of-n` (`2 <= n <= 5`) in v1.0, while spendless spine re-keying is explicitly deferred to a post-v1.0 SLIP (`OPEN-QUESTIONS.md §4`).

## Consequences and Trade-offs

- **Benefits:** Universal protocol-level non-autonomy enforcement for minors and bounded agents; institution-free majority cutoff at `T`; acyclic, thoroughly formally audited state machine (`278,784` quorum combinations verified).
- **Costs / Accepted Limits:** Increases baseline Tier-1 verifier implementation footprint; adult conservatorship is unavailable in Core v1.0.

## Reconsideration / Evolution Path (`v2` / SLIP)

Reversible adult capacity is explicitly architected as a post-v1.0 Optional Module SLIP extending the `status_seal` spine via forward-only `0x15`–`0x1f` actions ([ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md), `OPEN-QUESTIONS.md §4`). Keeping `SPEC-04` in Core is irreversible.
