# ADR-020: Two-Stage Guardian Succession (`0x0d -> 0x0e` CSV `-> 0x0f`), Domain-Separated `guardian_approvals[]`, and `(name, registration)` Authority Pins

- **Status:** `Accepted (v1.0)` *(`OQ-001` calendar time-interval oracle `[t_low, t_high]`: `Open`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.2` (`0x12`, `guardian_approvals`) -> `draft.8` (`1B` historical ward evaluation) -> `draft.15` (CSV `65535`) -> `draft.16` (`guardian_approval_digest` + `seen_signer_pks`) -> `draft.17` (`Step 9b.4` before Pass 1, `D17-H06` `(name, registration)` authorities) -> `draft.19` (`D19-DEC-4` durable `halted` state & spend-first slot walk, monotonic `eff_h(R+1)` `0x0f`, `valid_from_height` on `trusted_origin_issuer_pins`, `D19-DEC-7A` `max_slots = 8`) -> `draft.20` (`D20-DEC-7` `zero_authority` tenure on failed incoming guardian assent + spent slot-seal `0x0b(cred)` isolation, `D20-FIX-06` immutable `(origin_id, outpoint)` durable `guardian_slot` closure + pre-advance & `absent_from_utxo` persistence, `D20-DEC-9` required `registration` in `TrustedOriginIssuerPin` & `ActorRegistrationPin`, `D20-FIX-39` duplicate-guardian direct guard) -> `draft.22` (`D22-FIX-12` Pass-1 `seen_signer_pks` disjointness & `D21-FIX-15` `capacity/1`-only State-4 exemption alignment)
- **Normative Anchors:** [`SPEC-04 §2.1, §3–§5`](../spec/SPEC-04-origin-and-guardianship.md), `SL-ORIG-005`..`SL-ORIG-010`, [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-013](ADR-013-portable-three-stage-wire-pipeline.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md), [ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Long-lived origins (18–80+ years for humans) must survive guardian succession, deadlocked rosters, routine institutional key rotations, and adversarial attempts to double-count one guardian key across two slots or backdate ward approvals.

## Decision Drivers

- Prevent instant hostile takeover of a guardian slot by a colluding `disposer + arbiter` while still enabling recovery of burned/deadlocked rosters without old-guardian cooperation.
- Make it cryptographically impossible for one signature (even from a key shared between overlapping `1-of-2` guardian policies) to satisfy two slots.
- Ensure routine cold `owner_policy` rotation of a civil registry or court never bricks existing eternal `seallink-origin/1` `status_seal` spines (`SL-ORIG-008`).

## Considered Alternatives (and Why Rejected)

- **Single-step guardian appointment:** Gives no challenge window for the `challenger_pk` to halt a rogue appointment.
- **Signing bare `signing_digest(payload)` across all guardian slots (`draft.2`–`draft.15`):** If two guardian names shared a key inside `1-of-2` policies, a single signature satisfied two distinct slots (`S13:M2`).
- **Frozen `owner_policy` match on `capacity`/`end`/`guardian`/`roster` authorities (`draft.1`–`draft.16`):** A single routine HSM/cold-key rotation by a civil registry permanently bricked `status_seal` on every previously issued `origin/1` (`D17-H06`).
- **Deferring `guardian_approvals[]` crypto checks until Pass 2:** Allowed unauthenticated probes against the Step 3c receipt cache and caused 115 Go↔Rust differential mismatches (`6c`).

## Decision

1. **Acyclic two-stage succession, durable `(origin_id, outpoint)` `halted`, & `zero_authority` tenure (`D19-DEC-4`, `D19-DEC-7A`, `D20-DEC-7`, `D20-FIX-06`, `D24-FIX-09`, `D25-FIX-10`):** Every accepted roster updates the appointment delay for subsequent changes. Evaluate durable slot halts at the observation limit. Rosters support up to `max_slots = 8` slots. Initial onboarding uses `0x12`; successor appointments use `0x0d` (`disposer + arbiter`) -> `guardian_slot_pending` with BIP-68 CSV delay (`<= 65535` blocks, minimal 3-byte `CScriptNum` `03ffff00`, cancellable by `challenger_pk`) -> `0x0e` activation. Spending an active slot seal (`either_of_2(disposer_pk, guardian_seal_pk)`) transitions the slot to a **durable `halted`** state under **spend-first slot walk**, keyed strictly by immutable **`(origin_id, outpoint)`** (preventing `0x0f` slot-renumbering resurrection) and persisted BEFORE advancing `active -> vacant` even at `depth >= operator_min_depth` as well as on `absent_from_utxo` (`D20-FIX-06`). When an incoming guardian's `seallink-assent/1` fails (e.g., ex-guardian later emits `0x0b` or assent TTL lapsed), ONLY that tenure is marked **`zero_authority`** (`GUARDIAN_INACTIVE`) while the UTXO slot walk continues cleanly to lawful successors (`D20-DEC-7`; `contested_burned` also covers a defective commitment disclosure on an uncited slot and ineligible `retain_active` or `retain_vacant` carry-over under SPEC-04 §3.5). Roster transitions (`0x0f`) require only `disposer + arbiter` (never old guardians), enforce strictly monotonic effective height `eff_h(R+1) >= eff_h(R)`, and recreate `new_vacant` slots whenever `disposer_pk` or `arbiter_pk` changes.
2. **Domain-separated slot approvals + strict ordering (`D20-FIX-39`, `D22-FIX-12`, `D25-FIX-10`):** Every guardian approval signs `H_tag("seallink-guardian-approval/1", signing_digest(payload) || uint32_be(slot) || UTF8(guardian_name))`, checked for cryptographic self-consistency at `Step 9b.4` (before Pass 1 and cached-receipt retrieval), followed by Pass 1 (structural validity, slot state/terms/distinct registrations, distinct guardian names, and pairwise disjointness across BOTH `seen_signer_pks` AND the full resolved `link.grant` policy key sets `seen_policy_pks` -> `GUARDIAN_INACTIVE`, `M15`) before Pass 2 (authoritative `link.grant` and `0x0b` -> `CRED_ISSUER_CLOSED`).
3. **Registration-bound authority continuity & `valid_from_height` (`D17-H06`, `D19-DEC-4`, `D20-DEC-9`):** `capacity`, `end`, `guardian`, and `roster` records match their certifying authority by `(name, registration)` (`_same_actor_reg`), verifying `owner_policy` along the unbroken `owner_authored` update history up to `h_spend` / `h_anchor`. `TrustedOriginIssuerPin` strictly requires `registration` (`ActorRegistrationPin` + optional `valid_from_height`, removing the bare-name shorthand and unused `owner_policy` field to eliminate re-registration hijacking).
4. **Dual time guard at majority `T` (`D19-DEC-3`, `D21-FIX-15`, `D22-FIX-12`):** While still in `State 1`/`State 2`/`State 3`, majority checks require both credible UTC interval `[t_low, t_high]` (`OQ-001`, fail-closed `GUARDIAN_TIME_BOUNDARY`) and mandatory `tip_median_time_past < T`. Once sticky State-4 emancipation completes via **`capacity/1` + handover or post-`capacity/1` `0x0c`**, autonomous evaluations omit `OQ-001` and opening `majority_unix`; calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T` (`block_times[h_rec] >= T on the recovery transaction`), and `0x10` cancellation fails closed `ORIGIN_STATUS_INCOMPLETE` whenever `majority_commitment` is withheld and pre-`h_cancel` State-4 cannot be established without `T` (`D21-FIX-15`).

## Consequences and Trade-offs

- **Benefits:** Challengeable succession, zero double-counting of overlapping guardian keys, 80-year survival across civil-registry cold rotations, and 100% deterministic Go/Rust parity.
- **Costs / Accepted Limits:** Rotating `disposer_pk` or `arbiter_pk` imposes one `appointment_delay_blocks` fail-closed gap; automated majority checks require an operator-configured UTC time oracle (`OQ-001`).

## Reconsideration / Evolution Path (`v2` / SLIP)

Trusted time-interval oracle profile (`OQ-001`, e.g., multi-source Roughtime/NTS) is added cleanly via SLIP without wire changes.
