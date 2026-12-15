# ADR-023: Policy-Scoped `0x0b` (`KEY_COMPROMISE_BREAK`) and Physical Height Bounds (`registration_height <= h_c <= confirmed_height`)

- **Status:** `Accepted (v1.0)`
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.5` (`0x0b`) -> `draft.12` (`BLK-6` registration-bound across cold rotations) -> `draft.17` (`L5-M09` lower bound `registration_height`) -> `draft.19` (`D19-DEC-1C` non-retroactive isolation from `0x14` checkpoint spine; `D19-DEC-1D` owner freeze `0x0b(role="log_seal", log_id?)`) -> `draft.20` (`D20-DEC-5` dedicated self-update `0x0b` rule; `D20-DEC-7` spent authority seal `0x0b(cred)` isolation; `D20-DEC-9` `ClosureSubject(log_seal)` monotonic `min(cutoff_height)`; `D20-FIX-11` handover lineage propagation + post-expiry scan independence + frozen rollback allowance) -> `draft.21` (`D21-FIX-32` / `M-32` forward-only `CHAIN_FRAME_INVALID` / Tier-2 `TICKET_PROOF_INVALID` refusal on out-of-range `h_c` frames) -> `draft.22` (`D22-FIX-12` `role == "log_seal"` forbids `compromised_policy`) -> `draft.23` (`D23-FIX-07b` post-custody-break `h_seg` isolation; `D23-FIX-14` optional `log_id` clarification)
- **Normative Anchors:** [`SPEC-05 §4.1`](../spec/SPEC-05-contracts-and-credentials.md), [`registry/opreturn-actions.json`](../registry/opreturn-actions.json), `SL-CONT-009`
- **Related ADRs:** [ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

When a hot operational role key (`link.cred`, `link.notary`, `link.grant`, or `link.release`) is silently compromised at height `h_c` and discovered months later at `h_brk`, the owner needs an authoritative mechanism to invalidate forged objects anchored at `>= h_c` while keeping every genuine object anchored at `< h_c` — and every object signed by earlier or successor policies — completely intact.

## Decision Drivers

- Survive cold `owner_policy` rotations (`P_1 -> P_2`) without losing historical `0x0b` compromise records (`BLK-6`).
- Never allow compromising hot key `K_2` to invalidate historical documents signed under retired key `K_1`.
- Reject physically nonsensical `h_c` values (`h_c < registration_height` or `h_c > confirmed_height`) without arbitrarily blocking delayed discovery of real-world APT breaches.

## Considered Alternatives (and Why Rejected)

- **Name-wide compromise kill-switch (unscoped to `compromised_policy`):** Wipes out valid historical credentials from earlier uncompromised key epochs.
- **Hard `MAX_BACKDATE` ceiling (e.g., `confirmed_height - h_c <= 4320` blocks / ~30 days):** Real-world key compromises frequently have dwell times of 6–18 months; an artificial cap would prevent a university or registry from declaring the true breach height `h_c` (`Fork #9` Variant B rejected).
- **Unbounded lower limit `h_c = 0` (`draft.5`–`draft.16`):** Permitted claiming a compromise before the name registration even existed on-chain (`L5-M09`).

## Decision

Standardize the 50-byte script (42-byte payload) **`0x0b KEY_COMPROMISE_BREAK`** `OP_RETURN` frame (`version(1B) || typed_digest(seallink-credential-break/1)(32B) || h_c_le64(8B) || loc_type(1B=0x00)`), authenticated strictly by an `owner_authored` (`SIGHASH_ALL`) `OP_NAME_UPDATE`:

1. **Policy & registration scoped (`D19-DEC-1C`, `D19-DEC-1D`, `D20-DEC-5`, `D20-DEC-7`, `D20-DEC-9`, `D20-FIX-11`, `D23-FIX-07b`, `D23-FIX-14`):** `seallink-credential-break/1` commits `(genesis, issuer: {name, registration}, role, h_c, name_input)` plus required `compromised_policy` for `role ∈ {"cred", "notary", "grant", "release"}`, OR **optional** `log_id` (and FORBIDDEN `compromised_policy`; omitting `log_id` freezes ALL `0x14` logs under `(issuer.name, issuer.registration)` per `SPEC-05 §4.1`) for `role == "log_seal"`. Emergency `0x0b` MUST be emitted on an `owner_authored` self-update (`new_spk == prev_spk`, e.g., `tx1: rotate old -> new`, `tx2: self-update new -> new` with `0x0b`, matching Tier-1 and Tier-2 `SLNK` parity). Following any custody-breaking non-`SIGHASH_ALL` transfer at `h_seg`, subsequent `0x0b` frames with `h_c < h_seg` are strictly inert (and post-break `0x0b(role="log_seal")` freezes cannot affect logs rooted at `< h_seg`). For content roles (`cred`/`notary`/`grant`/`release`), anchors signed by `compromised_policy` at `< h_c` survive while anchors at `>= h_c` refuse `CRED_ISSUER_CLOSED`, and `0x0b` on a content role is **strictly isolated** from retroactively invalidating already-spent single-use UTXO spines (`0x14` checkpoints, `status_seal`, `roster_seal`, and guardian-slot seals per `D19-DEC-1C` & `D20-DEC-7`). To freeze a compromised `0x14` log directly from the name owner's cold key, the owner emits **`0x0b(role="log_seal", log_id?)`**, which is scanned from the registration's full confirmed `updates[]` independent of `NAME_EXPIRED` or non-owner `NAME_VALUE_INVALID`, propagates across **all** known handover lineage IDs (`{log_id} | valid_pred_lids | {root_log_id}`) on both cold and warm/`TrustedEpochAnchor` paths, persists in `FencedJournal` via `ClosureSubject(subject_kind="log_seal")` narrowing monotonically via `min(cutoff_height)`, and allows rolling back to the last valid `< freeze_hc` checkpoint (`D20-FIX-11`). Neighboring policies (`K_1`, `K_3`) are unaffected, and registration binding survives cold `owner_policy` rotations.
2. **Physical height bounds & post-break inert precedence (`D24-FIX-10`, `D25-FIX-11`):** Following any custody-breaking non-`SIGHASH_ALL` (or hostile/unsupported-script) transfer establishing segment boundary `current_h_seg > registration_height`, any subsequent `0x0b` frame with **`h_c < current_h_seg`** is strictly **inert** — evaluated **BEFORE** checking `h_c < registration_height` so a post-break thief cannot brick historical verification with a malformed `h_c < registration_height` frame! Otherwise, verifiers accept `0x0b` strictly when **`registration_height <= h_c <= confirmed_height`**; out-of-range `0x0b` frames refuse forward-only (`CHAIN_FRAME_INVALID`; Tier-2 `TICKET_PROOF_INVALID`).

## Consequences and Trade-offs

- **Benefits:** Surgical post-breach revocation preserving both pre-breach history and rotated key epochs, full support for realistic delayed breach discovery, and zero off-chain preimage dependency (verifiers reconstruct `seallink-credential-break/1` deterministically from on-chain data + candidate policy).
- **Costs / Accepted Limits:** Within a *single* never-rotated role key `K`, a compromised cold `owner_policy` can backdate `h_c` to `registration_height` for `K` — reinforcing `GUIDE-01`'s recommendation to rotate hot role keys periodically.

## Reconsideration / Evolution Path (`v2` / SLIP)

The 50-byte `0x0b` wire frame and physical height bounds are frozen for v1.0.
