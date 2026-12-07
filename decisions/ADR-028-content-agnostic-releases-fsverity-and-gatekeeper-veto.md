# ADR-028: Content-Agnostic `seallink-release/1`, Linux `fsverity-sha256`, and Strict Gatekeeper Quorum & `target:` Veto

- **Status:** `Accepted (v1.0)` *(Optional module `artifact-notarization`)*
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.11` -> `draft.12` (`B5` exact Linux `fsverity_descriptor`) -> `draft.15` (content-agnostic `seallink-release/1`) -> `draft.17` (`D17-B10` `log_tracked`-only veto, handover gossip preservation) -> `draft.19` (`D19-DEC-9B` `head_state_seq` deferred gossip supersession; `R184 L-13`/`L-21` `ARTIFACT_POLICY_DENIED` & `standard` vs. `hardened` veto semantics) -> `draft.20` (`D20-DEC-9` `ActorRegistrationPin` + strict `head_state_seq > gossip.state_seq` same-lineage supersession; `D20-FIX-15` `NotarizationTicketEntry`/`ArtifactTicket` continuity-proof carriers; `D20-FIX-18` fixed `_PROPAGATE_HARD_ERRS`; `D20-FIX-34`/`D20-FIX-37` pinned `log_id` no-downgrade & longest-prefix release issuer matching) -> `draft.22` (`D22-FIX-12` 3 ticket/gatekeeper catch-up sites incl. `AbsentNotaryProof` + RFC 9162 consistency proofs)
- **Normative Anchors:** [`profiles/PROFILE-artifact-v1.md §1–§2, §5`](../profiles/PROFILE-artifact-v1.md), [`registry/artifact-schemes.json`](../registry/artifact-schemes.json), `SL-ARTF-001`..`SL-ARTF-004`
- **Related ADRs:** [ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md), [ADR-027](ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Software releases, OS images, container bundles, AI model weights, and published books all need multi-notary approval, rollback-protected `release_seq`, and emergency global kill-switches (`target:<target_id>|*`). Early prototypes risked baking OS/file-format parsers into Core or letting `0x04`-anchored acts bypass `hardened` Gatekeeper `target:` SMT vetoes (`D17-B10`).

## Decision Drivers

- Keep `seallink-release/1` and `ArtifactIdentity` strictly content-agnostic (raw bytes or standardized kernel/container/VCS digests) without file-format parsers in Core.
- Match the exact 256-byte Linux kernel `FS_IOC_MEASURE_VERITY` `fsverity_descriptor` formula byte-for-byte.
- Guarantee that in `hardened` Gatekeeper mode, an absent notary's `target:` SMT revocation ALWAYS vetoes admission even across `L1 -> L2` log handovers.

## Considered Alternatives (and Why Rejected)

- **Domain-specific release types (`book-release/1`, `binary-release/1`, `model-release/1`):** Fragments Core schemas for identical signing/rollback/notarization logic.
- **Counting `0x04` acts toward `seen_trusted_notaries` in `hardened` mode (`D17-B10` bug):** Allowed an attacker to bypass `target:` SMT veto checks and `absent_notary_proofs` completely!
- **Including `params` in `artifact_target_id()`:** Allowed parameter-tweaking to produce distinct `target_id`s for the same binary digest, evading `target:` revocations.

## Decision

1. **Content-agnostic `seallink-release/1` & 5 canonical hash schemes (`registry/artifact-schemes.json`):** `sha256`, `fsverity-sha256` (exact 256B Linux `fsverity_descriptor`, `salt_hex = ""`), `oci-digest-sha256`, `git-tree-sha256`, `apple-cdhash-sha256`, plus custom reverse-DNS schemes (e.g., `works.relux.curator/content-v2` in `PROFILE-artifact-v1 §4`), with `target_id_inputs = ["digest", "scheme"]` strictly excluding `params` and segment-bounded `allowed_product_prefixes`.
2. **Strict Gatekeeper policy (`PROFILE-artifact-v1 §2`, `D19-DEC-9B`, `D20-DEC-9`, `D20-FIX-15`, `D20-FIX-18`, `D20-FIX-34`, `D20-FIX-37`):** Enforces `m-of-n` independent notary quorum — refusing **`ARTIFACT_POLICY_DENIED`** when quorum is unmet — and separates fault-tolerant `standard` mode (`m-of-n` availability without requiring absent notaries' proofs) from `hardened` mode (requiring 100% global-veto coverage across all `n` `log_tracked` notaries via `absent_notary_proofs` so an absent notary's `target:` SMT kill-switch can never be bypassed). Policy pins support `ActorRegistrationPin` (surviving cold `owner_policy` rotation identically to Tier-1), match release issuers via longest-prefix specificity, refuse downgrading a pinned `log_id` to `0x04` acts, propagate hard chain/log refusals via registered `_PROPAGATE_HARD_ERRS`, carry optional inclusion and RFC 9162 §2.1.4 consistency catch-up fields uniformly across all 3 ticket/gatekeeper sites (`NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` `release_*`, part of the 5-site `0x14` catch-up contract) for `>= 2` missed checkpoints, enforce monotonic `release_floor`, ban `bootstrap_expires_at` in `hardened` mode, count ONLY `log_tracked` notaries for `absent_notary_proofs` / `target:` SMT veto (`D17-B10`), and preserve provisional gossip deny-wins (`act:` / `rel:` / `target:`) across `L1 -> L2` log handovers (`D17-H12`) while cleanly superseding stale gossip **strictly** once an authenticated checkpoint in the same `log_id` lineage reaches **`head_state_seq > gossip.state_seq`** (never `>=` and never across unrelated logs!).

## Consequences and Trade-offs

- **Benefits:** One release/Gatekeeper pipeline works identically for Linux binaries, OCI images, Git trees, Apple apps, and curated publications; ironclad global emergency veto.
- **Costs / Accepted Limits:** Consumers compute file-format digests outside Core; `hardened` mode requires `log_tracked` notaries rather than standalone `0x04` acts.

## Reconsideration / Evolution Path (`v2` / SLIP)

New standardized digest schemes register in `registry/artifact-schemes.json` via SLIP without modifying `seallink-release/1`.
