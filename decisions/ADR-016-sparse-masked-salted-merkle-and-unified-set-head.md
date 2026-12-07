# ADR-016: Unified `seallink-set-head/1` and Sparse Masked Salted Merkle Sets (`D = 16 / 20 / 34`)

- **Status:** `Accepted (v1.0)`
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.13` (salted Merkle for `auth`/`devices`) -> `draft.15` (4 sparse trees `16/16/20/34`) -> `draft.16` (unified `seallink-set-head/1` + keyed PRF `seallink-set-slot/1`)
- **Normative Anchors:** [`SPEC-03 §3.1`](../spec/SPEC-03-identity-and-custody.md), `SL-IDEN-006`, [`schemas/manifest.schema.json`](../schemas/manifest.schema.json)
- **Related ADRs:** [ADR-008](ADR-008-salted-sha256-disclosure-vs-zk-in-core-v1.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

An actor's manifest commits four sets — `sets.auth`, `sets.devices`, `sets.certs`, and `sets.members` — ranging from a handful of personal keys to nationwide registries or multi-billion-entity agent directories. Early designs used flat lists (`seallink-members-list/1` up to 1 MiB) and fixed-256 trees, exposing sibling entries and total cardinality `N`. Even in `draft.15`, prose allowed `[0, N-1]` sequential placement and position-free empty masks `M(level)` (leaking `N` via 1–8 proofs), while reference code used public `leaf_digest[:8]` linear probing (leaking occupancy density `N / 2^D` and cross-revision slot links).

## Decision Drivers

- Hide sibling entries and set cardinality `N` from any single membership proof (`SL-ARCH-012`), including empty sets (`N = 0`).
- Support up to `2^34 ≈ 17.1B` entries for `sets.members` with O(log space) proof size (`~3.1–3.9 KiB`) and `O(N * depth)` construction time.
- Prevent cross-set proof replay while avoiding 4 duplicated head schemas and unanchored verifier paths (such as `draft.15`'s broken `verify_cert_entry_proof`).

## Considered Alternatives (and Why Rejected)

- **Flat lists (`seallink-members-list/1`):** Violates privacy (discloses every ward/employee/member) and hits byte caps at a few thousand entries.
- **Sequential `[0, N-1]` indices & position-free `M(level)` (`draft.15` prose):** A single proof revealed `ceil(log2(N))` via trailing right-sibling bits, and 8 proofs recovered true `N = 300` as `288` via MLE (`S14:H3`).
- **Public `leaf_digest[:8]` home-slot + linear probing (`draft.15` code):** Displaced slots (`actual_idx != expected_idx`) leaked collision density (`N / 2^D`) and preserved identical slot indices across revisions (`S16:AUDIT-B04`).
- **Four separate `*SetHead` object types (`draft.15`):** Redundant boilerplate that let `verify_cert_entry_proof` diverge into an unanchored, signature-free code path (`S12:H-02`).

## Decision

1. **Unified head + 4 domain-separated leaf types:** Collapse the 4 identical set heads into one **`seallink-set-head/1`** (`set_kind ∈ {"auth", "devices", "certs", "members"}`, depths `16 / 16 / 20 / 34`) verified by one chain-anchored `verify_set_entry` (`resolve_name -> resolve_manifest -> SL-IDEN-008 -> Merkle proof -> seal/statement`), while preserving **4 distinct leaf types** (`seallink-{auth,device,cert,member}-entry/1`) so `H_tag(entry.type, JCS(entry))` cryptographically prevents cross-set replay.
2. **Positional masking + keyed-PRF slots:**
   - Empty subtrees use `M(level, prefix) = H_tag("seallink-set-mask/1", mask_seed_32B || uint8(level) || uint64_be(prefix))` (empty tree root `= M(D, 0)`).
   - Sequential `[0, N-1]` placement is **forbidden**; slot indices derive from keyed PRF `big_endian_uint64(H_tag("seallink-set-slot/1", mask_seed_32B || leaf_digest_32B || uint32_be(ctr))[0:8]) & ((1 << D) - 1)` using a mandatory fresh 32-byte CSPRNG `mask_seed` per publication.

## Consequences and Trade-offs

- **Benefits:** Uniform O(depth) verifier across all 4 sets, zero cardinality leakage from single proofs, zero cross-set replay, full chain-anchored `certs` verification, and support for `> 2^32` indices in `D = 34` (tested explicitly for JS/TS 53-bit safety).
- **Costs / Accepted Limits:** Depth-34 proofs are `~3.1–3.9 KiB`; rotating `mask_seed` requires re-issuing proofs to holders on set updates; birthday-bound collisions limit practical `D = 16` occupancy (acceptable for `auth`/`devices` keys), and funding many `seal` UTXOs in one batch transaction can leak batch cardinality via on-chain `vout` unless funded via unlinkable UTXOs.

## Reconsideration / Evolution Path (`v2` / SLIP)

Depths and hash formulas are frozen for v1.0. Zero-knowledge or RSA/Verkle set accumulators can be added in v2 without altering Core leaf semantics.
