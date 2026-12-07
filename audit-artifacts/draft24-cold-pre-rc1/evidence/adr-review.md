# Decision sections against the frozen reader corpus

Target: tag `v1.0.0-draft.24`. Reviewed the **Decision** sections, not rejected alternatives as if they were decisions. The index includes all 38 records once in its chapter tables; its six chapter navigation links resolve. The index explicitly gives the 41 normative files precedence. “No conflict found” is a review result, not a proof over all possible executions.

| ADR | Contract compared; result |
|---|---|
| 001 | SPEC-02 §§1–2 and the common network schema: the binding is a network/genesis pair, with a registered profile needed beyond syntax. No conflict found. |
| 002 | SPEC-00 SL-ARCH-001/008/009, SPEC-04: local trust configuration and certified class are distinct from legal capacity. No conflict found. |
| 003 | SPEC-00 SL-ARCH-002/003: non-closing refusal versus durable closure; mempool observation can accelerate local closure. No conflict found. |
| 004 | OP_RETURN action registry and SPEC-06 §1.4: allocated range, reserved 0x06, narrow root-only window grant exception. No conflict found. |
| 005 | SPEC-02 §§3–6, OQ-006/007: witness/author rules, branch roles, 240-sat P2A and regtest versus production. No conflicting Decision found on these rules. See report for limits on physical coherence. |
| 006 | SPEC-02, opreturn-actions registry: critical-forward-only versus advisory ranges, authentication and active block binding. These class names do not settle the different decoded-field spelling in RUNNERS §5.2. |
| 007 | **Conflict:** Decision item 2, line 31 says 12 forbidden schemes. The normative locator registry at line 97 enumerates 16 distinct entries (separate from seven allowed scheme entries). The ban and the seven entries can be checked directly without performing any network request. |
| 008 | SPEC-01 §5: domain tag, 32-byte salt and JCS/object versus raw byte commitments. No conflict found. |
| 009 | SPEC-01 §§1–2, 7: restricted UTF-8/JSON, numeric and string limits; canonical re-encoding. No conflict found. |
| 010 | SPEC-01 §3, object-types registry, name-value schema: three digest inputs, type-specific byte caps, open outer Namecoin value. No conflict found. |
| 011 | SPEC-01 §4.1 and crypto-algorithms: four mandatory signature algorithms; optional WebAuthn with its own inputs and relying-party policy. No conflict found. |
| 012 | SPEC-03/key-roles registry: BIP-340 authority versus multi-algorithm client keys; policies are role-separated. No conflict found. |
| 013 | SPEC-01 §7: pre-schema precedence, schema errors mapped to WIRE_MEMBER, optional-feature gate and typed checks. No conflict found. |
| 014 | CONFORMANCE §4.1 and registry/schema trees: ten registries; exploratory material separate; 15+2 schemas. No perimeter conflict found. |
| 015 | SPEC-01 §6, constraints and actions registries: seven predicates, exact arithmetic, text forbidden on mechanical actions. No conflict found. |
| 016 | SPEC-03 and set-head/entry definitions: four leaf domains, depths 16/16/20/34, keyed placement. No conflict found. |
| 017 | SPEC-02/03: 520-byte name-value ceiling, role-pin forms, target/history validation and owner policy on renewal. No conflict found. |
| 018 | SPEC-03/06: named recipient uses authenticated set membership, not top-level nostr; contract party name-pin comparison is separate. No conflict found. |
| 019 | SPEC-04 §§1, 4–5: ward protections in Core; one-way capacity, person-only majority commitment, post-capacity handover/recovery, eight slots. No conflict found. |
| 020 | SPEC-04 §§2–5: distinct guardian registrations and signers, slot succession, zero-authority tenure, immutable halt; OQ-001 remains post-1.0. No conflict found. |
| 021 | SPEC-04 §6 and registry/opreturn-actions.json: 74/70-byte payloads; 82/78-byte scripts; one confirmed consent before rebind, deterministic abort, surviving active binding. No conflict found. |
| 022 | SPEC-03 §§3.1, 6: local device/foreign grant separation, ward assent, salted profile and scoped journal heads. No conflict found. |
| 023 | Decision line 31 acknowledges the post-custody inertness exception but line 32 says out-of-range frames refuse. SPEC-05:105 and PROFILE-artifact-v1:71 give precedence to inertness even below registration. Qualify line 32; see 027. |
| 024 | SPEC-05 §§3–5 and registry/object-types.json: credentials, notary acts and releases are distinct; a contract ruling does not spend the seal or replace the moderator verdict. No conflict found. |
| 025 | SPEC-05 §2: termination requires the contract seal spend, historical assent requires an anchor, and the ward signature domain differs from the ledger spend. No conflict found. |
| 026 | Decision item 5, line 35 explicitly lists ten required closed TrustedEpochAnchor fields. schemas/log.schema.json:354–358 actually requires twelve, including checkpoints_root and log_root_height; SPEC-05:156 explicitly requires both. An anchor built from the ADR's ten is incomplete. |
| 027 | PROFILE-artifact-v1 §3 agrees on the non-regtest checkpoint/time, header bridge, 4 MiB page and full-node fallback. Decision line 31's blanket custody lower-bound summary omits the SPEC-05:105/PROFILE-artifact:71 post-break inert-before-range rule; the cursor summary also predates h_seg and last_tx_index, both required by schemas/profile-artifact.schema.json:133. The cursor list does not claim to be exhaustive. |
| 028 | PROFILE-artifact-v1 §§1–3 and registry/artifact-schemes.json: digest/scheme identity, empty fsverity salt, separate standard/hardened absent-notary policy and same-lineage gossip. No conflict found. |
| 029 | SPEC-06 §§1–3: depth two, fresh row coin, child attenuation, stops only in authorized notary modes, no single-use delegating root, K=432 (OQ-012). No conflict found. |
| 030 | SPEC-06 §§1.4, 4, 6: authenticated journal lookup, reservation then receipt settlement, structured quota axes and non-delegating root-only window of at most 12. No conflict found. |
| 031 | SPEC-06 §6 and SPEC-03 §3.2: scope-bound genesis/step commitment, external CAS on restart, authenticated monotonic manifest heads; OQ-003 defers witness transport only. No conflict found. |
| 032 | Decision item 1(d), line 33 and the normative reader contract vectors/RUNNERS.md:267 give a four-component journal high-water key (holder name, service type, label, source name); SPEC-07:43, SPEC-06:212 use six components including both registrations. Re-registration changes the normative key even when names/labels match. Correct the runner contract and the ADR; the verifier uses registration-scoped keys (tools/seallink_verifier.py:19920). Stage/activate split and use of each provider's receipt key agree. |
| 033 | SPEC-06 §5 / SPEC-07 §3: immutable named opener seal, live rechecks, debit of backing quotas, local screening policy and one-hop PII authorization. No conflict found. |
| 034 | CONFORMANCE §1.1 and profiles tree: five named optional modules; three decided published profiles and twelve exploratory profile documents. No conflict found. |
| 035 | SPEC-05 §6 / SPEC-04 §3 / SPEC-02 §1.2: cold 64-epoch and cumulative 16,384-step ceilings, terminal handover and bounded histories; persisted heads permit service beyond cold budget. No conflict found. |
| 036 | schemas/common.schema.json, SPEC-02 §4 and OPEN-QUESTIONS §2: distinct DeviceKeySpec/DeviceEntryKeySpec and decided 1/600/432/3600/5400/1008/144 parameters. No conflict found. |
| 037 | CONFORMANCE §4 and vectors/RUNNERS: four maturity stages, role-separated dual implementation manifests, observed traces; stored trace file lists 9 read-only methods and all 19 action keys. No conflicting Decision found. |
| 038 | conformance/floor.json and CI/release: per-target four/four/three-mode full audit; portable verifier split into four modes with aggregate job, portable ref in a single mode=all job with aggregate enforced by CLI; signed tag, strict pinned dependencies and release archive wiring. No conflicting Decision found. |

For ADR-032 the four-component key is also repeated in the **normative** RUNNERS table. The report ranks this separately from informative ADR drift.
