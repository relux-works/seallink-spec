# SealLink draft.17 independent Rust audit

**v1.0.0-rc1 — NO-GO.** A strict verifier cannot pass the published oracle. The initial journal commitment alone has three incompatible definitions. Several acceptance fixtures omit the evidence needed to authenticate a transaction input. The Rust implementation also has unfinished domain paths. A passing count on the remaining cases would not resolve those two release blockers.

Frozen independent Rust implementation: `62f9187b247cf1e91d6a12d99d68d32471d9671e`.

The base is `42cffe8ab9d2e207ffaab8b6b9e406068df43995`, tree `d722b48f95dd769fd5709e415096d4db0de29c70`. Implementation and review used the allowed specifications, profiles, registries, schemas and vector files from that tree. File and line references below are relative to the repository root.

## Reproduce

From `cleanroom-impl/rust/`, run `cargo test --locked` and `cargo run --locked --release -- --json`. The latter emits one row per assertion or end-to-end trace, includes computed and expected results, and exits 1 for disagreements. Use `--suite security-conformance` to select a single suite. With `--eval RUNNER`, stdin is the JSON input object and stdout is the computed outcome. A process error or invalid suite inventory exits 2. The fixture oracle is external to the verifier entry points. The harness tests alter an input, an expected value, a compiled-script golden and the matrix inventory.


## Frozen Rust results

The locked release build ran all nine suites. The independent test run passed 21 unit tests and four harness integration tests, with zero ignored tests. The per-case report includes each comparison from the nine suites. An unsupported operation or a failed nested assertion is recorded as a failure. [Per-case results](conformance-results.json)

| Suite | Matched | Reported |
| --- | ---: | ---: |
| wire-jcs-and-hashes | 102 | 105 |
| ledger-scripts-and-opreturn | 68 | 68 |
| constraints-and-schemas | 42 | 42 |
| refusal-coverage-matrix | 69 | 90 |
| security-conformance | 1057 | 1746 |
| trace-01-mail-offline-revoke | 0 | 1 |
| trace-02-guardian-succession-assent | 0 | 1 |
| trace-03-delegation-pool-single-use | 0 | 1 |
| trace-04-agent-guardian-intake | 0 | 1 |

The raw-wire runner admitted one object for which the security oracle expected refusal, the duplicate delegation-pool case discussed below. In the security suite, 385 other refusal cases returned a different protocol code. Rust refused 242 expected admissions, including 95 origin-capacity admissions. The other 61 discrepancies were unsupported operations or failed nested assertions. The matrix had 20 different refusal codes and one unsupported result. A first mismatch can mask later conditions, so these counts do not establish which side is correct in every case.

## Remaining Rust implementation gaps

| Severity | Area | Scope and evidence |
| --- | --- | --- |
| BLOCKER | Origin and guardianship | Ordinary binding, voluntary rebind, governed recovery, initial activation, succession and ward signing have implementations. Some overlapping recovery/rebind transitions, emancipation, historical evaluation and institutional roster revisions still stop early. Origin-bound authority recursion and journal-backed closure propagation remain incomplete. See `src/origin/status.rs`, `src/origin/recovery.rs`, `src/origin/rebind.rs` and `src/origin/slots.rs`. SPEC-04 §§2–6 requires these paths. |
| BLOCKER | Stateful contract/grant decisions | Historical assent needs authenticated anchor evidence. Some durable contract decisions, multi-step orderings, station provider resolution and post-restart commit edge cases remain incomplete. SPEC-05 §2, SPEC-06 §§4–6 and RUNNERS §§4.4/4.6 define those operations. See `src/origin/contracts.rs`, `src/grants/admission.rs` and `src/grants.rs`. |
| HIGH | Logs, fraud and handovers | Previous-log fraud and historical record inclusion across handovers, selected hot handover verifications, and durable propagation through composite ticket/delegation calls remain incomplete. See SPEC-05 §6, PROFILE-artifact §§2–4, `src/artifacts/checkpoint.rs`, `src/artifacts/fraud.rs`, `src/artifacts/documents.rs`, `src/artifacts/ticket.rs` and `src/grants/delegation.rs`. |
| HIGH | Journal and observer deployment | The in-memory conformance journal checks wire bytes, the chain partition, CAS witnesses and replay. It does not supply independent durable storage, a live tx-indexed observer or an external witness service. The deployed roles additionally require those systems in `CONFORMANCE.md` §3. |
| HIGH | Uncertified module coverage | The per-runner table and JSON below give the measured coverage for optional services, sessions, FIDO and every other runner. Passing positive cryptographic controls cannot certify all service authorization paths. Compound cases report the observed substep failure when execution cannot establish the complete outer verdict. |

## Go differential

After recording the Rust SHA, both SSH and HTTPS remote ref discovery failed DNS resolution for GitHub. Local checkouts had no cached remote or local audit Go branch. The companion Go checkout was on the pinned base. The existence and contents of a remote Go implementation are unverified. There are no differential results.

## BLOCKER

1. **Incompatible journal genesis.** `spec/SPEC-06-grants-and-delegation.md:199` and the tagged hash in `spec/SPEC-01-wire-and-crypto.md:47` prescribe a different domain, field order or framing from `vectors/RUNNERS.md:70` and `:210`. For the exact inputs in `vectors/wire-jcs-and-hashes.json:1126–1139`, the independent calculations are below. The implementation uses SPEC-06 for append and replay. Pick a single preimage, publish its bytes and regenerate all dependent entries and witnesses. The same issue reaches the first crash reservation in `vectors/trace-03-delegation-pool-single-use.json:294–301`.

   | Initial commitment calculation (IDs decoded to bytes) | SHA-256 output |
   | --- | --- |
   | SPEC-06 tagged hash of `jid ∥ UTF8(network) ∥ 00 ∥ genesis` | `5fed19ca5416a177b6557ae0eb83b523013c8c349b45f15d5e83b13ea92b1bca` |
   | RUNNERS plain SHA-256 of `"seallink/journal-init/v1" ∥ jid ∥ UTF8(network) ∥ genesis` | `07d0ad0c105bb88f1be1a0118996ce9228dda44c535b54df62ee0d09c53d2b1e` |
   | Golden, reproduced by the SPEC-06 tag over `jid ∥ genesis ∥ UTF8(network)` | `9131232c0207b0251e77333313d80a3d6c5cb76b17c966c5455e74b3dc31018d` |

2. **Profile W acceptance fixtures lack inputs.** `spec/SPEC-02-ledger-and-names.md:190–193` requires a nonempty input list on a seal-creation or anchoring transaction, the previous witness program, the bound witness and DER/SIGHASH_ALL evidence. Across the 240 security `origin_status` cases, 239 reference a present origin anchoring transaction with no usable inputs. This includes **all 95 expected admissions**. A separate scan found **33 expected admissions** whose disclosed auth, device, member or entry proof references a seal transaction with missing inputs. Counts refer to case properties and must not be added to all other affected-runner counts. Examples are `vectors/security-conformance.json:4271` (origin), `:12058` (device), `:111260` (seal), `:175815` (verdict anchor), `:478332` (voluntary rebind) and `vectors/trace-02-guardian-succession-assent.json:494` and `:2330` (origin anchor and reference). Supply the transaction projections for both ends of each checked link, including input outpoints, scriptSig, witness and prevout program.

3. **Inconsistent prevout evidence in acceptance fixtures.** `vectors/security-conformance.json:642410` and `:790327` expect a log head to survive an RBF reorg. Their input's inline witness program differs from the funding transaction's output at the very outpoint being spent. The resolved output must bind the witness under SPEC-02 §5.1. The same problem occurs on positive migration fixtures at `:436291` and `:476045`. Rebuild the linked prevouts and witnesses together. Inferring a matching program from the witness would discard the binding under test.

4. **Checkpoint identity and authentication material.** `spec/SPEC-05-contracts-and-credentials.md:156–164` uses the hash of the payload with only `prev_log_outpoint` removed for both the predecessor link and the RFC 9162 leaf. `vectors/RUNNERS.md:172` names the full payload object ID instead, and `:209` names `checkpoint_object_ids`. The golden tree at `vectors/wire-jcs-and-hashes.json:171–173` uses `checkpoint_state_ids`. The strict implementation follows SPEC-05. A fresh verifier in `vectors/security-conformance.json:628343` receives a sequence-20 checkpoint and transaction commitments without the signed predecessor payloads or an authenticated append proof. A transaction's envelope hash cannot recover its payload's state ID. `:494148` gives only the final adjacent envelopes without the earlier peaks. The persisted log-head body at `schemas/invocation.schema.json:872–916` also lacks peaks and the cumulative entry count. Define the proof inputs and the authenticated retained state for cold and incremental validation.

5. **SPV page 1 requires a name registration.** `profiles/PROFILE-artifact-v1.md:57` and `:62` forbid a header-only first page without a verifier-carried cursor. `schemas/profile-artifact.schema.json:178–189` admits that wire shape. More importantly, `vectors/security-conformance.json:737604`, `:737809` and `:853227` request domain-level acceptance for cursorless empty updates. Supply a first-page registration or use an authenticated continuation cursor.

## HIGH

| Disagreement or missing evidence | Consequence and proposed resolution |
| --- | --- |
| `vectors/RUNNERS.md:190`, `schemas/runner-contract.schema.json:1351–1365`, `vectors/security-conformance.json:876020` | The CAS runner documents a stale-replica append. Nineteen other modes provide only a journal ID and a mode string. Their notes restate an expected result. Publish the initial local/witness records, actor token, operation, arguments and time for each mode so independent runners can execute the same scenario. |
| `vectors/RUNNERS.md:70`, `schemas/runner-contract.schema.json:2414–2499`, `vectors/refusal-coverage-matrix.json:28882` and `:31164`, `vectors/security-conformance.json:17977` and `:185930` | Seed descriptions, schema and fixtures disagree on seed fields and on the container shapes of persisted indexes. In particular the closed schema omits documented flags and uses different forms for quota and manifest head indexes. Specify a single serialized seed and validate each input against it. |
| `spec/SPEC-06-grants-and-delegation.md:179`, `schemas/invocation.schema.json:665` | Session-open nonce tracking calls for scope `session` while the schema permits `session-open`. The choice is durable and affects replay commitments. Align the scope and regenerate affected records. |
| `spec/SPEC-05-contracts-and-credentials.md:45–46`, `vectors/RUNNERS.md:159`, `vectors/security-conformance.json:262451` | Historical ward assent uses a confirmed conclusion/issuance anchor and its time. A fixture supplies bare height/time without an identifiable contract anchor. Its assent anchor proves inclusion of the assent. Bind the historical evaluation time to the contract or grant transaction. |
| `spec/SPEC-04-origin-and-guardianship.md:41`, `schemas/origin.schema.json:25` and `:100–103`, `vectors/security-conformance.json:4271` | Exclusive ownership of the status-seal keys is required. The inputs identify the authorities and the seal policy, but do not specify how a verifier establishes ownership of dedicated L1 keys different from the authority's owner keys. Specify whether the origin issuer attests that relation or require authenticated key-binding evidence. |
| `spec/SPEC-02-ledger-and-names.md:38` and `:49` | The general delay limit is `D − 1000`. The built-in regtest profile sets `D = 30` and the limit to 35000. State an explicit exception or change the test network profile. |
| `spec/SPEC-01-wire-and-crypto.md:231–233`, `spec/SPEC-06-grants-and-delegation.md:105` and `:157`, `vectors/security-conformance.json:876231` | Duplicate pool tuples are a domain-level `GRANT_CHILD_WIDER` in SPEC-06. The wire pipeline specifies quota lists on capabilities and session payloads. The raw-wire fixture also expects pool duplicates to give `WIRE_CONSTRAINT`. Select a stage and make the other pipeline and its precedence agree. |
| `spec/SPEC-03-identity-and-custody.md:181`, `vectors/RUNNERS.md:151`, `vectors/security-conformance.json:895930` | A FIDO2 provisional credential must keep its stored RP ID during the upgrade. An acceptance fixture omits the stored RP ID. Supply the provisional record or define an independently authenticated source for that field. |
| `spec/SPEC-07-services-and-portability.md:36` and `:44`, `vectors/security-conformance.json:378945` and `:993743` | The positive migration staging fixture lacks the destination name needed by the participant origin gate. A missing destination manifest also has conflicting top-level and propagated errors. Supply both participant lineages and specify the error precedence. |

- **HIGH — recovery branch witness.** The single-key `both_of_2` policies in `vectors/trace-02-guardian-succession-assent.json:1339`, `:1937` and `:2045` compile to 2-of-2 CHECKMULTISIG. The witnesses contain two signatures and a script and omit the initial empty NULLDUMMY required by `spec/SPEC-02-ledger-and-names.md:112`. Correcting the origin anchor alone leaves these transitions unverifiable.
- **HIGH — delegation notary and stop-coin inputs.** `vectors/RUNNERS.md:71–74` lists `member_proof` and `notary_acts[]`. The fixtures use a `member_proofs` map at `vectors/security-conformance.json:152400` and a singular act with a separate anchor at `:144891`. SPEC-06 §3 describes a required act as an additional condition on the stop policy, while `schemas/grant.schema.json:305` and the positive fixture accept the required-act form without stop fields. Specify when both proofs are required.

## MEDIUM

- **Missing/null block evidence and refusal precedence.** `spec/SPEC-02-ledger-and-names.md:67` requires an active-chain mapping for every confirmed transaction and omission of confirmation fields for unconfirmed transactions. `vectors/security-conformance.json:459018` explicitly sets a mempool transaction's confirmation height to null while targeting a later migration refusal. The checkpoint at `:616482` expects `CRED_ANCHOR_MISSING` for a missing block hash, where `spec/SPEC-05-contracts-and-credentials.md:162` names `CHAIN_UNHEALTHY` for persistence. Define the precedence between snapshot and object validation.
- **Statement cache conflict.** `spec/SPEC-03-identity-and-custody.md:93–102` specifies durable monotonicity per subject scope. It leaves the refusal for a lower sequence or an equal sequence with different bytes unspecified. `registry/refusal-codes.json` describes `MANIFEST_ROLLBACK` for manifests/sets. Rust provisionally uses that code for the statement conflict.
- **CID version.** `spec/SPEC-01-wire-and-crypto.md:225` permits IPFS CIDv0. `registry/locator-schemes.json:58` forbids it, and `vectors/security-conformance.json:872100` expects the refusal. Rust follows the designated locator registry.
- **Missing constructor inputs.** `vectors/RUNNERS.md:135` names mandatory origin issuer pins and leaves out a custom binding profile. `vectors/security-conformance.json:876378` and `:876424` pass only a binding profile and chain pins.
- **Unspecified terminal-page assertion.** `vectors/security-conformance.json:738307` requests `expect_next_cursor_owner_policy` with `has_more = false` and a final owner policy. `vectors/RUNNERS.md:175` needs a separate terminal-policy assertion or an explicit definition of this one.
- **Inconsistent times for an on-chain offer.** In `vectors/security-conformance.json:478332` the offer transaction projection and its name update have the same height and block hash and different `block_time` values. Supply a single authenticated BIP-113 time across the projections before testing time-sensitive handovers.

- **MEDIUM — incomplete schema linkage.** `schemas/runner-contract.schema.json:2414` and `:2589` define reusable journal and executor configuration types, while runner-specific input schemas use empty schemas for the corresponding fields. A successful validation of the outer suite does not independently validate these inner contracts.
- **MEDIUM — bearer denial precedence.** SPEC-06 §5.2 requires `SESSION_INVALID` when local executor configuration is missing. `vectors/security-conformance.json:836691` and `:987370` instead expect `GRANT_EXECUTOR_MISMATCH`. Specify whether there is enough local context to compare an executor in this situation.
- **MEDIUM — federation denial precedence.** `spec/SPEC-07-services-and-portability.md:54` specifies `FEDERATION_POLICY_DENIED` without a journal. `vectors/security-conformance.json:345871` expects a chain mismatch from an invocation also missing its journal. Specify the first check when both preconditions fail.

## LOW

- `vectors/RUNNERS.md:201–209` describes the JCS inputs as `raw_utf8` / `raw_hex`. The actual keys in `vectors/wire-jcs-and-hashes.json` are `input_utf8` / `input_hex`. It also assigns X25519 cases to `ed25519_speccheck` while they occur under `artifact_and_log_primitives` at line 669.
- `vectors/RUNNERS.md:219` describes CAuxPow/GetExpectedIndex goldens in the direct ledger suite. `vectors/ledger-scripts-and-opreturn.json:255` contains archival retargets in that section. SPV security cases provide separate coverage. Add the advertised direct cases or correct the inventory.

- **LOW — recovery postcondition field names.** `vectors/RUNNERS.md:238` describes an expected active name. Both recovery branches in `vectors/trace-02-guardian-succession-assent.json` carry `expected_active_binding_id` and `expected_active_recovery_seal`. The trace driver verifies the published fields.
- **LOW — X25519 key description.** `schemas/common.schema.json:44` describes twelve low-order u-coordinates while `vectors/RUNNERS.md:208` describes five canonical representatives. State the accepted encoding rules separately from the rejected equivalence classes.


## Routed results by entry point

A dash means that suite contains no case for that runner. Each fraction gives exact verdict-and-code matches over the published cases.

| Runner | Matrix | Security |
| --- | ---: | ---: |
| `artifact_ticket` | 1/2 | 26/44 |
| `assent` | 0/3 | 20/100 |
| `auth_challenge` | 3/3 | 48/64 |
| `auth_upgrade` | — | 15/20 |
| `bearer_session` | 2/2 | 17/17 |
| `cert_entry_proof` | — | 12/12 |
| `chain_obs` | — | 37/37 |
| `commit_edge` | — | 22/26 |
| `continuity` | — | 2/2 |
| `contract_assents` | — | 6/9 |
| `credential` | 1/4 | 5/44 |
| `federation` | 1/1 | 59/64 |
| `historical_rereg` | — | 0/1 |
| `init_verifier` | — | 4/4 |
| `invocation` | 43/49 | 172/232 |
| `issuer_role` | — | 7/7 |
| `journal_cas_fence` | — | 1/20 |
| `journal_entry_wire` | — | 4/4 |
| `log_checkpoint` | 0/1 | 23/80 |
| `log_fraud` | — | 14/58 |
| `member_entry_proof` | — | 8/10 |
| `migration` | 1/1 | 54/63 |
| `multi_step_journal` | — | 10/20 |
| `name_resolve` | — | 74/74 |
| `notary_act` | 0/1 | 6/29 |
| `opreturn_decode` | 1/1 | 3/3 |
| `origin_status` | 1/7 | 8/240 |
| `owner_command` | 1/1 | 24/29 |
| `raw_wire` | — | 134/135 |
| `release` | — | 4/15 |
| `replay_journal_tamper` | — | 3/4 |
| `restart_recovery` | — | 2/3 |
| `script_parse` | 1/1 | — |
| `seal` | — | 4/5 |
| `session_lifecycle` | — | 43/54 |
| `set_entry` | — | 7/10 |
| `sibling_rows_replay` | — | 2/2 |
| `single_use_anti_dos` | — | 1/1 |
| `single_use_seal` | — | 7/7 |
| `statement` | — | 40/54 |
| `termination` | — | 14/23 |
| `tier2_name_history` | — | 98/101 |
| `two_phase_commit` | — | 10/11 |
| `verdict` | — | 7/8 |
| `wire_raw` | 13/13 | — |
