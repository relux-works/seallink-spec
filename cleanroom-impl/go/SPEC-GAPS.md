# SealLink v1.0.0-draft.16 independent Go conformance report

**Phase A passes 215/215 direct checks. Phase B is incomplete.** The combined suite exits nonzero. This implementation cannot claim Tier 1 Verifier or Effect Executor conformance.

Base commit `5a33f315939b85a7c750747fd039f48c3cbe2cb9`. Protocol inputs came from the requested allowlist. The Go standard library and golang.org/x/crypto/ripemd160 supply general-purpose primitives. The runner uses the declarative ChainView and an in-memory journal.

## Reproduction

From the root of this branch, using Go 1.24 or newer:

```sh
cd cleanroom-impl/go
go test -count=1 -v ./...
```

For compact totals run `go run .`. For individual mismatches run `go run . -v -suite security-conformance`. The nine public suites are read directly from the checkout. Module checksums are in go.sum.

## Published suite results

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| `wire-jcs-and-hashes.json` | 105 | 0 | 0 |
| `ledger-scripts-and-opreturn.json` | 68 | 0 | 0 |
| `constraints-and-schemas.json` | 42 | 0 | 0 |
| `refusal-coverage-matrix.json` | 64 | 26 | 0 |
| `security-conformance.json` | 788 | 611 | 0 |
| `trace-01-mail-offline-revoke.json` | 75 | 8 | 0 |
| `trace-02-guardian-succession-assent.json` | 100 | 16 | 0 |
| `trace-03-delegation-pool-single-use.json` | 77 | 22 | 0 |
| `trace-04-agent-guardian-intake.json` | 70 | 8 | 0 |

The two case-dispatched suites count one result per published case. The direct suites count comparator invocations; a compound comparison can cover multiple fields. The traces have no common case-count field. Their rows count byte, digest, state and verdict comparisons. **Zero of four complete traces passed.** A correct envelope hash within a failing trace does not establish a successful transition. Every top-level case and every trace was attempted. An unimplemented operation, unsupported evidence path or failed assertion counts as a failure.

The 68 direct ledger assertions passed without ambiguity affecting their results. They include script decoding/compilation, ScriptNum, frames, batch proofs and archival retargets. P2A checks cover script constants and witness-program classification. The 42 constraints and schema fixtures also passed without ambiguity affecting their outcomes. The 105 wire checks passed with the local CBOR limit (GAP-01) and the two limited golden fixtures (GAP-06 and GAP-07). A green direct suite does not resolve the separate SPV and attenuation questions in GAP-02, GAP-31 and GAP-47.

### Security cases by declared module

| Module | Passed | Failed |
|---|---:|---:|
| `core` | 561 | 520 |
| `artifact-notarization` | 93 | 27 |
| `bearer-sessions` | 29 | 31 |
| `federated-screening` | 39 | 14 |
| `service-migration` | 40 | 3 |
| `webauthn-fido2` | 26 | 16 |

### Interpreting the failures

- **Missing observation evidence.** All 30 positive security cases dispatched to invocation include at least one required grant seal whose creation transaction lacks a block hash matching its height in chain.blocks. In `d11-release-log-tracked-admit`, the entry checkpoint and the supplied block at the same height have different hashes. Fixing individual omissions requires preserving the invariant that only one block is active at a height. This evidence issue is independent of other admission checks.
- **Implementation limits.** Some origin/recovery and guardian transitions, child grant and contract attenuation paths, log handover, operator policies, session admission, effect rechecks and journal reconstructions remain partial. Failures include incomplete operations, wrong refusals and missing state postconditions. Counts alone cannot assign every mismatch to the specification. The implementation operates on synthetic snapshots and has no production node adapter, shared durable CAS store or crash-safe effect executor.
- **Unexpected admissions.** The Go security runner admitted these inputs for which the fixtures require refusal: `branch-manifest-hash-mismatch-only`, `d7-g09-origin-duplicate-seal-outpoint-refuse`, `d7-g09-origin-recovery-seal-script-mismatch-refuse`, `d8-mk-session-open-dup-quota-wire-constraint`, `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse`. GAP-13, GAP-14, GAP-27 and GAP-34 explain the individual layer and precedence decisions. The journal append path enforces the prohibition on releasing funds for an uncertain outcome.
- **Supplemental controls.** The focused WebAuthn tests and six complete-observation log controls passed. The latter exercise a checkpoint/restart, an eternal release, a tracked release and three fraud modes with coherent synthetic chain data. These tests run separately from the published suite totals.
- **Interpretive choices.** The CBOR bound, named AuxPoW index routine and hash directions, continuation timestamp, nonce-entry identifier and session quota anchor are documented below. Fixture agreement under a stated choice does not establish unique derivability. Trace chain-map patches overlay object fields recursively and replace scalar or array values. Sequential operations in one branch share journal state.

### Security cases by runner

| Runner | Passed | Failed |
|---|---:|---:|
| `artifact_ticket` | 16 | 26 |
| `assent` | 56 | 17 |
| `auth_challenge` | 38 | 10 |
| `auth_upgrade` | 10 | 8 |
| `bearer_session` | 13 | 0 |
| `cert_entry_proof` | 12 | 0 |
| `chain_obs` | 32 | 0 |
| `commit_edge` | 1 | 25 |
| `continuity` | 2 | 0 |
| `contract_assents` | 4 | 2 |
| `credential` | 6 | 36 |
| `federation` | 40 | 13 |
| `historical_rereg` | 0 | 1 |
| `init_verifier` | 1 | 0 |
| `invocation` | 62 | 114 |
| `issuer_role` | 4 | 0 |
| `journal_cas_fence` | 1 | 0 |
| `journal_entry_wire` | 4 | 0 |
| `log_checkpoint` | 19 | 48 |
| `log_fraud` | 4 | 42 |
| `member_entry_proof` | 8 | 2 |
| `migration` | 41 | 3 |
| `multi_step_journal` | 4 | 12 |
| `name_resolve` | 58 | 3 |
| `notary_act` | 6 | 21 |
| `origin_status` | 67 | 138 |
| `owner_command` | 18 | 6 |
| `raw_wire` | 94 | 6 |
| `release` | 4 | 10 |
| `replay_journal_tamper` | 4 | 0 |
| `restart_recovery` | 0 | 3 |
| `seal` | 3 | 1 |
| `session_lifecycle` | 18 | 30 |
| `set_entry` | 6 | 4 |
| `sibling_rows_replay` | 0 | 2 |
| `single_use_anti_dos` | 0 | 1 |
| `single_use_seal` | 6 | 1 |
| `statement` | 33 | 14 |
| `termination` | 10 | 4 |
| `tier2_name_history` | 78 | 0 |
| `two_phase_commit` | 0 | 7 |
| `verdict` | 5 | 1 |

## Ranked findings

BLOCKER identifies absent or contradictory evidence that prevents establishing a required positive result. HIGH identifies potential consensus, authorization, wire or refusal divergence. MEDIUM identifies a narrower boundary or harness convention. LOW identifies a correction whose existing fixtures still execute.

### BLOCKER

- **SPEC-GAP-04 — Confirmed-transaction evidence.** SPEC-02 §§2.2, 4 require confirmed transactions to match the active chain. The ChainViewTx schema permits omission of block_hash. Security case `bnd-seal-depth-exact-required-admit` supplies a confirmed height and omits the transaction's block hash. Include the authenticated block hash and matching blocks entry, or specify a trusted prevalidated projection at the runner boundary. A depth-only computation cannot establish active-chain membership.

- **SPEC-GAP-23 — Symbolic witness does not spend its prevout.** In security case `disposer-rotation-with-new-vacant-admits`, the binding seal P2WPKH program contains 29c291eabc971af56bec88aa8aa1f6e84d26a2c2. The consuming witness key hashes to cae7bc4206a073ae392faf1b2e1c945448ecfe5d. SPEC-04 §2.2 item 2 and SPEC-02 §§4, 5.1 rely on a valid spend. Use a valid transaction, or declare the fixture's symbolic validation boundary explicitly.

- **SPEC-GAP-29 — Missing spent prevouts for Profile W.** SPEC-02 §5.1 requires native witness prevout script verification. In `d8-mk-2a-federation-screening-exact-nb-admit`, seal creation spends a prevout absent from chain.txs. The ChainViewInput includes scriptSig and witness but no prevout script. Provide funding outputs or an explicit authenticated prevout projection. Witness shape alone does not verify the prevout script.

- **SPEC-GAP-38 — Deterministic session ID injection.** SPEC-06 §5 item 1 mints a fresh session ID. RUNNERS §4.6 defines __FROM_OPEN__ for the bearer token but no independent session ID injection. `d7-obj-session-open-full-lifecycle-admit` supplies a token on open and binds a literal session ID in subsequent signed extend/close messages. Give the runner an injectable ID and token at open, or define the derivation and regenerate the signed fixture.

### HIGH

- **SPEC-GAP-01 — CBOR nesting limit.** SPEC-01 §4.1, optional FIDO2 item 2 requires a bounded-depth extension map. Neither the maximum nor the treatment of tags is defined. Security cases `d16-b02-fido2-ed1-valid-cbor-map-admit` and `d16-b02-fido2-authdata-ed1-nonmap-cbor-refuse` cover the root type. Specify a bound and depth convention, e.g. root map at depth 1, each nested map, array or tag increments depth, limit 16 inclusive. Supply signed boundary fixtures. The local limit is an implementation choice.

- **SPEC-GAP-02 — AuxPoW slot and branch representation.** PROFILE-artifact-v1 §3.1 calls `GetExpectedIndex` without defining the recurrence. The `AuxPowProof` definition in schemas/profile-artifact.schema.json uses hex strings without hash byte-order semantics for the two branches. This affects security case `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit`. Publish the slot recurrence and byte directions alongside the existing asymmetric nonempty branches. The implementation interprets the named nc28.0 function as r = ((nonce × 1103515245 + 12345 + chain_id) × 1103515245 + 12345) mod 2^32, index = r mod merkle_size. It reverses display-order siblings before folding raw SHA256d digests, then reverses the resulting aux root for the coinbase script. The allowlisted text alone does not determine these choices. RUNNERS §1 should attribute the full-chain AuxPoW tests to the security suite.

- **SPEC-GAP-03 — Federation contract refusals.** SPEC-07 §3 describes missing or expired contracts using `CONTRACT_NOT_PRESENTED` and `GRANT_WINDOW_CLOSED`. Security cases `d16-mut-federation-missing-contract-refuse`, `d16-mut-federation-missing-framework-contract-refuse`, and `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` expect `FEDERATION_POLICY_DENIED`. Specify a mapping at the federation boundary or regenerate the three expectations to propagate the inner refusal.

- **SPEC-GAP-10 — FIRSTUPDATE ownership.** PROFILE-artifact-v1 §3 SegWitNameUpdateProof checks 6 and 7 disagree on which output must match the owner's compiled policy when a registrar funds the NAME_NEW. Security cases `d12-b4-tier2-firstupdate-registrar-funded-admit` and `d12-b4-tier2-firstupdate-wrong-output-owner-refuse` distinguish the two. Pin the FIRSTUPDATE output, verify the funding witness separately and define a distinct funding policy to produce `owner_authored=false`.

- **SPEC-GAP-11 — SPV continuation owner pin.** PROFILE-artifact-v1 §3 continuation paragraph selects cursor_owner_policy when present. It omits a comparison with the caller's trusted owner policy. Case `d13-mk-tier2-cursor-owner-policy-mismatch-refuse` requires that comparison alongside the valid continuation `d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit`. Require agreement with the caller's trusted page-start pin before using the cursor.

- **SPEC-GAP-13 — Origin checks in the wire runner.** SPEC-01 §7 step 9b.1 assigns guardian-policy consistency to the domain verifier. RUNNERS §4.1 defines raw_wire as wire validation. `d7-g09-origin-duplicate-seal-outpoint-refuse` and `d7-g09-origin-recovery-seal-script-mismatch-refuse` expect domain refusals from that runner. Move the fixtures to origin_status or explicitly add a domain-validation phase to the raw_wire contract.

- **SPEC-GAP-18 — Missing provisional RP pin.** SPEC-03 §5 requires retention and comparison of the provisional authenticator's RP ID. RUNNERS §4.3 permits omission of expected_provisional_rp_id for FIDO2 upgrades. `d15-hw-auth-upgrade-fido2-es256-admit` omits that input and includes no authoritative RP ID in the fixture journal. Require the expected RP ID for a provisional FIDO2 algorithm, or supply the previously enrolled cell.

- **SPEC-GAP-19 — Certificate membership runner input.** SPEC-03 §3.1 calls for full statement verification for certs. RUNNERS §4.2 and security case `d16-h07-verify-set-entry-certs-admit` provide a cert entry without the referenced signed statement or a retrieval store. State explicitly that the RUNNERS membership-only and statement-verifying split overrides the generic cert-entry wording in SPEC-03, or supply the statement to both entry points.

- **SPEC-GAP-21 — Termination spend linkage.** SPEC-05 §2.3 binds the 0x08 evidence to the transaction spending the contract seal. RUNNERS §4.4 and case `d7-obj-termination-party-signed-0x08-admit` supply a transaction without an input proving that prevout or a reciprocal spend record. Add the exact seal prevout to the transaction and verify it before returning ADMIT.

- **SPEC-GAP-22 — Historical assent output.** SPEC-05 §2.2 item 3 requires an N-of-N P2WSH output. In `d14-h08-historical-ward-assent-output-spent-by-0x07-admit`, contract.assent_output.script_policy.kind is key, which compiles to P2WPKH. Narrow the accepted policy or clarify the one-party exception, and supply a matching spending witness.

- **SPEC-GAP-24 — Owner-command executor pin.** SPEC-03 §6 SL-IDEN-011 binds a command to the receiving executor and a fenced nonce. RUNNERS §4.3 makes expected_target_executor and journal optional. `owner-command-ed25519-admit` and `owner-command-p256-low-s-admit` omit both. Require an independent local executor pin and specify initialization of the nonce journal.

- **SPEC-GAP-32 — Origin fixture clock and bracket.** Security case `branch-recovery-bad-0x0c-tx` expects ADMIT_WARD with tip height 750010 and both bracket heights 750100. In `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit`, now minus tip header time exceeds 204 million seconds. SPEC-02 §4 and RUNNERS §2 require usable brackets and fresh tips. Regenerate brackets, peer observations, header time and first sight alongside each changed height or evaluation time.

- **SPEC-GAP-36 — Arbiter seal and termination branch.** SPEC-05 §2.3 maps arbiter_or_both to arbiter and restricts signer eligibility. `d13-m10-termination-by-ward-with-guardian-approvals-admit` pairs that template with either_party. Related negatives include `d14-h08-termination-ward-arbiter-branch-refuse` and `d16-h13-termination-ordinary-party-arbiter-branch-refuse`. Define the legal (seal template, actual script branch, payload value, signer role) tuples and correct the invalid positive.

- **SPEC-GAP-42 — SMT value preimage for a status record.** SPEC-05 §6 item 3 defines the SMT leaf hash using a 32-byte value. schemas/log.schema.json SmtProof constrains its length. In `d11-artf-absent-notary-target-veto-refuse` the proof value starts 2ee15769 and matches the signed envelope content address, while the payload ID starts 42f16b89 and the log-entry digest starts 71e6e129. State that inclusion of a state record requires value == content_addr(state_record) for every role.

- **SPEC-GAP-47 — Mainnet retarget across page boundaries.** PROFILE-artifact-v1 §3.1 requires the timestamp at H−2017 after AuxPoW activation. The TrustedHeaderCheckpoint schema describes epoch_start_time as the epoch start. For a bridge page starting in an epoch beginning at E, the verifier can need time[E−1]. The ledger suite's namecoin_consensus_retargets.mainnet_archival[0] checks H=24192; `d14-b08-tier2-bridging-next-header-checkpoint-admit` checks a continuation, but no case combines the two. Define the field as the timestamp of the prescribed ancestor of the next boundary and test a mainnet continuation through that boundary.

- **SPEC-GAP-49 — Predecessor payload IDs during a cold log walk.** SPEC-05 §6 item 2 requires prev_checkpoint_id to equal the previous checkpoint payload's object ID and uses payload IDs for C_i. A 0x14 transaction instead commits to the full signed envelope's content address. RUNNERS §4.5 makes prev_checkpoint optional. Case `d13-blk2-deep-20-hop-0x14-chain-admit` provides the latest checkpoint and transactions without the earlier checkpoint payloads. Specify the UTXO-only guarantee and which invariants are deferred, or require predecessor envelopes/authenticated payload IDs sufficient to check the chain.

### MEDIUM

- **SPEC-GAP-05 — Trace adapter contract.** RUNNERS §1 lists the four sequential traces. §4 defines runners for the two case-dispatched suites. The trace files use separate formats without a trace schema or per-step dispatch table. For example, trace-01 step 3 holds `expected_seal_refusal` with no invocation, while trace-03 `step_b_crash_in_effect_window` includes intermediate persisted state. Specify the adapter for each step, patch semantics for chain records, exact method inputs, preserved journal state and mandatory postconditions. Assertions over JCS/hash records alone cannot establish a successful trace.

- **SPEC-GAP-06 — Journal hash examples.** SPEC-06 §6 item 1 requires each persisted entry to carry its type, journal ID, position and predecessor commitment and to pass wire validation. Wire suite `journal_commit_vectors.step-1-closure` and `step-2-nonce` expose reduced entries. Label these as raw hash-function examples and add complete wire-valid chained entries, or replace them and regenerate commitments.

- **SPEC-GAP-07 — Checkpoint leaf fixture naming.** SPEC-05 §6 item 2 binds checkpoint leaves to the payload object ID. Wire suite `artifact_and_log_primitives.rfc9162_checkpoints_tree.checkpoint_content_addrs` supplies opaque hashes named for the envelope content address. SPEC-01 §3 defines these as different hashes. Rename the field to `checkpoint_object_ids` and include a signed checkpoint whose two hashes differ.

- **SPEC-GAP-08 — Migration mode.** RUNNERS §2 lists `fence` and `activate`, while SPEC-07 §2.2 and security cases `d8-2a-migration-stage-zero-writes-admit` and `d9-m8-migration-stage-before-fencing-admit` use `stage`. Change the RUNNERS enumeration to `stage | activate` and specify the invalid-mode outcome.

- **SPEC-GAP-09 — Guardian signature ordering.** SPEC-01 §7 step 9b.4 verifies the envelope's guardian signatures. SPEC-04 §3.3 items 4–5 place slot-state checks before the guardian signature pass. Security case `d10-m6-ward-approvals-pass1-inactive-beats-pass2-0x0b` tests one ordering within the domain pass but does not cover a cryptographically invalid signature on an inactive slot. Clarify that self-consistency is checked at ingress, then the authoritative policy and context are checked after slot state, or explicitly defer cryptographic checks to the domain pass. Add a combined-failure fixture.

- **SPEC-GAP-12 — ChainView mempool update shape.** Security case `d7-a05-mempool-role-change-refuse` omits vout in a parsed mempool update for id/alice. Neither branch of conformance/schemas/chainview.schema.json#/$defs/ChainViewMempoolUpdate accepts it, yet the case expects a role comparison. Add the output index to the fixture or explicitly define a projected parsed-update shape.

- **SPEC-GAP-14 — Session quota uniqueness.** SPEC-01 §§6.1, 7 step 9b.5 specify deduplication of Capability.quotas. SessionOpen has a separate payload.quotas array. Case `d8-mk-session-open-dup-quota-wire-constraint` requires WIRE_CONSTRAINT for a repeated tuple in that array. Extend step 9b.5 to the SessionOpen path.

- **SPEC-GAP-15 — Provisional credential mismatch classification.** SPEC-03 §5 item 4 and registry/refusal-codes.json distinguish an upgrade binding mismatch from a missing or mismatched enrolled key. Security cases `d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse` and `d7-obj-auth-upgrade-wrong-provisional-key-refuse` assign AUTH_KEY_UNPINNED to the provisional credentials even with a valid enrollment proof. Explicitly assign each provisional (alg, key, rp_id) comparison a refusal.

- **SPEC-GAP-16 — Zero-length nonce lifetime.** SPEC-03 §5 items 1 and 4 and the refusal registry assign expiration to AUTH_CHALLENGE_EXPIRED. `d7-bnd-auth-upgrade-exp-eq-iat-refuse` and `d7-bnd-auth-challenge-exp-eq-iat-refuse` have equal issue, expiry and evaluation times, but expect different codes. Apply a single ordered time check, or state why upgrade's interval validity check precedes expiration.

- **SPEC-GAP-20 — Nostr URI checksum.** SPEC-01 §7 step 9b.2 and registry/locator-schemes.json require a NIP-19 Bech32 locator. Security case `d13-c2-card-avatar-and-links-admit` contains an npub whose Bech32 polymod is 740936142 (required value 1). Re-encode the payload with its checksum, and add a negative fixture with a changed checksum.

- **SPEC-GAP-25 — Missing owner manifest.** SPEC-03 §6 SL-IDEN-011 assigns MANIFEST_MISMATCH to a missing/mismatched owner manifest. `d13-h6-owner-command-missing-owner-manifest-refuse` expects DEVICE_UNAUTHORIZED. Align the expectation or distinguish absent presentation from hash mismatch.

- **SPEC-GAP-26 — Log head default.** RUNNERS §§2, 4.5 make is_head optional. SPEC-05 §6 applies head freshness conditionally. `d12-b2-fresh-verifier-stale-cp2-head-rejected` omits is_head. Define true for a standalone head check and false for an intermediate ancestor, and set the field explicitly in boundary cases.

- **SPEC-GAP-27 — Uncertain settlement validation layer.** schemas/invocation.schema.json#/$defs/JournalEntry does not constrain released to zero for uncertain settlements. SPEC-01 §7 Step 8 lists no such invariant. `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` requires WIRE_MEMBER. Add an if/then to the schema so all Step 8 validators agree.

- **SPEC-GAP-28 — Malformed envelope without type.** `branch-wire-payload-not-dict` passes a scalar payload without a type. SPEC-01 §7 Step 6 prescribes WIRE_TYPE for missing type, while the case expects WIRE_MEMBER. Specify a pre-type malformed-envelope branch or change the expected outcome.

- **SPEC-GAP-30 — Nonce journal identifier for other messages.** schemas/invocation.schema.json#/$defs/JournalEntry requires invocation_id for auth and owner-command nonces. SPEC-06 defines it for invocations, while SPEC-03 §§5–6 use those nonce scopes for other envelopes. Cases `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` and `d14-b11-owner-command-durable-nonce-replay-across-restart` check replay but lack a golden head. Specify SHA256(JCS(triggering payload)) for these scopes and publish a golden head. This is the local derivation.

- **SPEC-GAP-31 — Additional child quota windows.** SPEC-01 §6.2 SL-WIRE-017 requires matching parent tuples and forbids an incompatible window counting mode. registry/constraints.json quota_windows defines grammars but no compatibility relation for an additional conjunctive counter. The constraints-and-schemas narrowing fixtures do not expose this boundary. Specify whether preserving calls/term and adding calls/seconds:60 narrows the parent; add paired fixtures. The local implementation preserves each parent tuple and its ceiling.

- **SPEC-GAP-33 — Historical malformed name fixture.** `branch-role-bad-history-value` labels the first update NAME_FIRSTUPDATE but supplies opcode 0x53 (NAME_UPDATE), as well as invalid JSON. SPEC-02 §3.2 requires consistent name operations before using the value. Replace the prefix with a valid NAME_FIRSTUPDATE encoding to isolate NAME_VALUE_INVALID.

- **SPEC-GAP-34 — Manifest fixture retrieval precedence.** `branch-manifest-hash-mismatch-only` supplies mismatched bytes under a name in inputs.manifests while chain.manifests contains the authentic bytes under their digest. SPEC-03 §4 permits matching bytes from any channel; RUNNERS §4.2 leaves the overlay precedence open. Specify the lookup keys and whether an explicit presentation suppresses the hash-addressed cache, or remove the valid copy in this negative fixture.

- **SPEC-GAP-35 — 520-byte name value error.** In `branch-name-value-over-520b` a PUSHDATA2 value is 528 bytes. SPEC-02 §3.2(1) caps the push grammar at 520 bytes, yet the vector expects NAME_VALUE_INVALID from the value layer. Define whether to parse a structurally valid larger data push before enforcing the SealLink 520-byte limit, and specify the first refusal.

- **SPEC-GAP-37 — Log heartbeat boundary and code.** SPEC-05 §§4.2, 5 and 6 require log freshness without assigning a uniform standalone refusal or specifying equality for each caller. `d11-release-heartbeat-stale-refuse`, `d11-release-heartbeat-exact-boundary-admit` and `d16-h03-heartbeat-max-blocks-credential-refuse` imply refusing strictly above heartbeat_max_blocks with CRED_WINDOW_CLOSED. State the comparison and refusal code for a nonterminal head. SPEC-05 §6 already exempts a permanent terminal head without handover.

- **SPEC-GAP-39 — Same registration under two guardian names.** SPEC-04 §§3.2–3.3 compares (name, registration) pairs. `branch-ward-duplicate-guardian-registration` assigns one registration outpoint to distinct names and expects GUARDIAN_INACTIVE. Define uniqueness for registration outpoints independently and reject ChainView assignments that bind one FIRSTUPDATE output to two names.

- **SPEC-GAP-40 — Nested assent errors.** SPEC-05 §2.2 distinguishes invalid coverage from WIRE_SIGNATURE. RUNNERS §4.4 does not specify how contract_assents translates individual assent refusals. `branch-contract-assents-invalid-member` expects CONTRACT_ASSENT_INVALID for an invalid signature. Publish an explicit propagation/mapping table for the aggregate verifier.

- **SPEC-GAP-41 — Voluntary rebind bundle member.** SPEC-04 §2.1 item 1 calls the list voluntary_rebinds, whereas RUNNERS §3.1 uses voluntary_rebind_bindings. Case `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit` uses the latter. Use voluntary_rebind_bindings in both normative definitions.

- **SPEC-GAP-43 — Fixture journal initialization.** RUNNERS §§2, 4.5 and schemas/runner-contract.schema.json leave journal internals open. `d11-bnd-cp-idempotent-same-seq-log-head-zero-writes` provides initial_entries without a journal position. Specify that reduced (kind, body) pairs are materialized in array order using the actual genesis commitment, positions and predecessor hashes, then define precedence versus supplied log_heads and closures. The local log verifier uses the array order.

- **SPEC-GAP-44 — Missing journal versus chain mismatch in federation.** RUNNERS §4.6 and SPEC-07 §3 leave the order of these two failures open. `d8-mk-2a-federation-wrong-network` omits the journal and presents a grant on a different network. It expects CHAIN_MISMATCH. Specify wire and network comparison before the mandatory runtime-context checks, and give each individual error a fixture.

- **SPEC-GAP-45 — Federation policy and peer input shapes.** RUNNERS §4.6 names policy and peer_ctx; schemas/runner-contract.schema.json accepts either with an unconstrained subschema. `d16-mut-federation-local-executor-mismatch-refuse` uses policy.local_executor, and `d12-mut-fed-role-changed-exact-rbh-admit` uses peer_ctx.peer_tier and policy.peer_min_tier. Define both objects with field types, the binding to the local executor, tier comparison and defaults.

- **SPEC-GAP-46 — Delimiters in quota-meter keys.** RUNNERS §4.6 describes qkey/actual_quota_usage without specifying a collision-free representation. `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile` uses kind|resource|unit|window. schemas/common.schema.json#/$defs/Quota permits a vertical bar in resource and unit. Define typed tuples for balances and measurements, or specify escaping. Add the distinct (resource, unit) pairs (a|b, c) and (a, b|c) to one test.

- **SPEC-GAP-48 — Block-window anchor for the session account.** SPEC-06 §2.2 item 2 binds own to the leaf and row to the parent. §5 adds session without naming its block-window anchor. The nearest multi-account case, `d9-b4-session-use-32-quotas-96-debits-admit`, does not cross such a boundary. Specify leaf.not_before_height for the session account and test an opening height distinct from both the leaf start and the next bucket. The local implementation uses the leaf start.

### LOW

- **SPEC-GAP-17 — X25519 low-order set.** SPEC-01 §4.1, registry/crypto-algorithms.json and schemas/common.schema.json X25519Pubkey64 refer to 12 low-order coordinates. Wire fixture `x25519_low_order_rejects` includes five canonical low-order values plus noncanonical encodings. Define rejection by canonical encoding followed by an all-zero shared-secret check with a specified clamped scalar, or enumerate all canonical rejected u values. Keep high-bit and range tests separate.

Additional witnesses for GAP-04 include `d11-release-eternal-0x09-admit`, `d7-obj-notary-standalone-admit` and `accept-0x0b-retired-key-a-before-cutoff-admit`. In `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`, chain.blocks lacks the checkpoint transaction's block hash. In `d14-b12-0x14-opreturn-at-vout1-refuse`, opreturns[0] omits value_sat required by ChainViewOpReturn. For GAP-29, `d7-r1a-two-phase-late-receipt-restart-idempotent-admit` also omits the funding prevout for its seal creation, which prevents establishing Phase 1 before post-crash behavior can be tested.
