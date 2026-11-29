# SealLink draft.16 — independent Rust conformance audit

**Disposition: partial implementation; not conformant to the complete protocol.** The three direct suites and the two dispatched suites measure different things. In particular a wire-valid envelope, a valid SPV branch, and a successful authority decision are not interchangeable. [RESULTS.json](RESULTS.json) gives an outcome for every suite and the actual failure diagnostic for every nonmatching case. The Rust CLI returns nonzero when any check fails.

**Base and provenance.** The branch starts at `5a33f315939b85a7c750747fd039f48c3cbe2cb9`. Protocol implementation was assigned to fresh workers without the preceding draft.15 review transcript. The coordinator, who did conduct the earlier review, supplied build, test-driver, packaging and reporting glue. Git's branch-creation command automatically printed the base subject to the coordinator; the protocol authors were not given it. This is segregated implementation, not a claim that the coordinator has never seen an earlier reference implementation or that the Git subject was never displayed. Neither reference verifier nor generator was used in these checks. [AUDIT-INPUTS.sha256](AUDIT-INPUTS.sha256) identifies the 48 authorized inputs. Final execution used an isolated input export, with locked Cargo dependencies, and compared results after computing decisions. The crate can also be run from this repository via [README.md](README.md).

## Measured results

| Vector suite | Counting unit | Pass | Fail | Total |
|---|---|---:|---:|---:|
| `wire-jcs-and-hashes.json` | direct fixture assertions | 92 | 0 | 92 |
| `ledger-scripts-and-opreturn.json` | direct fixture assertions | 68 | 0 | 68 |
| `constraints-and-schemas.json` | direct fixture assertions | 42 | 0 | 42 |
| `refusal-coverage-matrix.json` | published runner cases | 47 | 43 | 90 |
| `security-conformance.json` | published runner cases | 540 | 859 | 1399 |
| `trace-01-mail-offline-revoke.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-02-guardian-succession-assent.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-03-delegation-pool-single-use.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-04-agent-guardian-intake.json` | end-to-end trace | 0 | 1 | 1 |

Each published security/matrix case is dispatched, including identical-looking cases in different suites. An unsupported operation, an unmet prerequisite or a missing postcondition is a failure, not a fabricated protocol refusal or an ignored test. No suite is excluded. The direct suites group tightly related byte assertions under a single fixture result (e.g. one compiled script fixture tests both the witness script and its output script). Each sequential trace is counted once end-to-end: recomputing its hashes or confirming an individual expected refusal cannot make an incomplete trace pass.

**Direct ledger suite:** every assertion passed for its supplied inputs, with no unresolved convention needed for those inputs. The script/OP_RETURN encoders, signature-number pushes, authenticated batch paths, a tampered proof and three archival retargets were exercised. The P2A outputs and relay-policy constants are byte/value checks, not tests against a live node. Nonempty AuxPoW branches and continuation checkpoints are separate cases. The other two direct suites also passed; their reported assumptions still matter when interpreting what those tests establish.

**Two independently checkable examples.** The origin anchor for `disposer-rotation-with-new-vacant-admits` has confirmed_height 749000 and no block_hash; a verifier cannot demonstrate active-chain membership from that input. The unchanged Draft 2020-12 JournalEntry schema accepts the object in `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse`, whereas the case expects WIRE_MEMBER. An independent schema-only check confirmed this. Neither example justifies treating all other failures as spec defects.

**Remaining work.** The runner is an audit prototype. See the per-runner table and diagnostics for gaps in authority, governance, stateful effects, replay, optional modules and fraud proofs. Where inputs have insufficient ledger proof, the implementation does not synthesize block hashes, confirmation history, authenticated journal entries or receipts. This restricts what can be shown about later stages: supply the missing evidence and re-run those cases to distinguish further implementation defects from further specification defects. No claim of production custody, persistent external witness, live Namecoin validation or full Rust/Go interoperability is made.


**Execution evidence.** All 14 Rust library controls and both additional contract tests passed. The aggregate conformance test failed and Cargo returned 101; the result-export CLI returned 1. Internal replay checks, not additional passing end-to-end traces: trace-01 8/12 replay checks passed, trace-02 6/17 replay checks passed, trace-03 8/20 replay checks passed, trace-04 8/11 replay checks passed. For the 385 checkpoint targets audited across dispatched fixtures (135 distinct txids), only two established active-block membership and none also established a matching, explicitly indexed zero-value checkpoint output. Of 89 targets in the fraud runner and 14 in the credential runner, zero met both prerequisites. On the Tier-2 page suite, 57 of 78 verdicts were independent of disputed inputs; 20 depended on sibling-byte order, and one required the omitted AuxPoW slot calculation.

## Coverage by dispatched runner

The two dispatched suites use the same implementation. Counts include all cases, including unsupported paths and unresolved evidence. A matching case does not establish complete coverage of that runner.

| Runner | Security matched / total | Matrix matched / total |
|---|---:|---:|
| `artifact_ticket` | 13/42 | 1/2 |
| `assent` | 21/73 | 1/3 |
| `auth_challenge` | 32/48 | 3/3 |
| `auth_upgrade` | 8/18 | — |
| `bearer_session` | 9/13 | 2/2 |
| `cert_entry_proof` | 9/12 | — |
| `chain_obs` | 32/32 | — |
| `commit_edge` | 1/26 | — |
| `continuity` | 2/2 | — |
| `contract_assents` | 4/6 | — |
| `credential` | 4/42 | 1/4 |
| `federation` | 24/53 | 0/1 |
| `historical_rereg` | 0/1 | — |
| `init_verifier` | 1/1 | — |
| `invocation` | 33/176 | 22/49 |
| `issuer_role` | 1/4 | — |
| `journal_cas_fence` | 1/1 | — |
| `journal_entry_wire` | 4/4 | — |
| `log_checkpoint` | 14/67 | 1/1 |
| `log_fraud` | 1/46 | — |
| `member_entry_proof` | 4/10 | — |
| `migration` | 37/44 | 1/1 |
| `multi_step_journal` | 1/16 | — |
| `name_resolve` | 51/61 | — |
| `notary_act` | 6/27 | 0/1 |
| `opreturn_decode` | — | 1/1 |
| `origin_status` | 14/205 | 1/7 |
| `owner_command` | 3/24 | 0/1 |
| `raw_wire` | 95/100 | — |
| `release` | 3/14 | — |
| `replay_journal_tamper` | 4/4 | — |
| `restart_recovery` | 0/3 | — |
| `script_parse` | — | 1/1 |
| `seal` | 3/4 | — |
| `session_lifecycle` | 5/48 | — |
| `set_entry` | 4/10 | — |
| `sibling_rows_replay` | 0/2 | — |
| `single_use_anti_dos` | 0/1 | — |
| `single_use_seal` | 6/7 | — |
| `statement` | 24/47 | — |
| `termination` | 4/14 | — |
| `tier2_name_history` | 57/78 | — |
| `two_phase_commit` | 0/7 | — |
| `verdict` | 5/6 | — |
| `wire_raw` | — | 12/13 |

### Module selection (security suite)

| Module | Matched | Failed | Total |
|---|---:|---:|---:|
| artifact-notarization | 69 | 51 | 120 |
| bearer-sessions | 14 | 46 | 60 |
| core | 377 | 704 | 1081 |
| federated-screening | 23 | 30 | 53 |
| service-migration | 36 | 7 | 43 |
| webauthn-fido2 | 21 | 21 | 42 |

## Ranked findings and assumptions

BLOCKER means the supplied artifacts cannot establish a required interoperable decision. HIGH can change a verdict, persistent state or a trust decision. MEDIUM changes input interpretation or interoperability in a narrower case. LOW identifies a scope or naming issue. Missing implementation by itself is not a SPEC-GAP.

### BLOCKER · CHAIN-01 — Active-block evidence missing (SPEC-02 §2.2, §4(2); ChainViewTx)

Of 8,181 top-level confirmed transaction appearances in security snapshots, 6,840 omit `block_hash` (1,139 cases); matrix snapshots omit it in 316 of 321. For example the 0x09 transaction in the first security origin input supplies only height and frame. Height alone cannot check `blocks[block_hash] == confirmed_height` or distinguish a transaction confirmed in an orphan at the same height. Make block_hash mandatory for confirmed transactions, populate the corresponding active blocks, and specify the refusal for unavailable corroboration; alternatively explicitly define what authenticated attestation replaces it in the harness.

Fixture: `disposer-rotation-with-new-vacant-admits; all 4 trace files`.

### BLOCKER · SPV-01 — AuxPoW slot and byte conventions

PROFILE-artifact-v1 §3.1 names `GetExpectedIndex` without giving the LCG constants, modulo-2^32 wraparound or byte order for chain and coinbase branch strings. `schemas/profile-artifact.schema.json#/$defs/AuxPowProof` describes branches as hashes, and `wire-jcs-and-hashes.json#/artifact_and_log_primitives/auxpow_parent_is_auxpow_reject` has empty branches (so cannot distinguish the conventions). Patch: spell out the two iterations of the upstream 32-bit LCG around the addition of chain ID, specify byte order of supplied hashes, folded roots and coinbase commitment, and publish the intermediate slot calculation for the existing accepted proof and rejected neighbors.
  AuxPoW scope clarification: the sole nonempty-chain-branch acceptance fixture in the dispatched suite is `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit`; the runner does not assert a matching verdict for an unspecified slot function. Empty branches have one slot (zero), independent of nonce. This is distinct from the ordinary Bitcoin consensus use of little-endian serialized outpoints and conventional displayed txids/block hashes.

Fixture: `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit`.

### HIGH · ASSENT-01 — Ward assent anchor preimage (SPEC-05 §2.2(3) vs registry/opreturn-actions.json actions 0x01/0x02 and SPEC-02 §5.3)

The ward-assent rule permits 0x01/0x02 committing `content_addr(assent/1)`; registry 0x01 defines the commitment as `typed_digest(seallink-issuance/1)` with a mandatory grant ID, and 0x02's registry description restricts leaves to root grants. Specify the allowed second commitment context, its preimage and discrimination for both actions (including whether signed-form assent uses the raw digest as a batch leaf), or assign a dedicated assent action. This changes which evidence authenticates a historical ward signature.

Fixture: `trace-02-guardian-succession-assent / assent_verdicts`.

### HIGH · CHAIN-02 — General frame amount, beyond Ledger 5 (SPEC-02 §5.2)

A scalar `opreturn_hex` carries script only, while the frame must have zero value. This also affects name-history 0x0b, 0x13, grant 0x01, origin 0x09, etc. Replace scalar-only anchors with `opreturns:[{script_pubkey_hex,value_sat,vout}]` everywhere, or define a normative, independently authenticated amount attestation. A scalar hint is usable when corroborated by the actual output and amount; zero must not be synthesized.

Fixture: `trace-02-guardian-succession-assent / origin_anchor_txid`.

### HIGH · CONTRACT-02 — distinguish a signed termination statement from a witnessed closure

SPEC-05 §2.3 makes an on-chain seal spend authoritative regardless of whether it contains a signed statement. RUNNERS §4.4 makes `spend_txid` optional; `security-conformance.json/d13-m10-termination-by-contract-arbiter-admit` omits it, whereas `d7-obj-termination-party-signed-0x08-admit` supplies a transaction with neither observed inputs nor a block hash nor an indexed zero-value frame. Patch: define the no-spend outcome as authentication of the off-chain document only, without a contract closure, and include the complete observed seal prevout, spending input, frame amount and active-block association in the spend-backed case.

Fixture: `d7-obj-termination-party-signed-0x08-admit`.

### HIGH · JOURNAL-01 — Non-invocation nonce entries require an invocation_id

SPEC-03 §2/§5 requires durable owner-command and auth nonce consumption. schemas/invocation.schema.json#/$defs/JournalEntry requires body.invocation_id even when scope is auth, assent, owner-command, or session-open; the relevant domain object has no such field. Affected: bnd-auth-challenge-ttl-exact-120-admit and d13-c2-auth-salted-bip340-audience-admit. Proposed patch: define the field for all scopes as SHA256(JCS(request.payload)) or rename it to request_id with that definition. The helper accepts an explicit caller-derived request ID and never uses a random ID.

### HIGH · JOURNAL-02 — Snapshot initialization and partition inputs are underspecified

SPEC-06 §6 partitions a journal by (network, genesis) and fences writes against an external witness; RUNNERS.md §4 uses FencedJournal.from_dict on an untyped fixture and the journal primitives often carry only journal_id, not the partition or witness. Affected: d8-g7-11-concurrent-writer-cas-fenced-journal-fenced and d8-r1-3-journal-entry-64-lines-within-65536b-admit. Proposed patch: define a JournalSnapshot ABI distinguishing initializing a fresh local+witness pair at c(0) from reopening persisted entries, with network, genesis, local/witness heads, tokens, readability flags, receipt blob encoding, and pending completion. This prototype initializes a fresh test register for explicit append/fence tests; explicit restart requires a supplied witness head by default. In-memory test state does not demonstrate physical durability or separate backup domains.

### HIGH · LOG-01 — lost output index and value for checkpoint anchors

SPEC-05 §6.2 requires the unique zero-value `0x14` output at vout 0. `conformance/schemas/chainview.schema.json#/$defs/ChainViewTx` permits a free-standing `opreturn_hex` without vout or amount; `ChainViewOpReturn` requires the amount but makes vout optional. The positive `security-conformance.json` log checkpoint case with `replay_restart_check: true` supplies only `opreturn_hex` and `outputs["1"]`, so an independent verifier cannot prove either the position or zero value. Patch: carry explicit indexed outputs (including script and amount) in fixtures and require the adapter to populate them, or specify and test a trusted canonical shorthand with explicit expansion; reject contradictory duplicate representations.

Fixture: `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`.

### HIGH · RUN-01 — RUN-RESULT

RUNNERS.md §4 “Return convention” includes `commit_edge` and `two_phase_commit` in the runners said to return ADMIT when all substeps and postconditions pass. In `d8-r1-2-commit-result-conflicting-receipt-refuse` a correctly rejected conflicting commit should make the test pass, yet the runner must expose REFUSE/INVOKE_REPLAY. In `d7-r1a-retry-while-unsettled-returns-uncertain` the required top-level result is UNCERTAIN; there is no failing substep. The case records don't carry separate want_* assertions for these implicit operations. Specify per runner which operation's verdict is returned, which denials are expected assertions, and where a harness assertion failure is reported separately from a protocol refusal.

Fixture: `d8-r1-2-commit-result-conflicting-receipt-refuse; d7-r1a-retry-while-unsettled-returns-uncertain`.

### HIGH · SERVICES-01 — Witness stack does not establish funding prevout script version

SPEC-02 §5.1 and SPEC-07 §3 require *every* creation and anchor input to spend native SegWit v0. In federation-contour-a-p256-l2-admit the seal-creation input references a txid absent from ChainView.txs and supplies no prevout script witness annotation. A witness-shaped stack and empty scriptSig alone cannot prove the spent output was a v0 program. The same limitation affects session backing grants. Proposed patch: include authenticated funding prevout scriptPubKey for every required input (or an explicitly trusted ChainView validation attestation with a specified scope); add a non-v0 prevout counterexample beside the positive control.

### HIGH · SERVICES-02 — No authoritative policy source for migration holder assent

SPEC-07 §2.2(4b) requires verified assent and exact holder binding; SPEC-05 §2.2 & SPEC-01 §4.2 assign contract assents to contract.parties[].signing_policy. A migration has no contract party or signing_policy. The registry identifies the holder as party but does not select link.grant, owner_policy, a manifest key, or another authority. Affected: d8-2a-migration-activate-full-proofs-admit. Proposed patch: specify the current authenticated autonomous holder's signing role and authorized height, require comparison before admission, and provide wrong-but-valid holder-role and ward vectors. This implementation can verify the envelope, binding and proof prerequisites, but refuses to announce activation from a guessed holder key.

### HIGH · SERVICES-06 — Signed session extensions reference a not-yet-minted session ID

SPEC-06 §5(1) requires a fresh session_id and CSPRNG token at open. RUNNERS.md session_lifecycle defines __FROM_OPEN__ for an unsigned bearer token, but fixtures such as d7-obj-session-open-full-lifecycle-admit already contain signed extend/close payloads with fixed session_id; replay cannot substitute a new ID without breaking signatures. Proposed patch: define fixture-only entropy injection *before* signing, with explicit test entropy for ID/token and a typed subsequent-token reference, or test extend/close separately with an authenticated preexisting session. Never accept caller-supplied fixed tokens in production minting.

### HIGH · SERVICES-07 — Valid migration acceptance vector uses the forbidden signing role

SPEC-03 §3 statement table requires link.grant (only) for migration-accept, whereas SPEC-07 §2.2(4d) only calls it “dest_executor-signed”. In d8-2a-migration-activate-full-proofs-admit the signed statement's policy equals the confirmed destination manifest service.receipt_key and differs from the destination's confirmed link.grant. Checking the explicitly specified authority yields WIRE_SIGNATURE. Proposed patch: select one authority in both sections, regenerate the positive fixture and include a valid wrong-role cross-signature as a negative control.

### HIGH · SPV-02 — checkpoint carry across a Namecoin retarget

PROFILE-artifact-v1 §3.1 computes a late-era mainnet target at boundary H using time at H−2017. For the next retarget, validators must retain the current boundary's *preceding* header time, not the boundary header’s time. PROFILE-artifact-v1 §3 and `schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint` define a single `epoch_start_time` without a precise transition/sampling rule. `security-conformance.json` runner `tier2_name_history`, and the three independent archival retarget fixtures, do not demonstrate checkpoint carry across two adjacent late-era retargets. Patch: define the exact ancestor height for the active epoch, how its time changes at the boundary and how to seed a checkpoint on the boundary; add adjacent-page vectors.

Fixture: `tier2_name_history / expect_next_header_checkpoint`.

### HIGH · SPV-03 — transaction inclusion proof JSON byte order

PROFILE-artifact-v1 §3 items 2–5 specify which txid/wtxid and pairs to hash, but `schemas/profile-artifact.schema.json#/$defs/SegWitNameUpdateProof` only constrains the four sibling arrays to lowercase `Hex64`. Bitcoin raw transaction/header serialization is well defined; a standalone hash string in these custom JSON arrays might be SHA256d digest bytes, or the reversed, conventional displayed txid/hash. These conventions are not equivalent for intermediate nodes, and BIP-141 does not standardize these JSON fields. `d11-tier2-spv-p2wpkh-low-s-admit` exercises the difference. Patch: state that all four sibling arrays use display order and are reversed to serialized digest bytes before pair hashing, with a contrasting raw-order case. The strict audit evaluates the page under both defensible interpretations and only reports a determined result if they agree; the canonical-name/ledger suite is unaffected.

Fixture: `d11-tier2-spv-p2wpkh-low-s-admit`.

### HIGH · TRACE-01 — TRACE-PATCH

`vectors/RUNNERS.md §1` calls traces 01–04 sequential but defines no merge/replacement or deletion semantics for `chain_patch`. Trace 01 step 3 contains a one-entry `txs` map against three starting entries; trace 04 step 3 contains two entries against twelve starting entries. Replacing the map discards untouched evidence; recursively merging every field can retain obsolete transaction fields. These algorithms give different subsequent snapshots from exactly the same input. Proposed patch: prescribe RFC 7396 or a closed patch schema with explicit upsert/replace/delete by object type; publish the post-step snapshot hash for each nonempty patch. Any provisional merge convention is an audit assumption, not evidence of interoperable trace execution.

Fixture: `trace-01 step 3 and trace-04 step 3`.

### HIGH · WIRE-01 — Wire-only signatures lack authority inputs

SPEC-01 §4.2(4–5) requires comparing every signature policy with authenticated external state, including slot resolution, while SPEC-01 §7 Step 9b(4) and RUNNERS.md §4 raw_wire provide only the envelope. Affected vectors: wire-jcs-and-hashes/device_signature_algorithms and accept-receipt-max-32-quotas-64-settlements-admit. Cryptographic envelope checks can be computed; authority cannot. Proposed patch: explicitly label raw_wire a structural/cryptographic intermediate result and require domain entrypoints to pass independently resolved policy, presence and slot records before reporting authorization.

### HIGH · WIRE-03 — Origin domain checks in the wire runner

SPEC-01 §7 Step 9b lists the complete ordered wire passes and assigns guardian/origin consistency to domain verifiers; SPEC-04 §2/§3 requires seal outpoint and role consistency. raw_wire has neither ChainView nor the domain runner. Cases d7-g09-origin-duplicate-seal-outpoint-refuse and d7-g09-origin-recovery-seal-script-mismatch-refuse exercise origin checks absent from the wire pipeline. Proposed patch: place the intrinsic outpoint/distinctness and recovery-script checks at a specified wire stage, or move these cases to the origin runner with domain context.

### HIGH · WIRE-05 — Malformed payload container precedence

SPEC-01 §7 Step 6 says a missing/unregistered type precedes Step 8 schema/member failures. In branch-wire-payload-not-dict, {"payload":1,"signatures":{}} has no type but the published refusal is WIRE_MEMBER. Proposed patch: explicitly perform a payload-object check at type extraction, before missing-type detection, or change the fixture. This implementation follows the written pipeline (WIRE_TYPE).

### HIGH · WIRE-06 — Uncertain settlement schema permits funds to be released

SPEC-06 §4/§6 conservatively charges uncertain effects, but schemas/invocation.schema.json#/$defs/JournalEntry permits a settlement with body.outcome="uncertain" and released!="0". SPEC-01 §7 Step 8 enumerates four extra invariants and does not include this case. Affected: d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse and d16-mut-journal-uncertain-settlement-released-nonzero-refuse. Proposed patch: add if/then on settlement.body to require settlements.items.properties.released.const = "0" for uncertain outcomes; otherwise an ordinary Draft 2020-12 validator cannot return the requested WIRE_MEMBER.

### MEDIUM · ALG-01 — executor semantics in a direct wire fixture

RUNNERS §1 describes `negative_semantic_fixtures` as Step 9a/9b, but `grant-terms-text-on-mechanical-mail` requires a domain decision from SPEC-06 §1.5/§4 Step 11c. No executor or selected action is supplied. All capabilities in this concrete fixture are mechanical according to `registry/actions.json`, so the domain result follows without changing raw wire behavior. Patch: explicitly dispatch a post-wire mechanical grant check and specify the selected action for mixed cognitive/mechanical grants.

Fixture: `grant-terms-text-on-mechanical-mail`.

### MEDIUM · CONTRACT-01 — Moderation chain errors (SPEC-05 §3, RUNNERS §4.4 verdict)

The previous verdict must match and ordinals form a chain; the registry has no verdict-specific refusal, and neither entry assigns a code to a signed ordinal-2 verdict with a valid signature and the wrong previous verdict ID. Specify the exact refusal for missing/mismatched previous verdicts, grant/contract binding, rules hash and moderator-policy mismatches in an ordered verification procedure.

Fixture: `d7-obj-verdict-ordinal2-broken-chain-refuse`.

### MEDIUM · CONTRACT-03 — moderator chain depth and anchor scope

SPEC-05 §3 prescribes chained ordinals and predecessor IDs; RUNNERS §4.4 gives only one `prev_verdict` and an optional `anchor_txid`. A checkpoint-free proof of the chain back to ordinal 1 is unavailable for ordinals above 2; a `0x03` granted-seal spend is also not independently bound to a specific grant outpoint by the supplied `contract` and `verdict.grant_id`. Patch: specify whether this runner proves only one signed link and frame inclusion, or supply the prior chain/trusted head and the committed grant/UTXO for the stronger claims. Include both single-link and targeted spend tests.

Fixture: `d7-obj-verdict-ordinal2-chained-admit`.

### MEDIUM · JOURNAL-03 — Receipt authority on isolated restart

SPEC-06 §2.2/§6 requires restoring verified signed receipts: an authenticated journal hash pins the retained bytes, but the replay_journal_tamper ABI supplies no pinned executor policy or original authenticated grant for rechecking signer authority on restart. Affected scope: d10-l9-replay-tampered-uncertain-nonzero-released-refuse (no valid receipt-store positive control). Proposed patch: specify whether the witness-anchored receipt hash attests to prior successful authority checks, or require the executor key/chain context in the replay ABI. Reconstruction verifies content addressing, wire signatures and reservation/receipt line identity; independent historical authority requires domain input.

### MEDIUM · LOG-02 — checkpoint leaf input identity

SPEC-05 §6.2 (three roots, checkpoint leaf) requires an unsigned payload object ID, while `wire-jcs-and-hashes.json#/artifact_and_log_primitives/rfc9162_checkpoints_tree/checkpoint_content_addrs` names its inputs as signed content addresses. Both are 32 bytes; the vector supplies no envelopes from which to distinguish them. Patch: rename the fixture input to `checkpoint_object_ids`, and include one signed checkpoint with unequal ID and content address to exercise the distinction. The primitive runner treats the supplied 32-byte inputs as already computed IDs; it cannot verify their provenance.

Fixture: `wire-jcs-and-hashes / rfc9162_checkpoints_tree`.

### MEDIUM · SERVICES-03 — Staging does not carry bytes to verify export item hashes

SPEC-07 §2.2(1) says to copy hash-checked holder data but the closed MigrationExportBundle contains only the inventory metadata. There is no blob storage argument in RUNNERS.md §4 migration. Affected: d8-2a-migration-stage-zero-writes-admit. Proposed patch: label the stage runner as inventory/preflight authorization only, or define a content-addressed blob map and verify bytes and lengths.

### MEDIUM · SERVICES-05 — Screening data classification and policy ABI are not bound

SPEC-07 §3 requires zero PII, no mutation tools and explicit per-peer quotas; RUNNERS.md federation accepts untyped policy and peer_ctx. Neither the registry nor the three release profiles classify a mail/read result as “zero PII”, identify which counter is per-peer, or specify peer_policies/peer_min_tier semantics. Affected: branch-fed-screening-untrusted-peer and d12-mut-fed-role-cred-issuer-closed-above-tip-admit. Proposed patch: publish a closed local policy schema, authenticated peer input, data-classification boundary and exact per-peer debit/authorization test. Positive screening authorization should not certify control of undisclosed result content.

### MEDIUM · SET-01 — publisher ordering on set slot collision

SPEC-03 §3.1 item 1 gives `slot(entry,ctr)` and instructs the publisher to skip occupied slots, without fixing the order in which distinct entries compete for a slot. The three nonempty `wire-jcs-and-hashes.json#/artifact_and_log_primitives/salted_set_merkle_construction` vectors each have one real entry and cannot disambiguate. Patch: if a deterministic construction from an unordered set and seed is required for the golden runner, order entries by unsigned leaf digest, specify duplicate handling, and add a two-entry collision fixture. If only wire proof verification is normative, explicitly define the fixture’s ordered entry array as the input to the chosen publisher algorithm.

Fixture: `wire-jcs-and-hashes / salted_set_merkle_construction`.

### MEDIUM · WIRE-02 — Standalone multiline clauses have no type discriminator

SPEC-01 §1 SL-WIRE-005 allows LF in standalone ClauseObject.text but forbids LF in all untyped objects. Both {"text":"a\\nb"} cases have identical bytes. Affected scope: clause_commitment (only a single-line fixture) and jcs-multiline-lf-allowed. Proposed patch: define a separate parse_exact_schema entrypoint permitting LF at ClauseObject.text only when the caller binds that closed schema; strict generic JCS grants no exception to untyped input.

### MEDIUM · WIRE-04 — No interoperable depth limit for CBOR and client JSON

SPEC-01 §4.1 requires a “bounded-depth CBOR map” but does not specify the bound; its separate I-JSON clientDataJSON rules do not say whether the wire document's depth limit applies. Affected scope: owner_command_fido2_es256 and owner_command_fido2_eddsa, neither of which exercises the limit. Proposed patch: state numeric bounds and depth counting separately for extension maps and clientDataJSON, with exact-limit and one-past vectors. This prototype limits extension CBOR to 16 and client JSON containers to 64.

### MEDIUM · WIRE-08 — Canonical NIP-19 locator fixture has a bad checksum

SPEC-01 §7 Step 9b(2) and registry/locator-schemes.json require a NIP-19 Bech32 entity in nostr: URIs. d13-c2-card-avatar-and-links-admit uses an npub with an invalid Bech32 checksum (the IPFS CIDv1 in the same card decodes correctly). A strict implementation returns WIRE_STRING. Proposed patch: regenerate the npub from the intended 32-byte public key using Bech32, retaining a separate refusal fixture with the current URI.

### LOW · ORIGIN-01 — Origin bundle field spelling (SPEC-04 §2.1(1), §6.1 vs RUNNERS §3.1)

Presentation-container prose lists `voluntary_rebinds?`; the canonical runner ABI names `voluntary_rebind_bindings[]`. For example a presenter following §2.1 could provide a valid successor under a field the verifier never consumes. Replace the former with `voluntary_rebind_bindings?` and reference the single canonical bundle field definition throughout.

Fixture: `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit`.

### LOW · SERVICES-04 — Runner mode table names a fence operation absent from the call contract

RUNNERS.md §2 says migration mode is "fence" or "activate"; SPEC-07 §2.2 and MigrationExportBundle distinguish "stage" and "activate". Fencing is a separate source-side operation with no local persistence ABI. Affected: d8-2a-migration-stage-zero-writes-admit, d8-mk-2a-migration-unknown-mode-refuse. Proposed patch: change the runner enum to stage|activate and define a separate source-fence command if needed.

### LOW · WIRE-07 — Journal commitment reference entries omit hash-linked fields

SPEC-06 §6 requires the full schema-validated entry_n, including type, journal_id and prev_commitment, inside c(n). Both journal_commit_vectors.steps[].entry (step-1-closure, step-2-nonce) omit those fields. Proposed patch: either mark these as hash-primitive-only byte fixtures that cannot be appended or replayed, or supply full entries and recompute the golden hashes. This implementation reports primitive hash checks separately from journal acceptance.

### LOW · WIRE-09 — Direct FIDO2 primitive vectors do not carry module tags

CONFORMANCE.md §1.1 assigns untagged cases to core and requires core-only by default; RUNNERS.md §1 calls the direct primitive suite a test of WebAuthn/FIDO2. wire-jcs-and-hashes/device_signature_algorithms/{owner_command_fido2_es256,owner_command_fido2_eddsa} have no module tag and carry otherwise valid optional signatures. Proposed patch: supply explicit enabled_modules on these primitive fixtures, or distinguish standalone algorithm tests from profile admission tests. For these direct positive algorithm demonstrations only, the harness exercises the named algorithm with its module enabled.
