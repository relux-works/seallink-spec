# SealLink draft.18 independent Go conformance audit

**Freeze decision — NO.** Traces 02 and 03 each require a result that conflicts with the authenticated ledger evidence supplied by the published fixture. Either conflict alone prevents a zero-waiver pass.

## Scope and provenance

The target is commit `4522c4baa63ca309034258e32f49db1fb4e2ef15`, tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee`. This update reuses our own Go clean-room implementation at `af41b313c27f82c07da61cc01ffe3e6ffe167320`, whose parent and original spec base is `42cffe8ab9d2e207ffaab8b6b9e406068df43995`. The target tree had no existing files under `cleanroom-impl/go/`.

The protocol inputs were SPEC-00 through SPEC-07, the mail, agent and artifact profiles, CONFORMANCE.md, the JSON registries and release schemas, the ChainView schema, RUNNERS.md and the nine published JSON suites. No reference Python or other auditor's branch was used. Tests use the declarative ChainView, an in-process journal witness and actual Go signature verification. Production RPC observation, external durable storage, live regtest and comparison to a second language are outside the evidence of this run. See `CONFORMANCE.md:44–60` for the distinction.

## Measured results

| Suite | Pass | Fail | Unimplemented | Total |
| --- | ---: | ---: | ---: | ---: |
| `wire-jcs-and-hashes` | 92 | 0 | 0 | 92 |
| `ledger-scripts-and-opreturn` | 62 | 0 | 0 | 62 |
| `constraints-and-schemas` | 42 | 0 | 0 | 42 |
| `refusal-coverage-matrix` | 51 | 39 | 0 | 90 |
| `security-conformance` | 1132 | 630 | 0 | 1762 |
| `trace-01-mail-offline-revoke` | 1 | 0 | 0 | 1 |
| `trace-02-guardian-succession-assent` | 0 | 1 | 0 | 1 |
| `trace-03-delegation-pool-single-use` | 0 | 1 | 0 | 1 |
| `trace-04-agent-guardian-intake` | 1 | 0 | 0 | 1 |
| **All nine** | **1381** | **671** | **0** | **2052** |

All 1852 published dispatched envelopes were submitted to their runner-specific schemas. 0 invalid envelopes were found. The security suite uses 43 runner names and the refusal matrix uses 15. Each identifier appears exactly once within its suite. The direct counts count individual primitive assertions. The harness skips zero cases.

The two dispatched suites have closed conditional case contracts in `schemas/runner-contract.schema.json:1520,2487,5740–5815`. The harness validates every case before dispatch. The remaining seven suites have separate direct and trace formats in `vectors/RUNNERS.md:213–254`. The harness evaluates their published primitives, wire schemas, trace objects and journal assertions. An incomplete operation, invalid case, wrong first refusal or failed postcondition cannot pass. Composite operations stop at the first divergence. One trace row is one end-to-end verdict.

## BLOCKER

1. **Trace 03 creates two active blocks at height 750110.** Its initial map records the first hash at `vectors/trace-03-delegation-pool-single-use.json:1034`. The confirmation patch adds the second without deleting the first at lines 1010–1018. Recursive merge retains both entries under `vectors/RUNNERS.md:247–253`. The next expected crash-path reservation requires ADMIT at `vectors/trace-03-delegation-pool-single-use.json:293–369`; the bijection in `spec/SPEC-02-ledger-and-names.md:67` requires the observation to fail. Replace the stale mapping and update the tip and observation records coherently, or confirm the spend in the existing block.
2. **Trace 02 withholds the recovery-cancellation transaction.** The branch depends on a confirmed, owner-authored `0x10`. The two branch snapshots carry a scalar name-update hint for transaction `475d62a215…` at `vectors/trace-02-guardian-succession-assent.json:1191,1218,1920,1947`. Neither branch materializes its funding, witness and indexed output. An observer cannot verify the amount, uniqueness or construction. The cancellation expected at line 1811 conflicts with `spec/SPEC-02-ledger-and-names.md:190–202,247` and `conformance/schemas/chainview.schema.json:191–201`. Supply the complete transaction and its active-chain funding. The Go trace checks the guardian transitions, assents and co-tenant coverage before reaching this point.
3. **Some expected admissions spend outputs confirmed in the future.** In `vectors/security-conformance.json:190737`, credential anchor `727fe02c…` confirms at 745000 and spends funding at 749981. In the termination case at line 962446, the contract seal is created at 749500 (lines 962759–962765) from funding at 749981 (lines 962782–962785). These histories cannot support admission under `spec/SPEC-02-ledger-and-names.md:67,193–197`. The case ledger below identifies other affected fixtures. Regenerate heights, block membership and dependencies together.
4. **An off-chain validity flag gates a later on-chain voluntary rebind.** `spec/SPEC-04-origin-and-guardianship.md:235–240` promises a common active tuple and clears `awaiting_activation` solely on chain. Lines 231, 240 and 244–250 make the next `0x13` conditional on `active_binding_invalid`, whose value can require the preceding off-chain B₂ opening. After a valid Step 3, two observers with identical chain data can have different knowledge of that flag. The Go verifier fails closed when the opening is necessary. Specify a chain-only transition predicate or an explicit unknown state and its effect on subsequent transitions. The no-Step-3 control is a separate, decidable case.
5. **A positive batch grant lacks authenticated evidence for its sibling linkage exemption.** `spec/SPEC-02-ledger-and-names.md:195–197` permits same-block linkage from each authenticated batch leaf, and requires every other funding prevout to be earlier. `vectors/security-conformance.json:1105658` presents one grant and a sibling digest. `schemas/common.schema.json:727,756` defines a membership path. That path authenticates the presented leaf but does not reveal the sibling's seal outpoint. A verifier cannot decide whether the other same-height input is a linkage input. Supply the relevant opening or define a proof binding each exempt input to a batch leaf.

## HIGH

1. **Scalar commitment placeholders preempt later refusal, log and rebind tests.** In `vectors/security-conformance.json:12982,13508–13509`, a grant issuance has `outputs: {}` and only a scalar hint. The expected denial occurs after the required frame check in `spec/SPEC-06-grants-and-delegation.md:161–163`. The new withheld-B₂ case likewise has empty outputs for the proposal, origin and binding at `vectors/security-conformance.json:1156010–1156011,1156030–1156031,1156116–1156117`. The stateful peaks, count and predecessor-equivocation fixtures lack indexed vout zero at lines 1146702, 1147305 and 1152456/1152480. `spec/SPEC-05-contracts-and-credentials.md:155,169–176` requires the authenticated checkpoint before declaring durable compromise. Publishing complete indexed frames lets each test reach its intended check. Separate signed Go controls exercise the missing semantics.
2. **Historical assent scalars have no authenticated anchor.** The positive boundary fixture supplies height 749990 and time 1795210000 at `vectors/security-conformance.json:1152717–1152721`. Its transactions at lines 1152988–1153095 contain no qualifying transaction at that height. The companion refusal starts at line 1153180. `vectors/RUNNERS.md:173` admits scalar arguments, while `spec/SPEC-05-contracts-and-credentials.md:45–52` requires the confirmed agreement or issuance anchor's MTP. Supply the anchor and its verified block time. The Go boundary controls exercise the inclusive lower edge plus the profile slack and the exclusive expiry bound.
3. **Quota fixture representations lose tuple boundaries.** `spec/SPEC-06-grants-and-delegation.md:69,77` and `vectors/RUNNERS.md:70` identify structured quota keys. `schemas/runner-contract.schema.json:880–895` still accepts free-form strings for balance assertions. Its object-valued `actual_quota_usage` at lines 986–988 has no reversible member-name encoding. Flat examples occur in `vectors/security-conformance.json:17257–17280,140440–140442,400369–400374,432849–432871` and `vectors/trace-03-delegation-pool-single-use.json:233–235,1742–1746`. A vertical bar inside a resource or unit makes two component tuples indistinguishable. Go derives every quota key from structured reservation fields or computed structured totals and requires four-element arrays in seeds and assertions. For the published JSON meter maps, member names can only label known, unambiguous tuples. The harness rejects unknown labels, component delimiters and malformed meter values. Use typed meter entries for the full input domain.
4. **Witness-verified replay disagrees on missing scope.** `spec/SPEC-06-grants-and-delegation.md:197,208–210` requires authenticated persisted network and genesis. The fixture at `vectors/security-conformance.json:178403–178423` omits both and expects JOURNAL_FENCED. Starting a new verifier from pinned defaults is possible under `vectors/RUNNERS.md:70`; those defaults do not attest a recovered journal's scope. Supply persisted scope before testing the superseded token.
5. **A reorg fixture omits the journal state required to verify its replacement.** The seeded head at `vectors/security-conformance.json:1077265` lacks checkpoint ID, root, peaks and cumulative count. The enclosing positive case starts at line 1076730. `schemas/invocation.schema.json:874–878` and `spec/SPEC-05-contracts-and-credentials.md:172–176` require those fields. Supply a verified predecessor journal record. The implementation distinguishes cold multi-peak history from a known frontier, verifies a reconstructible single peak, and preserves equivocation closures on replay.
6. **An admitted Page-1 checkpoint cannot seed Page 2.** The case at `vectors/security-conformance.json:1143026,1143036–1143057` begins at height 1 without an incoming checkpoint and ends at height 2 with two timestamps. On reuse, `profiles/PROFILE-artifact-v1.md:54,58` requires three. Include the genesis timestamp, or supply an authenticated starting checkpoint. A separate Go control carries a complete Page-1 header checkpoint into Page 2 and verifies a signed FIRSTUPDATE without having authorized a name on Page 1.
7. **Two terminal pages with zero updates claim admission.** `profiles/PROFILE-artifact-v1.md:57–59` enumerates the two allowed header-only modes, each with `has_more=true`. `vectors/security-conformance.json:594091,594116,594143,714605,714630,714660` contains an expected name cursor, zero updates and `has_more=false`. Clarify the terminal post-registration rule or provide a real update in the terminal page.
8. **A local device trust pin cannot be supplied to the statement runner.** `spec/SPEC-03-identity-and-custody.md:190` requires a local trust root. The closed statement inputs at `schemas/runner-contract.schema.json:5366–5453` omit it. Published device-statement admissions at `vectors/security-conformance.json:250803,838543` cannot establish the pin. Likewise, the paired L2 statement required for `policy-apply` at `spec/SPEC-03-identity-and-custody.md:193` is absent from the closed owner-command contract at `schemas/runner-contract.schema.json:4701,4712–4775` and `vectors/RUNNERS.md:166`. Carry the verifier-side evidence in both contracts.
9. **A mandatory migration identity check preempts the matrix inventory error.** `vectors/refusal-coverage-matrix.json:46191–46192` expects SERVICE_MIGRATION_INVALID. The names at lines 46271–46546 omit the destination named at lines 46628–46629. `vectors/RUNNERS.md:123` checks both actors before inventory. `spec/SPEC-07-services-and-portability.md:39–44` preserves name failures. Include the destination history to test the prohibited inventory path. A second migration case declares `confirmed_height: null` for a mempool spend at `vectors/security-conformance.json:516523–516524`, conflicting with the field type and presence condition in `conformance/schemas/chainview.schema.json:181,205`.
10. **Manifest-head byte identity on first observation is underspecified.** `spec/SPEC-03-identity-and-custody.md:147–150` names the anchoring txid but does not choose among several authenticated renewals carrying the same manifest digest when the cache is empty. `schemas/invocation.schema.json:683–711` permits both absence and an empty object for `sets` and `removed_sets`. These are distinct journal preimages under `spec/SPEC-06-grants-and-delegation.md:197–205`. Replaying the three verified manifest heads in Trace 01 gave its exact reservation predecessor only with the latest eligible txids and omitted empty sets (`vectors/trace-01-mail-offline-revoke.json:458,743,759`). The Go implementation uses that convention for an initial read and reuses a still-valid cached anchor on uninterrupted renewals. Specify both choices for independently reproducible journals.

## MEDIUM

- **First refusal for missing checkpoint block hash.** `spec/SPEC-05-contracts-and-credentials.md:172` assigns CHAIN_UNHEALTHY. `vectors/security-conformance.json:693957–693959,694324` expects CRED_ANCHOR_MISSING. Specify how the checkpoint-specific rule interacts with whole-snapshot validation in `spec/SPEC-02-ledger-and-names.md:67`.
- **FIDO2 origin port matching.** `spec/SPEC-01-wire-and-crypto.md:88` specifies ASCII host matching and port syntax. `spec/SPEC-03-identity-and-custody.md:178` specifies RP/host binding. `vectors/security-conformance.json:1154038,1154405–1154428` additionally requires the channel's effective port to match, including an implicit 443. Go enforces the stricter binding. Specify the effective-port comparison and its relationship to the native origin allowlist.
- **Three service refusal codes differ from the governing rules.** `spec/SPEC-06-grants-and-delegation.md:183` assigns SESSION_INVALID for absent executor config, while `vectors/security-conformance.json:1109830,1110772` expects GRANT_EXECUTOR_MISMATCH. `spec/SPEC-07-services-and-portability.md:54` requires FEDERATION_POLICY_DENIED without a journal, but `vectors/security-conformance.json:389862` expects CHAIN_MISMATCH. Withheld destination manifest and missing service receipt authority follow different paths under `spec/SPEC-07-services-and-portability.md:43–44` and `spec/SPEC-03-identity-and-custody.md:116–117`; compare the expected codes at `vectors/security-conformance.json:1116895,1059765`.
- **Raw-wire input selection is looser in the schema.** `vectors/RUNNERS.md:141` requires exactly one of three sources. `schemas/runner-contract.schema.json:4793–4828` allows multiple or zero sources. The Go harness checks cardinality after JSON Schema validation. None of the 140 published raw-wire cases depends on the ambiguity.
- **Header-checkpoint timestamp optionality differs.** `profiles/PROFILE-artifact-v1.md:56` describes the field as conditional. `schemas/profile-artifact.schema.json:27–30,139–141` requires it. Make the return contract compatible with the following page's required time window.

## LOW

- `vectors/RUNNERS.md:1–3` identifies draft.17; the normative suite version is draft.18 in `CONFORMANCE.md:3`. The inventory at `vectors/RUNNERS.md:24` says 42 security runners. The published suite has 43 distinct runner names.
- `vectors/RUNNERS.md:217–218` uses raw-input field names that differ from the published JCS fields, e.g. `vectors/wire-jcs-and-hashes.json:1095`. The collision coverage described at `vectors/RUNNERS.md:223` has no multi-entry collision fixture among the four collections at `vectors/wire-jcs-and-hashes.json:204,212,308,414`.
- The case note at `vectors/security-conformance.json:1047726,1048458` describes a cap on the number of seen binding registrations. Its input sets a two-step automaton budget. `spec/SPEC-04-origin-and-guardianship.md:203,245` distinguishes cycle detection from counting event heights. The case cannot independently establish a bound on the size of the registration set.

## Additional runner and fixture findings

- **HIGH — omitted executor support.** The structured inputs at `vectors/security-conformance.json:16919,154261` omit both executor actions and service type. `vectors/RUNNERS.md:75,199–200` defines the default actions by service type; `spec/SPEC-06-grants-and-delegation.md:166` requires executor support. The checked-in cases cannot establish support for the requested agent action. With only the service type supplied in a separate diagnostic copy, restart recovery completed and the sibling-row test reached its legacy balance assertion.
- **HIGH — a bearer replay expects a durable cutoff that its preceding step cannot authenticate.** The first step supplies a scalar break at `vectors/security-conformance.json:437182,437199` and omits the corresponding transaction from the map at line 437317. A refusal at that step cannot authorize writing a permanent role cutoff. An independent Go test with an indexed zero-value commitment and validated funding persists the cutoff, restores the journal and refuses subsequent use with zero debit. See `spec/SPEC-02-ledger-and-names.md:193–202` and `spec/SPEC-06-grants-and-delegation.md:183,210`.
- **MEDIUM — appointment assent clock.** `spec/SPEC-04-origin-and-guardianship.md:116,120,127` requires an incoming guardian assent at initial activation or appointment. The specific MTP lag allowance in `spec/SPEC-05-contracts-and-credentials.md:46–55` applies to contract conclusion or grant issuance. The appointment vectors at `vectors/security-conformance.json:135172,1026100,1027278` distinguish malformed times but do not resolve the slack at a guardian transition. Go verifies a positive, bounded assent interval at the transition MTP, with zero slack.

## Controls and reproduction

Run from `cleanroom-impl/go/` with a matching Go toolchain and GOROOT (Go 1.25.5 was used for this audit).

```sh
go test -race -count=1 ./...
go vet ./...
go build -o /tmp/seallink-draft18 ./cmd/seallink
/tmp/seallink-draft18 --root ../.. --json > /tmp/seallink-draft18.ndjson
```

A CLI exit status of 1 means at least one comparison failed. Input loading and inventory errors use status 2. The committed full run is [conformance-results.ndjson](conformance-results.ndjson). Per-suite counts are on stderr. Repeating a run in fresh processes checks the NDJSON bytes as well as the totals. SHA-256 of the measured full stream is **6f32679fbf5ac2c759082d5dd5ad7feb1426697c0b818800a28bf68fa039adee**.

| Control | Go test or test group |
| --- | --- |
| 65 stateful checkpoint handovers, predecessor closure after restart | `TestLogSixtyFifthStatefulHandover`, `TestLogAuthenticatedHandoverPredecessorEquivocation` |
| Cached peaks and cumulative count, including a reconstructible power-of-two frontier | `TestLogIncrementalFrontierAndCount` |
| Withheld B₂ before B₃, exact maturity, missing consent, abort and emergency recovery | `TestMatureVoluntaryRebindAndRecovery`, `TestVoluntaryMaturityAndConsent` |
| Journal init/step, CAS failure, structured keys and removal watermarks across forks/restart | `TestJournal*` |
| Migration label, refusal write counts, pre-registration bridge into a real signed FIRSTUPDATE | `TestBridgeThenFirstUpdateAndMigrationLabels` |
| CBOR integer boundaries, nesting, FIDO2 host and port rules | `TestCBORBignums`, `TestDeterministicCBOR`, `TestClientJSONLimits`, `TestFIDOExpectedOriginAndPort` |
| Protected funding, DER/selector allowlist, indexed amounts, observed chain and tip integrity | `TestProfileWEvaluatesEachInputAndStripsNamePrefix`, `TestFundingHeightAndMaterializedPrevout`, `TestIndexedOutputsTakePrecedenceOverHints`, `TestConfirmedTransactionsRequireActiveBlockAtEveryHeight` |
| Wrong expected verdict, extra runner member, missing case, corrupt digest, changed trace bytes and journal witness | `TestConformanceHarnessPlantedCorruptions`, `TestConformanceHarnessLostCase` |

The controls use separate inputs and never amend a published run. A matching decision on one vector does not establish conformance for every input to that entry point. In particular no production conformance role is claimed.

## Index of every remaining failed comparison

Each dispatched row names the case and line in its unmodified suite. The expected and observed columns are independent. The last column identifies published evidence at a directly referenced input, or the first failed sub-step reported by Go. For a negative case, faulty input at one stage does not establish which earlier rule should win. **Unattributed** means this audit has not established whether that divergence is a Go defect, a first-refusal difference or a fixture defect. It remains open. The ranked findings above are the specification conclusions. The captured mismatch list is exhaustive for this binary and corpus.

| Structural observation in a mismatching dispatched case | Cases | Expected admissions precluded by that check |
| --- | ---: | ---: |
| missing indexed zero-value frame | 361 | 0 |
| future funding | 53 | 26 |
| mapped block above tip | 4 | 2 |
| same-height funding | 3 | 0 |
| transaction/block mismatch | 3 | 0 |
| missing witness inputs | 1 | 0 |

The census follows explicit top-level chain references. One case may contain multiple observations. Trace merge patches are analyzed separately above.

### `vectors/refusal-coverage-matrix.json`

| Case (source line) | Expected | Observed | Evidence / first failed assertion |
| --- | --- | --- | --- |
| `ARTIFACT_POLICY_DENIED` (L361) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `CHAIN_DEPTH_INSUFFICIENT` (L2986) | REFUSE CHAIN_DEPTH_INSUFFICIENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CHAIN_RECENCY_INVALID` (L5693) | REFUSE CHAIN_RECENCY_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CHAIN_TX_CONSTRUCTION` (L7048) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CONTRACT_ASSENT_INVALID` (L8382) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CONTRACT_CONFIG_MISMATCH` (L9190) | REFUSE CONTRACT_CONFIG_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CONTRACT_SEAL_MISSING` (L11646) | REFUSE CONTRACT_SEAL_MISSING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CONTRACT_TERMS_MISMATCH` (L12470) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `CRED_ISSUER_CLOSED` (L13496) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `CRED_REVOKED_FOR_CAUSE` (L13728) | REFUSE CRED_REVOKED_FOR_CAUSE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `CRED_WINDOW_CLOSED` (L13963) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `GRANT_CHILD_WIDER` (L15258) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `GRANT_EXECUTOR_REF_FORBIDDEN` (L18210) | REFUSE GRANT_EXECUTOR_REF_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `GRANT_ROW_STOPPED` (L20654) | REFUSE GRANT_ROW_STOPPED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `GRANT_TARGET_UNAUTHORIZED` (L22269) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `GRANT_TEXT_FORBIDDEN` (L22988) | REFUSE GRANT_TEXT_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `GUARDIAN_INACTIVE` (L24335) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `GUARDIAN_QUORUM_UNMET` (L25199) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `GUARDIAN_TIME_BOUNDARY` (L26063) | REFUSE GUARDIAN_TIME_BOUNDARY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `GUARDIAN_TRANSFER_PENDING` (L26812) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `INVOKE_ACTION_DENIED` (L27561) | REFUSE INVOKE_ACTION_DENIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `INVOKE_CONSTRAINT_FAILED` (L28234) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `INVOKE_REPLAY` (L28907) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `LOG_COMPROMISED` (L31604) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `LOG_ENTRY_REVOKED` (L32122) | REFUSE LOG_ENTRY_REVOKED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `MANIFEST_MISMATCH` (L32833) | REFUSE MANIFEST_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `MANIFEST_ROLLBACK` (L33425) | REFUSE MANIFEST_ROLLBACK | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `MANIFEST_UNAVAILABLE` (L34109) | REFUSE MANIFEST_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `NOTARY_REQUIRED` (L39344) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `ORIGIN_BINDING_INVALID` (L40281) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `ORIGIN_STATUS_INCOMPLETE` (L41030) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `QUOTA_CLOCK_REGRESSION` (L42549) | REFUSE QUOTA_CLOCK_REGRESSION | REFUSE JOURNAL_LOST | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `QUOTA_EXCEEDED` (L43242) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `RECOVERY_FORBIDDEN` (L43937) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `SEAL_SPENT` (L44847) | REFUSE SEAL_SPENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `SEAL_UNAVAILABLE` (L45521) | REFUSE SEAL_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `SERVICE_MIGRATION_INVALID` (L46191) | REFUSE SERVICE_MIGRATION_INVALID | REFUSE NAME_NOT_FOUND | Unattributed |
| `SERVICE_PROVIDER_UNBOUND` (L46694) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `SUBJECT_ENDED` (L47744) | REFUSE SUBJECT_ENDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |

### `vectors/security-conformance.json`

| Case (source line) | Expected | Observed | Evidence / first failed assertion |
| --- | --- | --- | --- |
| `stranger-signed-origin-rejected` (L6) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `stranger-signed-guardian-initial-rejected` (L1501) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `missing-guardian-assent-blocks-activation` (L2371) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `stranger-signed-roster-transition-rejected` (L3209) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `disposer-rotation-forbids-retain-active` (L4091) | REFUSE CHAIN_SCRIPT_UNSUPPORTED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `stranger-signed-capacity-rejected` (L5860) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `stranger-signed-end-record-rejected` (L7606) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `mail-send-under-mail-read-executor-ref-returns-invoke-action-denied` (L12982) | REFUSE INVOKE_ACTION_DENIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `accept-0x0b-retired-key-a-before-cutoff-admit` (L16046) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `accept-0x0b-retired-key-a-at-cutoff-refuse` (L16261) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `accept-0x0b-successor-key-b-survives-break-a` (L16472) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `accept-0x0b-other-role-notary-unaffected` (L16687) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `accept-sibling-rows-isolated-accounting-and-replay` (L16919) | ADMIT | FAIL | row1-call1: got REFUSE INVOKE_ACTION_DENIED, expected ADMIT  |
| `branch-origin-card-kind-mismatch` (L38355) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-bad-0x09-anchor` (L39121) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-missing-issuer-name` (L39874) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-missing-binding` (L40581) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-initial-binding-seq-not-1` (L41312) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-binding-before-origin` (L42075) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid / same-height funding in origin_bundle.name_binding_txid (749000 vs 749000) |
| `branch-recovery-forbidden-under-mode-none` (L42828) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-recovery-seal-script-mismatch` (L43408) | REFUSE CHAIN_SCRIPT_UNSUPPORTED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-recovery-missing-outpoint` (L44157) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-recovery-delay-not-elapsed` (L47564) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-missing-seal-out` (L48441) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-bad-0x09-spend` (L49172) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-end-wrong-origin-id` (L49993) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-cap-wrong-origin-id` (L50814) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-cap-wrong-authority` (L51648) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-status-cap-missing-next-seal` (L52482) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-bad-majority-salt` (L53316) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-missing-utc-oracle` (L54069) | REFUSE GUARDIAN_TIME_BOUNDARY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-missing-outpoint` (L54818) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-bad-0x0f-tx` (L55549) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-missing-record` (L56429) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-bad-prev-revision` (L57212) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-missing-issuer-name` (L58092) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-roster-missing-next-seal` (L58972) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-ward-old-revision-halted-after-roster-transition` (L60720) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-approval-item-revision-mismatch` (L62784) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-guardian-term-exceeds-majority` (L63652) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-guardian-term-expired` (L64520) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-duplicate-guardian-registration` (L65388) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-guardian-history-unavailable` (L66462) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-guardian-wrong-grant-key` (L67331) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-event-class-downgrade-with-full-quorum` (L68200) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-cred-before-not-before-height` (L74554) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `branch-inv-step10d-grant-executor-mismatch` (L75441) | REFUSE GRANT_EXECUTOR_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-inv-journal-role-changed-closure` (L77350) | REFUSE NAME_ROLE_CHANGED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-fw-contract-missing-seal` (L82686) | REFUSE CONTRACT_SEAL_MISSING | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-fw-contract-spent-seal` (L83561) | REFUSE SEAL_SPENT | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-contract-grant-window-outside` (L84445) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-delegation-win_wide` (L87789) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `branch-delegation-p2wpkh_cseal` (L89029) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `branch-delegation-su_cseal` (L89654) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `branch-exec-ref-missing-holder-name` (L94354) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-exec-ref-missing-provider-name` (L95033) | REFUSE NAME_NOT_FOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-exec-ref-missing-provider-manifest` (L95666) | REFUSE MANIFEST_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-exec-ref-provider-key-mismatch` (L96275) | REFUSE GRANT_EXECUTOR_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-executor-unsupported-action` (L98404) | REFUSE INVOKE_ACTION_DENIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-agm-wrong-ward-target` (L99075) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-agm-wrong-args-revision` (L100023) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-agm-raw-message-hash-mismatch` (L100971) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `branch-origin-missing-name-binding` (L109996) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-origin-binding-wrong-origin-id` (L110727) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `branch-ward-approval-item-revision-mismatch-1of2` (L111480) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-ward-approval-guardian-owner-changed-at-tip` (L112348) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `branch-assent-adult-missing-signing-policy` (L113242) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE WARD_AUTONOMOUS_FORBIDDEN | Unattributed |
| `branch-inv-contract-seal-spent` (L114231) | REFUSE SEAL_SPENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `accept-historical-eternal-credential-survives-expiry-and-reregistration` (L115818) | ADMIT | REFUSE NAME_EXPIRED | Unattributed |
| `bnd-0b-hc-eq-inclusion-and-anchor-eq-min-hc-refuse` (L127254) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `bnd-0b-single-hc-eq-inclusion-refuse` (L127774) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `bnd-auth-named-wrong-key-with-valid-seal-refuse` (L129847) | REFUSE AUTH_KEY_UNPINNED | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `bnd-majority-interval-t-high-eq-T-refuse` (L132738) | REFUSE GUARDIAN_TIME_BOUNDARY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `bnd-majority-interval-t-low-eq-T-autonomous` (L133491) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `bnd-guardian-incoming-assent-exp-eq-iat-refuse` (L135172) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `bnd-guardian-calendar-term-exact-ceil-refuse` (L136040) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `bnd-guardian-calendar-term-exact-unix-refuse` (L136908) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `bnd-grant-exact-window-recency-rk-depth-admit` (L141794) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `bnd-grant-recency-a-eq-r-refuse` (L142629) | REFUSE CHAIN_RECENCY_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `bnd-delegation-same-action-wrong-target-refuse` (L145065) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `bnd-origin-end-record-issuer-0x0b-closed-refuse` (L147477) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `bnd-origin-capacity-record-issuer-0x0b-closed-refuse` (L148325) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `bnd-delegation-child-not-before-earlier-than-root-refuse` (L152639) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `bnd-direct-grant-same-executor-name-wrong-key-refuse` (L153568) | REFUSE GRANT_EXECUTOR_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `accept-restart-recovery-quota-free-guardian-message-receipt` (L154261) | ADMIT | FAIL | pre-gm: got REFUSE INVOKE_ACTION_DENIED, expected ADMIT  |
| `d7-b01-foreign-issuer-concrete-executor-refuse` (L157993) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b01-foreign-issuer-executor-ref-refuse` (L158717) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b01-foreign-station-host-target-refuse` (L159442) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b02-autonomous-issuer-foreign-ward-bundle-refuse` (L160397) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b03-ward-plain-grant-no-guardian-context-refuse` (L161764) | REFUSE WARD_AUTONOMOUS_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b03-guardians-of-ward-x-into-pinned-ward-y-refuse` (L162708) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b04-required-act-junk-object-refuse` (L164779) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b04-required-act-string-refuse` (L165796) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b04-required-act-wrong-child-refuse` (L166811) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b04-revoked-notary-act-0x05-refuse` (L167896) | REFUSE CRED_REVOKED_FOR_CAUSE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b05-unspent-binding-seal-forged-0x0c-refuse` (L169641) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-r3b3-firstupdate-before-origin-refuse` (L170405) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-b06-exact-key-mismatch-refuse` (L171159) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b06-member-class-valid-members-list-admit` (L172113) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-b06-member-class-absent-member-refuse` (L173438) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-r1a-retry-while-unsettled-returns-uncertain` (L175286) | UNCERTAIN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b07-missing-receipt-blob-on-restart-refuses-replay` (L175963) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-r1a-commit-result-wrong-receipt-key-refuse` (L176670) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-h08-replay-fenced-write-token-refuses-journal-fenced` (L178403) | REFUSE JOURNAL_FENCED | REFUSE JOURNAL_LOST | Unattributed |
| `d7-b08-quota-consuming-action-missing-required-quota-refuse` (L178435) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b10-issuance-prep-without-assent-addrs-admit` (L179496) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-r3b5-grant-wider-than-machine-clause-terms-refuse` (L180345) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-r1c-multi-ward-contract-assents-admit` (L181189) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-r1c-multi-ward-missing-second-bundle-refuse` (L182697) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-b10-assent-freshness-past-72h-at-anchor-time-refuse` (L183872) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-b13-unsalted-opened-majority-on-agent-ignored-stays-ward` (L186270) | ADMIT_WARD | REFUSE WIRE_SIGNATURE | Unattributed |
| `d7-b14-end-record-by-unrelated-issuer-refuse` (L187192) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-b15-roster-effective-delay-below-appointment-delay-refuse` (L188070) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-6a-branch-key-spec-native-p2wsh-2of3-admit` (L189903) | ADMIT_WARD | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-d6-eternal-credential-subject-name-pin-at-h-anchor-admit` (L190737) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in anchor_txid (749981 vs 745000) |
| `d7-r3h8-credential-not-after-unix-expired-refuse` (L192113) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-obj-credential-withdrawal-0x0a-refuse` (L192956) | REFUSE CRED_REVOKED_FOR_CAUSE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-obj-auth-upgrade-valid-admit` (L193875) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d7-obj-termination-party-signed-0x08-admit` (L199930) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-r1b-closed-bracket-unified-clock-advances-past-exp-refuse` (L204244) | REFUSE INVOKE_TIME_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b13-path-b-capacity-handover-wrong-policy-pending` (L205836) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-b15-pre-effective-0x0d-on-new-vacant-burns-slot` (L206728) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-r3h4-0x0e-without-bip68-csv-sequence-refuse` (L207884) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-b08-agent-session-checkpoint-zero-debit-admit` (L209041) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-bnd-auth-upgrade-exact-120s-now-eq-iat-admit` (L215119) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d7-oc-wrong-device-list-owner-refuse` (L217844) | REFUSE MANIFEST_MISMATCH | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d7-bnd-binding-min-depth-1-lt-2-refuse` (L219716) | REFUSE CHAIN_DEPTH_INSUFFICIENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-origin-depth-eq-2-then-bind-eq-origin-refuse` (L221239) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-firstupdate-eq-origin-height-refuse` (L221933) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-status-spend-depth-1-lt-2-refuse` (L222686) | REFUSE CHAIN_DEPTH_INSUFFICIENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-status-spend-depth-eq-2-subject-ended` (L223508) | REFUSE SUBJECT_ENDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-end-record-chain-mismatch-refuse` (L224331) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-capacity-record-chain-mismatch-refuse` (L225152) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-binding-chain-mismatch-refuse` (L225989) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-status-seal-absent-from-utxo-refuse` (L226742) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-roster-seal-absent-from-utxo-refuse` (L227496) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-b13-majority-commitment-omitted-disclosure-refuse` (L228250) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-majority-mtp-eq-t-refuse` (L229002) | REFUSE GUARDIAN_TIME_BOUNDARY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-d01-recovery-burned-assert-wrong-binding-refuse` (L230519) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-roster-spend-depth-1-lt-2-refuse` (L231299) | REFUSE CHAIN_DEPTH_INSUFFICIENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-slot-0x0e-depth-1-lt-2-inactive` (L234257) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-assent-ward-party-name-pin-mismatch-refuse` (L238002) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CONTRACT_ASSENT_INVALID | Unattributed |
| `d7-h32-autonomous-party-ward-missing-origin-bundle-refuse` (L238890) | REFUSE ORIGIN_UNVERIFIED | REFUSE CONTRACT_ASSENT_INVALID | Unattributed |
| `d7-h32-autonomous-party-masquerading-as-ward-refuse` (L239439) | REFUSE WARD_AUTONOMOUS_FORBIDDEN | REFUSE CONTRACT_ASSENT_INVALID | Unattributed |
| `d7-d6-credential-subject-origin-mismatch-refuse` (L240768) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-bnd-credential-not-after-unix-eq-now-refuse` (L241591) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-na-wrong-expected-name-refuse` (L245240) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-na-disallowed-notary-refuse` (L245710) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d7-stmt-device-list-p256-admit` (L250803) | ADMIT | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d7-stmt-device-list-unregistered-refuse` (L251361) | REFUSE MANIFEST_MISMATCH | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d7-b02-issuer-origin-binding-name-mismatch-refuse` (L254761) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-bnd-framework-exact-window-and-unix-admit` (L256969) | ADMIT | REFUSE CONTRACT_ASSENT_INVALID | Unattributed |
| `d7-bnd-fw-not-after-unix-eq-now-refuse` (L260636) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-bnd-contract-not-after-unix-eq-now-refuse` (L261552) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-grant-window-wider-than-contract-refuse` (L263313) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-d05-grant-recipient-not-contract-party-refuse` (L264157) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-bnd-r3b5-machine-clause-exact-window-admit` (L265002) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d7-agent-session-start-missing-contract-config-refuse` (L265852) | REFUSE CONTRACT_CONFIG_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b04-required-act-missing-notary-act-refuse` (L268584) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d7-b01-concrete-executor-unbound-in-manifest-refuse` (L270911) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b03-guardian-msg-missing-pinned-ward-refuse` (L271603) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b03-guardian-msg-autonomous-issuer-refuse` (L272689) | REFUSE WARD_AUTONOMOUS_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-b03-guardian-msg-args-origin-mismatch-refuse` (L273776) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-r1a-commit-result-wrong-grant-id-refuse` (L275201) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-bnd-commit-result-actual-gt-reserve-refuse` (L276661) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d7-status-seal-unknown-0x09-commitment-refuse` (L288584) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-majority-tlow-eq-t-with-mtp-eq-t-emancipates` (L289359) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-bnd-slot-0x12-depth-1-lt-2-inactive` (L290995) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d7-roster-0x0f-wrong-next-roster-script-refuse` (L291865) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-roster-0x0f-issuer-0x0b-compromised-refuse` (L294763) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d7-na-standalone-wrong-child-binding-refuse` (L295669) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d8-r1-1-historical-ward-contract-survives-0x0f-and-guardian-key-rot-admit` (L296143) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-r1-1-historical-ward-contract-retroactive-0x0b-at-anchor-refuse` (L297198) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-r1-1-historical-ward-contract-0x0b-after-anchor-admit` (L298236) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-h32-ward-contract-assent-wrong-party-name-refuse` (L299292) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-r1-2-commit-result-conflicting-receipt-refuse` (L301100) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-r1-2-commit-result-receipt-reserved-mismatch-refuse` (L302304) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay` (L303031) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-r2g01-unconfirmed-recovery-spend-incomplete-refuse` (L304549) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-r2g01-confirmed-0x0c-withheld-candidate-incomplete-refuse` (L305325) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-r2g01-confirmed-0x0c-invalid-preimage-seq-burns-b1-survives` (L306896) | ADMIT_WARD | REFUSE ORIGIN_STATUS_INCOMPLETE | Unattributed |
| `d8-1b-person-majority-custodian-transfer-without-capacity-refuse` (L307725) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-r2g03-majority-commitment-mismatched-opening-origin-unverified` (L311757) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-r2g05-non-retroactive-0x10-before-t-stays-cancelled-after-t` (L312510) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_OBSERVATION_VOID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-h29-full-history-0x10-survives-later-update-admit-ward` (L313404) | ADMIT_WARD | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d8-r2g06-missing-tip-mtp-fails-closed-refuse` (L314346) | REFUSE GUARDIAN_TIME_BOUNDARY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-h31-capacity-wrong-status-prev-outpoint-refuse` (L315098) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-r2l02-0x0e-spoofed-truthy-selector-refuse` (L315935) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-g7-01-station-default-fail-closed-foreign-issuer-refuse` (L317847) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-g7-01-station-owner-self-issuer-admit` (L318677) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d8-g7-02-required-quota-wrong-resource-refuse` (L319568) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-g7-08-concrete-mail-missing-holder-manifest-refuse` (L322018) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-m3-missing-stop-coin-tx-fails-closed-refuse` (L322620) | REFUSE SEAL_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d8-r3-b1-child-0x01-missing-seal-linkage-refuse` (L323582) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` (L324266) | REFUSE CONTRACT_TERMS_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-r2-03-credential-origin-mode-missing-bundle-refuse` (L325975) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d8-2a-federation-missing-holder-manifest-refuse` (L337261) | REFUSE MANIFEST_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-2a-federation-direct-hop-with-manifest-admit` (L338615) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d8-2a-federation-manifest-missing-devices-set-refuse` (L339309) | REFUSE DEVICE_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-append-journal-fenced` (L339993) | REFUSE JOURNAL_FENCED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-append-journal-lost` (L340677) | REFUSE JOURNAL_LOST | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-origin-card-non-dict` (L342886) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-card-name-mismatch` (L343640) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-binding-after-eval-h` (L345160) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-persisted-closure` (L345914) | REFUSE SUBJECT_ENDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-binding-name-missing` (L346681) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-recovery-bindings-non-list` (L347373) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-recovery-seal-absent-from-utxo` (L348127) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-roster-records-non-list` (L348881) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-at-time-eq-majority-pending` (L350398) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-hist-seals-created-at-exact-eval-h-admit` (L351153) | ADMIT_WARD | REFUSE GUARDIAN_TIME_BOUNDARY | Unattributed |
| `d8-mk-origin-hist-end-at-exact-eval-h-refuse` (L351920) | REFUSE SUBJECT_ENDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-origin-hist-recovery-burn-at-exact-eval-h` (L352742) | ADMIT_WARD | REFUSE GUARDIAN_TIME_BOUNDARY | Unattributed |
| `d8-mk-origin-hist-roster-spend-at-exact-eval-h` (L353534) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-assent-hist-slot-0x12-at-exact-eval-h-admit` (L354314) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-0x10-truncated-old-name-incomplete` (L356128) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-0x10-exact-h-cancel-eq-h-rec-and-eval-h` (L357022) | ADMIT_WARD | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-0x10-exact-h-cancel-eq-cap-h-locked-out` (L357930) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-0x10-exact-cancel-bt-eq-majority-locked-out` (L358974) | ADMIT_WARD | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-slot-walk-exhausted-initial` (L359882) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-slot-walk-exhausted-post-0x0f` (L360808) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d8-mk-ward-approvals-persisted-slot-closure` (L362013) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-ward-approvals-guardian-missing-grant-role` (L362920) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-slot-spend-at-exact-eval-h` (L363833) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-assent-autonomous-retroactive-0x0b-refuse` (L365217) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d8-mk-credential-persisted-closure` (L365714) | REFUSE CRED_REVOKED_FOR_CAUSE | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in anchor_txid / future funding in anchor_txid (749981 vs 749100) |
| `d8-mk-notary-persisted-closure` (L366263) | REFUSE CRED_REVOKED_FOR_CAUSE | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in anchor_txid / future funding in anchor_txid (749981 vs 749100) |
| `d8-mk-target-regex-mismatch-unauthorized` (L366812) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-h6-linkage-future-block-refuse` (L369026) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-h6-non-linkage-same-block-refuse` (L369692) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-wrong-network` (L370378) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-wrong-executor` (L371104) | REFUSE GRANT_EXECUTOR_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-wrong-action` (L371830) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-wrong-grant-id` (L372556) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-wrong-settlement-len` (L373283) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-unknown-settlement-key` (L373998) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-reserved-mismatch-settled-eq-res` (L374724) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-commit-actual-usage-mismatch` (L375450) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-2a-session-open-requires-contract` (L380979) | ADMIT | FAIL | reqcont: got REFUSE SESSION_INVALID, expected REFUSE GRANT_CONTRACT_REQUIRED |
| `d8-mk-2a-federation-wrong-network` (L389862) | REFUSE CHAIN_MISMATCH | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d8-mk-write-race-cas-fenced` (L391856) | REFUSE JOURNAL_FENCED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-write-race-cas-lost` (L392541) | REFUSE JOURNAL_LOST | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d8-mk-write-race-value-error-wire-size` (L393226) | REFUSE WIRE_SIZE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d9-b1-ward-assent-0x0b-grant-hc-minus-1-admit` (L394657) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d9-b1-ward-assent-0x0b-grant-hc-exact-refuse` (L395591) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d9-b1-ward-assent-0x0b-grant-hc-plus-1-refuse` (L396510) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d9-b1-ward-assent-0x0b-grant-successor-key-admit` (L397429) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile` (L399434) | ADMIT | FAIL | invalid balance assertion key |
| `d9-b2-uncertain-refund-forbidden-refuse` (L400762) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d9-m3-single-use-self-contained-restart-commit-admit` (L410136) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d9-m3-commit-action-mismatch-from-reservation-refuse` (L410949) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d9-m3-single-use-auto-derived-use-txid-admit` (L411719) | REFUSE INVOKE_REPLAY | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d9-m3-commit-mismatched-grant-id-refuse` (L412531) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d9-m5-eternal-origin-cred-between-h-origin-and-h-binding-admit` (L413238) | ADMIT | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d9-m5-eternal-origin-cred-before-h-origin-refuse` (L414103) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d9-m5-historical-pending-delay-refuses-recovery-forbidden` (L414949) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d9-m5-0x10-missing-block-time-locked-out-promotes` (L415807) | ADMIT_WARD | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d9-m5-capacity-prior-0x0c-before-cap-height-stays-pending` (L417623) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d9-m7-bearer-session-contract-seal-live-then-spent` (L424550) | ADMIT | FAIL | open-mc: got REFUSE CHAIN_TX_CONSTRUCTION, expected ADMIT  |
| `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` (L431777) | ADMIT | FAIL | balance assertion requires a four-element qkey |
| `d10-b2-bearer-0x0b-exact-hc-live-and-persisted-refuse` (L436333) | ADMIT | FAIL | persisted-0x0b-at-exact-hc: got ADMIT , expected REFUSE SESSION_INVALID |
| `d10-h10-bearer-missing-contract-and-expired-window-refuse` (L440533) | ADMIT | FAIL | open-ct: got REFUSE CHAIN_TX_CONSTRUCTION, expected ADMIT  |
| `d10-m1-statement-0x0b-compromised-refuse` (L452096) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-f3-name-history-0x13-critical-reserved-incomplete` (L454064) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-f3-name-history-0x15-critical-reserved-incomplete` (L454445) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-f3-name-history-0x20-advisory-ignorable-admit` (L454826) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-m1-two-anchor-cred-cutoff-scoped-and-idempotent-closure` (L461035) | ADMIT | FAIL | step 1 (credential): actual REFUSE CHAIN_FRAME_INVALID; expected REFUSE CRED_ISSUER_CLOSED |
| `d10-m1-grant-0x0b-exact-hc-live-and-persisted-refuse` (L463649) | ADMIT | FAIL | step 1 (invocation): actual REFUSE CHAIN_FRAME_INVALID; expected REFUSE CRED_ISSUER_CLOSED |
| `d10-m1-notary-0x0b-before-hc-admit` (L465038) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in anchor_txid (749981 vs 749499) |
| `d10-m1-notary-0x0b-at-hc-refuse` (L465565) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in anchor_txid / future funding in anchor_txid (749981 vs 749500) |
| `d10-h5-childhood-0x0c-before-majority-no-auto-emancipation` (L466080) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10` (L468751) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-h6-state4-adult-can-cancel-rogue-0x0c` (L469683) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-m9-emancipation-0x0c-overlapping-guardian-pubkey-refuse` (L470721) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d10-m6-ward-approvals-pass1-inactive-beats-pass2-0x0b` (L471597) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-a17-live-ward-assent-0x0b-compromised-refuse` (L472511) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-m8-historical-existence-exact-eval-height-seals-admit` (L473406) | ADMIT_WARD | REFUSE CHAIN_TX_CONSTRUCTION | same-height funding in origin_bundle.name_binding_txid (749010 vs 749010) |
| `d10-m8-historical-existence-unconfirmed-binding-seal-refuse` (L474172) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid / future funding in origin_bundle.name_binding_txid (749050 vs 749010) |
| `d10-m8-historical-existence-bad-name-binding-refuse` (L474928) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid / same-height funding in origin_bundle.name_binding_txid (749010 vs 749010) |
| `d10-m8-historical-existence-unconfirmed-status-seal-refuse` (L475683) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d10-m7-mailbox-missing-executor-pin-refuse` (L476439) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d10-m2-mixed-defect-receipt-overrun-beats-wire-member` (L477106) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d10-l12-extra-actual-quota-usage-key-wire-member` (L478161) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d10-l12-own-vs-row-different-settled-wire-member` (L479215) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d10-l11-single-use-uncertain-then-executed-single-closure` (L482480) | ADMIT | REFUSE SEAL_SPENT | Unattributed |
| `d10-h8-window-blk-and-sec-golden-bucket-commitments` (L483367) | ADMIT | FAIL | final commitment mismatch: 034061181dcd4b095af04552755be9cb2dee25196c9cfb17846d40785c929d54 |
| `d10-h12-federation-pii-spent-seal-refuse` (L485496) | REFUSE SEAL_SPENT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-m13-federation-pii-missing-device-list-device-unauthorized` (L486227) | REFUSE DEVICE_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-h15-mail-read-missing-meta-refuse` (L495883) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d10-h15-mail-read-wrong-folder-refuse` (L496565) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d10-h15-mail-read-wrong-domain-refuse` (L497252) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d10-h15-mail-read-over-max-bytes-refuse` (L497939) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d10-l1-slnk-0x13-forward-only-at-hframe-refuse` (L500592) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d10-l1-aba-rotation-epoch-and-cause-keyed-role-closures` (L503714) | ADMIT | FAIL | step 5 (invocation): actual REFUSE CHAIN_FRAME_INVALID; expected REFUSE CRED_ISSUER_CLOSED |
| `d10-l1-emancipation-negated-xcoord-pubkey-refuse` (L508409) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d10-l1-emancipation-missing-block-time-fail-closed` (L509302) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d10-l1-bearer-class1-action-4000s-tip-stale` (L512608) | REFUSE CHAIN_TIP_STALE | REFUSE SESSION_INVALID | Unattributed |
| `d10-l1-migration-mempool-only-predecessor-spend-refuse` (L516192) | REFUSE SERVICE_MIGRATION_INVALID | REFUSE CHAIN_OBSERVATION_VOID | transaction/block mismatch in chain |
| `d10-l1-migration-unrelated-origin-bundle-refuse` (L517716) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d10-l1-federation-screening-rotated-role-refuse` (L521537) | REFUSE NAME_ROLE_CHANGED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d10-l1-federation-screening-0x0b-compromised-refuse` (L522102) | REFUSE CRED_ISSUER_CLOSED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d10-l1-federation-screening-bad-issuance-anchor-refuse` (L522668) | REFUSE CHAIN_FRAME_INVALID | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d10-l1-federation-pii-nonce-replay-refuse` (L523208) | ADMIT | FAIL | step 1 (federation): actual REFUSE FEDERATION_POLICY_DENIED; expected ADMIT  |
| `d10-l1-federation-unrelated-origin-bundle-refuse` (L535837) | REFUSE ORIGIN_BINDING_INVALID | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d10-l1-federation-0x0b-exact-tip-height-refuse` (L537063) | REFUSE CRED_ISSUER_CLOSED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d11-0x13-delay-window-exact-minus1-refuse` (L538881) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-awaiting-activation-refuse-binding-invalid` (L539451) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-assert-superseded-b1-refuse` (L540032) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-phase4b-same-block-0x10-cancel-on-b1-admit` (L540602) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-0x13-phase4b-same-block-0x10-cancel-on-b2-admit` (L541222) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d11-0x13-phase3-0x10-cancel-assert-b2-refuse` (L541842) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-t-rebind-changes-b1-owner-policy-restores-b1` (L547122) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d11-0x13-t-rebind-non-empty-value-restores-b1` (L547718) | ADMIT_AUTONOMOUS | REFUSE NAME_VALUE_INVALID | Unattributed |
| `d11-0x13-t-offer-bad-nversion-restores-b1` (L548910) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-preimage-withheld-incomplete` (L549491) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-invalid-preimage-rejected-b1-survives` (L550048) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-first-error-height-inside-window-incomplete` (L552432) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-0x13-resolve-name-at-h13-without-origin-incomplete` (L553461) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-p01-verify-assent-superseded-b1-refuse-binding-invalid` (L553906) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-fraud-mode2-unified-100pct-close` (L558992) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-release-eternal-0x09-admit` (L566907) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in anchor_txid (749981 vs 749500) |
| `d11-release-0x0b-break-exact-hc-closed` (L567514) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in anchor_txid / future funding in anchor_txid (749981 vs 749500) |
| `d11-release-reinstated-disallowed-refuse` (L570237) | REFUSE LOG_ENTRY_REVOKED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-release-heartbeat-stale-refuse` (L570991) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-artf-absent-notary-target-veto-refuse` (L578057) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-artf-verdict-inconclusive-not-pass-quorum2-refuse` (L581448) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-artf-verdict-fail-veto-refuse` (L583045) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-tier2-auxpow-and-retarget-2016-admit` (L594091) | ADMIT | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-mut-pending-rec-truncated-b1-history-incomplete` (L594572) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-mut-pending-rec-same-block-truncated-b1-incomplete` (L595388) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_OBSERVATION_VOID | mapped block above tip in chain / missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-mut-grant-unresolved-0x13-without-origin-incomplete` (L596203) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d11-mut-assent-unresolved-0x13-without-origin-incomplete` (L596903) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-mut-fraud-omission-unanchored-cp-anchor-missing` (L605374) | REFUSE CRED_ANCHOR_MISSING | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-mut-ticket-release-revoked-policy-denied` (L620683) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-mut-ticket-revocable-notary-0x05-policy-denied` (L629948) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-mut-ticket-absent-notary-log-compromised` (L632670) | REFUSE LOG_COMPROMISED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-mut-ticket-absent-notary-stale-heartbeat-denied` (L637726) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-mut-ticket-empty-req-claims-quorum-unmet-denied` (L641173) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d11-bnd-b2-firstupdate-at-exact-h13-rejected` (L644546) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-bnd-b2-t-offer-at-exact-h13-rejected` (L645125) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-bnd-b2-update-exact-expiry-gap-rejected` (L645705) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d11-bnd-b2-t-offer-changes-policy-rejected` (L646300) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_STATUS_INCOMPLETE | Unattributed |
| `d11-bnd-b2-expired-at-exact-h13-rejected` (L646895) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d11-bnd-b2-step3-exact-expiry-gap-refuse` (L648133) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-bnd-0x13-at-exact-eval-h-pending-recovery-forbidden` (L648702) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d11-bnd-assent-unresolved-0x13-at-exact-anchor-height-incomplete` (L649272) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d11-bnd-p2cap-exact-boundary-admit` (L649737) | ADMIT_AUTONOMOUS | POSTCONDITION_FAILED | expect_active_name |
| `d11-bnd-p2maj-exact-boundary-admit` (L650891) | ADMIT_AUTONOMOUS | POSTCONDITION_FAILED | expect_active_name |
| `d12-b1-same-seq-equivocation-journal-compromised` (L658170) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d12-h1-non-sighash-all-0x13-inert-admit` (L667581) | ADMIT_AUTONOMOUS | REFUSE ORIGIN_BINDING_INVALID | Unattributed |
| `d12-h1-unknown-preimage-0x13-rescued-by-0x10-admit` (L668139) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-h1-unknown-preimage-0x13-ignored-on-ward-admit` (L668698) | ADMIT_WARD | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-h1-post-emancipation-0x13-0x10-cancel-admit` (L669499) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-h1-post-step3-b2-corrupted-refuse` (L670626) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d12-h1-invocation-after-cancelled-0x13-with-origin-bundle-admit` (L671220) | ADMIT | REFUSE ORIGIN_STATUS_INCOMPLETE | Unattributed |
| `d12-h3-empty-required-claims-inconclusive-denied` (L674094) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d12-h3-0x0b-cred-issuer-closed-propagated` (L677203) | REFUSE CRED_ISSUER_CLOSED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d12-h5-assent-mempool-role-rotation-without-rbh-refuse` (L681234) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-m4-notary-act-log-tracked-expected-child-binding-refuse` (L682289) | REFUSE NOTARY_REQUIRED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-mut-rebound-pin-superseded-b1-cred-refuse` (L682967) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d12-mut-0x13-automaton-step-cap-incomplete` (L684265) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d12-mut-0x13-unknown-preimage-past-35000-stalled-incomplete` (L684835) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d12-mut-active-binding-truncated-history-incomplete` (L685355) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d12-mut-b2-step3-post-activation-exact-expiry-refuse` (L685926) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d12-mut-state-rec-0x0b-issuer-closed-propagated` (L688829) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d12-mut-cp-handover-unanchored-pred-refuse` (L690254) | REFUSE CHAIN_FRAME_INVALID | REFUSE CRED_ANCHOR_MISSING | missing indexed zero-value frame in checkpoint_txid |
| `d12-mut-cp-terminal-journal-same-seq-equivocation` (L692207) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d12-mut-cp-seq-plus1-mismatched-ex-head-refuse` (L692813) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d12-mut-cp-missing-block-hash-chain-unhealthy` (L693959) | REFUSE CRED_ANCHOR_MISSING | REFUSE CHAIN_UNHEALTHY | transaction/block mismatch in chain / missing indexed zero-value frame in checkpoint_txid |
| `d12-mut-ticket-notary-wrong-genesis-chain-mismatch` (L695216) | REFUSE CHAIN_MISMATCH | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d12-mut-ticket-notary-act-journal-closed-denied` (L696895) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d12-mut-fed-role-changed-below-rbh-refuse` (L701550) | REFUSE NAME_ROLE_CHANGED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-blk3-unknown-preimage-late-0x10-at-h13-plus-mind-incomplete` (L708564) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-blk3-unknown-preimage-timely-0x10-before-mind-cancels` (L709144) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-blk5-handover-inherited-smt-revocation-refuse` (L709840) | REFUSE LOG_ENTRY_REVOKED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-blk6-0x0b-after-cold-rotation-p1-to-p2-refuse-cred-issuer-closed` (L712058) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d13-blk7-0x0c-ward-missing-firstupdate-link-origin-refuse` (L712353) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-blk7-0x0c-ward-wrong-firstupdate-link-origin-refuse` (L713106) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit` (L714605) | ADMIT | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit` (L715470) | ADMIT_AUTONOMOUS | POSTCONDITION_FAILED | expect_active_name |
| `d13-h1c-b2-history-truncated-at-exact-deadline-incomplete` (L716317) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-mk-b2-history-truncated-at-h13-incomplete` (L716899) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-h3-bearer-session-config-sha256-mismatch-refuse` (L719362) | ADMIT | FAIL | open-with-good-cfg: got REFUSE CHAIN_TX_CONSTRUCTION, expected ADMIT  |
| `d13-h5-live-assent-anchor-height-none-0x0b-refuse` (L720738) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-h6-statement-device-tampered-manifest-refuse` (L721744) | REFUSE MANIFEST_MISMATCH | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d13-h7a-log-head-equivocation-writes-durable-closure` (L722286) | REFUSE LOG_COMPROMISED | FAIL | missing indexed zero-value frame in checkpoint_txid / missing log closure |
| `d13-m5-gatekeeper-fail-deny-wins-after-quorum-refuse` (L725852) | REFUSE ARTIFACT_POLICY_DENIED | REFUSE TICKET_PROOF_INVALID | Unattributed |
| `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed` (L727676) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d13-m10-termination-by-ward-stranger-guardian-sig-refuse` (L729058) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-mk-rebound-pin-at-exact-h13-boundary-refuse` (L731511) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d13-mk-rebound-pin-missing-bundle-in-oid-map-incomplete` (L732272) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit` (L733161) | ADMIT_AUTONOMOUS | POSTCONDITION_FAILED | expect_active_name |
| `d13-mk-unknown-preimage-0x13-before-deadline-incomplete` (L734860) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-mk-pre-0x0f-slot-walk-exhausted-incomplete` (L735417) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d13-mk-ward-approval-guardian-unresolved-0x13-refuse` (L736662) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse` (L744809) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE ORIGIN_UNVERIFIED | Unattributed |
| `d13-mk-statement-device-list-manifest-mismatch-refuse` (L746780) | REFUSE MANIFEST_MISMATCH | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d13-mk-session-open-agent-session-missing-config-sha256-refuse` (L747864) | ADMIT | FAIL | open-agent-session-no-cfg: got REFUSE QUOTA_EXCEEDED, expected REFUSE CONTRACT_CONFIG_MISMATCH |
| `d13-mk-bearer-session-executor-mismatch-refuse` (L748670) | REFUSE GRANT_EXECUTOR_MISMATCH | REFUSE SESSION_INVALID | Unattributed |
| `d13-mk-bearer-session-missing-required-quota-refuse` (L749159) | REFUSE QUOTA_EXCEEDED | REFUSE SESSION_INVALID | Unattributed |
| `d13-mk-federation-grant-issuer-0x0b-compromised-refuse` (L749648) | REFUSE CRED_ISSUER_CLOSED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d13-c2-auth-salted-bip340-audience-admit` (L750141) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-auth-salted-p256-admit` (L750737) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-auth-salted-ed25519-admit` (L751335) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-auth-proof-spent-seal-refuse` (L756576) | REFUSE SEAL_SPENT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-auth-upgrade-p256-audience-admit` (L757241) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-auth-upgrade-audience-mismatch-refuse` (L758428) | REFUSE AUTH_CHALLENGE_INVALID | REFUSE JOURNAL_LOST | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-device-head-owner-mismatch-refuse` (L760201) | REFUSE MANIFEST_MISMATCH | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d13-c2-stmt-transport-binding-signal-x25519-seal-admit` (L761593) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d13-c2-stmt-optional-seal-spent-refuse` (L762081) | REFUSE SEAL_SPENT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d13-c2-stmt-identity-link-member-of-roles-admit` (L762566) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d13-c2-stmt-profile-section-public-admit` (L763140) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d13-c2-stmt-ward-identity-link-quorum-unmet-refuse` (L765340) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` (L766164) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-c2-stmt-ward-autonomous-identity-link-forbidden` (L767920) | REFUSE WARD_AUTONOMOUS_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d13-c2-stmt-adult-origin-autonomous-identity-link-admit` (L769684) | ADMIT | REFUSE CHAIN_OBSERVATION_VOID | mapped block above tip in chain |
| `d13-c2-stmt-adult-origin-guardian-approvals-refuse` (L770645) | REFUSE GUARDIAN_QUORUM_UNMET | REFUSE CHAIN_OBSERVATION_VOID | mapped block above tip in chain |
| `d14-m03-firstupdate-origin-detected-nonauth-ignored` (L773440) | REFUSE ORIGIN_UNVERIFIED | REFUSE NAME_HISTORY_UNAVAILABLE | Unattributed |
| `d14-b11-salted-device-seal-closure-survives-eviction` (L778905) | ADMIT | FAIL | step 1 (owner_command): actual REFUSE CHAIN_TX_CONSTRUCTION; expected REFUSE SEAL_SPENT |
| `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` (L780835) | ADMIT | FAIL | step 1 (auth_upgrade): actual REFUSE CHAIN_TX_CONSTRUCTION; expected ADMIT  |
| `d14-b11-owner-command-durable-nonce-replay-across-restart` (L784040) | ADMIT | FAIL | step 1 (owner_command): actual REFUSE CHAIN_TX_CONSTRUCTION; expected ADMIT  |
| `d14-b06-statement-config-section-l2-presence-admit` (L787974) | ADMIT | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d14-b06-statement-profile-l1-exact-ceiling-admit` (L789239) | ADMIT | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d14-b11-statement-seal-closure-survives-eviction` (L790390) | ADMIT | FAIL | step 1 (statement): actual REFUSE CHAIN_TX_CONSTRUCTION; expected REFUSE SEAL_SPENT |
| `d14-b10-0x0c-candidate-name-history-missing-incomplete` (L793402) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d14-b10-emancipation-majority-exact-time-boundary-admit` (L794996) | ADMIT_AUTONOMOUS | REFUSE CHAIN_TIP_STALE | Unattributed |
| `d14-b09-indexed-events-excludes-exact-first-error-height` (L796005) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d14-b09-second-0x13-during-unknown-preimage-stalls-immediately` (L796563) | REFUSE RECOVERY_FORBIDDEN | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d14-b09-dual-party-0x0c-rescues-unknown-rebind-stalled` (L797145) | ADMIT_AUTONOMOUS | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d14-m05-unknown-preimage-delay-exact-35000-stalls` (L797847) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d14-h08-ward-guardian-persisted-closure-exact-cutoff-refuse` (L799022) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d14-h08-ward-guardian-persisted-closure-before-cutoff-admit` (L800140) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d14-h08-historical-ward-assent-unanchored-backdating-refuse` (L803088) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` (L804184) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d14-h08-federation-missing-issuance-txid-refuse` (L806381) | REFUSE CHAIN_FRAME_INVALID | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d14-b07-journal-grandparent-closed-refuse` (L818742) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d14-b07-predecessor-insufficient-depth-refuse` (L820133) | REFUSE CHAIN_FRAME_INVALID | REFUSE CHAIN_DEPTH_INSUFFICIENT | missing indexed zero-value frame in checkpoint_txid |
| `d14-b13-fraud-mode-3d-history-unavailable-zero-closures` (L829731) | REFUSE NAME_HISTORY_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d15-hw-auth-challenge-ssh-ed25519-admit` (L831532) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-challenge-fido2-es256-uv-admit` (L832108) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-challenge-fido2-uv-unmet-refuse` (L832694) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-challenge-fido2-entry-rpid-mismatch-refuse` (L833858) | REFUSE AUTH_KEY_UNPINNED | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-challenge-fido2-eddsa-up-admit` (L834440) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-upgrade-fido2-es256-admit` (L835026) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-auth-upgrade-fido2-uv-unmet-refuse` (L836203) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-owner-command-ssh-ed25519-admit` (L836790) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-owner-command-fido2-uv-admit` (L837373) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-owner-command-fido2-uv-unmet-refuse` (L837960) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d15-hw-statement-fido2-up-admit` (L838543) | ADMIT | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d15-cred-log-tracked-revoked-refuse` (L845135) | REFUSE LOG_ENTRY_REVOKED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d15-cred-log-tracked-reinstated-disallowed-refuse` (L846666) | REFUSE LOG_ENTRY_REVOKED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d15-member-entry-proof-depth34-admit` (L851760) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d15-member-entry-proof-wrong-member-refuse` (L856146) | REFUSE MANIFEST_MISMATCH | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d15-member-entry-proof-seal-spent-refuse` (L856775) | REFUSE SEAL_SPENT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d15-child-not-after-unix-wider-refuse` (L862046) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d15-child-not-after-unix-omitted-refuse` (L863002) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d16-b02-fido2-ed1-valid-cbor-map-admit` (L871892) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d16-b02-fido2-native-origin-with-allowlist-admit` (L880551) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d16-q5-contract-bound-name-recipient-fido2-uv-admit` (L882327) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse` (L884049) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-q5-name-recipient-spent-auth-seal-refuse` (L885860) | REFUSE SEAL_SPENT | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-q8-child-min-presence-wider-than-parent-refuse` (L886788) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d16-q8-child-min-depth-lower-than-parent-refuse` (L887805) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d16-h03-heartbeat-max-blocks-credential-refuse` (L894610) | REFUSE CRED_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse` (L898676) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-h07-verify-set-entry-auth-admit` (L899361) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d16-h07-verify-set-entry-devices-admit` (L899927) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d16-h07-verify-set-entry-members-admit` (L901070) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse` (L905441) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-h13-unknown-0x0c-rescued-by-0x10-cancel-admit` (L906127) | ADMIT_WARD | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d16-h13-rebracket-clock-watermark-regression-refuse` (L910555) | REFUSE CHAIN_CLOCK_ERROR | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-h13-rebracket-future-bound-exceeded-refuse` (L911240) | REFUSE CHAIN_CLOCK_ERROR | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-bnd-rpid-service-port-65535-admit` (L911988) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d16-mut-quota-tokens-missing-max-tokens-refuse` (L913146) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-mut-quota-coins-missing-amount-refuse` (L913831) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-mut-quota-non-integer-arg-fail-closed-refuse` (L914516) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-mut-origin-unrescued-unknown-0x0c-incomplete` (L919239) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d16-mut-origin-still-pending-unknown-0x0c-incomplete` (L920019) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d16-mut-ward-duplicate-guardian-signer-pk-across-slots-refuse` (L920799) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d16-mut-statement-fido2-device-uv-missing-refuse` (L928257) | REFUSE WIRE_SIGNATURE | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d16-bnd-framework-not-after-unix-exact-eq-refuse` (L929545) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CONTRACT_ASSENT_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-bnd-contract-not-after-unix-exact-eq-refuse` (L930460) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d16-bnd-session-open-framework-not-after-unix-exact-eq-refuse` (L931983) | ADMIT | FAIL | open-nau-framework: got REFUSE CONTRACT_ASSENT_INVALID, expected REFUSE GRANT_WINDOW_CLOSED |
| `d16-bnd-session-open-contract-not-after-unix-exact-eq-refuse` (L932912) | ADMIT | FAIL | open-nau-contract: got REFUSE CHAIN_TX_CONSTRUCTION, expected REFUSE GRANT_WINDOW_CLOSED |
| `d16-bnd-d2-exact-name-min-presence-equal-up-admit` (L934456) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d16-bnd-session-contract-not-after-unix-exact-eq-refuse` (L937150) | ADMIT | FAIL | open: got REFUSE CHAIN_TX_CONSTRUCTION, expected ADMIT  |
| `d16-mut-session-executor-ref-all-refusal-paths` (L940979) | ADMIT | FAIL | open-er: got REFUSE MANIFEST_UNAVAILABLE, expected ADMIT  |
| `d16-mut-federation-missing-contract-refuse` (L946428) | REFUSE CONTRACT_NOT_PRESENTED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d16-mut-federation-missing-framework-contract-refuse` (L946927) | REFUSE CONTRACT_NOT_PRESENTED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` (L947480) | REFUSE GRANT_WINDOW_CLOSED | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (L948221) | REFUSE CHAIN_RECENCY_INVALID | REFUSE FEDERATION_POLICY_DENIED | Unattributed |
| `d17-dec2-0x13-forged-b2-shown-refuses-no-rollback` (L951615) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-dec2-0x13-forged-b2-hidden-refuses-no-rollback` (L952196) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-dec6b-ward-historical-assent-0x02-batch-admit` (L960821) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-dec6d-termination-0x08-seal-spend-profile-w-admit` (L962446) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d17-dec6d-termination-0x08-bad-profile-w-refuse` (L963516) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-bs1-prevout-witness-pk-mismatch-refuse` (L964032) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-bs3-fido2-namepin-service-id-expected-rp-id-admit` (L964697) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-bs3-fido2-subdomain-origin-phish-refuse` (L965250) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-h12-fido2-cbor-depth-16-admit` (L966346) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-h12-fido2-cbor-empty-depth-16-admit` (L966898) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-bs4-orphan-issuance-block-hash-refuse` (L970738) | REFUSE CHAIN_DEPTH_INSUFFICIENT | REFUSE CHAIN_OBSERVATION_VOID | transaction/block mismatch in chain / missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-b03-unknown-0x0c-two-continuation-outputs-incomplete` (L972317) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-h07-mailbox-bindings-missing-refuse` (L973948) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-h07-mailbox-bindings-wrong-registration-refuse` (L974612) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-l322-mail-send-underdeclared-size-bytes-refuse` (L975968) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-fido2-service-host-port-1-admit` (L983058) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-fido2-service-host-port-65535-admit` (L983610) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-commit-result-ambiguous-pipe-collision-refuse` (L985709) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-commit-result-bad-4tuple-key-refuse` (L986455) | REFUSE WIRE_MEMBER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-empty-inputs-refuse` (L987203) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing witness inputs in bundle.grants[492b5584a40193172834743d4a5aa8cd1c04c309a07db0cf5f2fb36d79d54eed].payload.revocation.seal.txid |
| `d17-mut-witness-w-non-dict-input-refuse` (L987857) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-short-witness-refuse` (L988513) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-odd-last-wit-refuse` (L989176) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-nonhex-last-wit-refuse` (L989840) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-missing-prev-spk-refuse` (L990504) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-nonhex-prev-spk-refuse` (L991168) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-non-segwit-v0-spk-refuse` (L991833) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-p2wsh-sha256-mismatch-refuse` (L992498) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-odd-sig-wit-refuse` (L993163) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-nonhex-sig-wit-refuse` (L993828) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-bad-der-0x30-refuse` (L994493) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-witness-w-no-sig-in-wit-refuse` (L995158) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-confirmed-height-zero-admit` (L997610) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in seal.txid (749981 vs 0) |
| `d17-mut-0x0b-hc-eq-reg-height-compromised-refuse` (L1002748) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-rebound-pin-hist-oid-mismatch-refuse` (L1004084) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d17-mut-auth-challenge-clock-eq-watermark-admit` (L1005356) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-auth-upgrade-clock-eq-watermark-admit` (L1006452) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | future funding in auth_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-owner-cmd-fido2-no-expected-rp-refuse` (L1008184) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-owner-cmd-fido2-rp-mismatch-refuse` (L1008772) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-owner-cmd-fido2-uv-missing-refuse` (L1009361) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-0x0e-csv-nonlist-inputs-refuse` (L1009950) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-nonempty-scriptsig-refuse` (L1011095) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-missing-sequence-refuse` (L1012254) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-bad-sequence-str-refuse` (L1013412) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-short-wit-len3-refuse` (L1014571) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-odd-der-sig-refuse` (L1015729) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-nonhex-der-sig-refuse` (L1016888) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-nonhex-selector-refuse` (L1018047) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0e-csv-wrong-prevout-refuse` (L1019206) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-missing-refuse` (L1020365) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-bad-wire-refuse` (L1021494) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-wrong-party-role-refuse` (L1022628) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-expired-at-act-refuse` (L1023786) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-expires-eq-issued-refuse` (L1024944) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-ttl-259201-refuse` (L1027278) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-guardian-name-missing-refuse` (L1028436) | ADMIT_WARD | REFUSE NAME_NOT_FOUND | Unattributed |
| `d17-mut-ga-guardian-rebound-unverified-refuse` (L1029456) | ADMIT_WARD | REFUSE GUARDIAN_INACTIVE | Unattributed |
| `d17-mut-ga-guardian-no-grant-role-refuse` (L1030522) | ADMIT_WARD | REFUSE NAME_ROLE_CHANGED | Unattributed |
| `d17-mut-ga-journal-closure-eq-hc-refuse` (L1031588) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ga-0x0b-compromised-refuse` (L1033966) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-trace-slot-0x0e-depth-5-of-6-refuse` (L1035169) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-trace-slot-active-to-vacant-depth-5-stays-active` (L1037509) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-trace-slot-active-to-vacant-depth-6-vacated` (L1038694) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x13-delay-min-144-promotes` (L1042063) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | mapped block above tip in chain |
| `d17-mut-0x13-delay-max-35000-promotes` (L1042683) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d17-mut-b2-offer-at-exact-h13-refuse` (L1043354) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-b2-owner-rotated-at-exact-h13-refuse` (L1043959) | ADMIT_AUTONOMOUS | POSTCONDITION_FAILED | expect_rebind_outcome |
| `d17-mut-b2-unknown-spk-incomplete-refuse` (L1044627) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-b2-exact-expiry-gap-refuse` (L1045233) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d17-mut-b2-exact-tail-expiry-at-promo-refuse` (L1045854) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d17-mut-b2-offer-idx-owner-mismatch-refuse` (L1047095) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-automaton-steps-exhausted-refuse` (L1048467) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-automaton-max-total-iters-refuse` (L1049074) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-0x10-cancel-rebind-rec-spent-before-b1` (L1050060) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-term-party-0x0b-compromised-refuse` (L1054957) | REFUSE CRED_ISSUER_CLOSED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-term-ward-namepin-mismatch-refuse` (L1055466) | REFUSE ORIGIN_BINDING_INVALID | REFUSE CONTRACT_TERMS_MISMATCH | Unattributed |
| `d17-mut-stmt-ward-with-expected-policy-refuse` (L1056714) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-stmt-ward-name-mismatch-refuse` (L1057541) | REFUSE ORIGIN_UNVERIFIED | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-stmt-fido2-exppol-no-rp-refuse` (L1058413) | REFUSE WIRE_SIGNATURE | REFUSE DEVICE_UNAUTHORIZED | Unattributed |
| `d17-mut-stmt-fido2-dev-no-rp-refuse` (L1058822) | REFUSE WIRE_SIGNATURE | REFUSE DEVICE_UNAUTHORIZED | future funding in device_proof.entry.seal.txid (749981 vs 749900) |
| `d17-mut-stmt-mig-accept-no-receipt-key-refuse` (L1059765) | REFUSE WIRE_SIGNATURE | REFUSE SERVICE_MIGRATION_INVALID | Unattributed |
| `d17-mut-origin-status-end-foreign-net-refuse` (L1062210) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-origin-status-cap-foreign-net-refuse` (L1063035) | REFUSE CHAIN_MISMATCH | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-ward-approvals-guardian-rebound-unverified-refuse` (L1063872) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-ward-approvals-guardian-no-grant-role-refuse` (L1064740) | REFUSE GUARDIAN_INACTIVE | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d17-mut-0x0c-unknown-two-cont-outputs-refuse` (L1065608) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-0x10-state3-cancel-at-exact-cap-h-locked-out` (L1066263) | ADMIT_AUTONOMOUS | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d17-mut-0x10-state3-cancel-before-cap-h-cancels` (L1067383) | ADMIT_AUTONOMOUS | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d17-mut-0x10-same-block-as-emancipation-locked-out` (L1068504) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d17-mut-state3-truncated-tail-cap-eq-eff-start-lock-admit` (L1069567) | ADMIT_AUTONOMOUS | REFUSE CHAIN_OBSERVATION_VOID | Unattributed |
| `d17-mut-state3-truncated-tail-maj-eq-bt-lock-admit` (L1070584) | REFUSE GUARDIAN_TRANSFER_PENDING | REFUSE CHAIN_OBSERVATION_VOID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d17-mut-log-reorg-equivocation-log-compromised-refuse` (L1076110) | REFUSE LOG_COMPROMISED | FAIL | missing indexed zero-value frame in checkpoint_txid / missing log closure |
| `d17-mut-log-reorg-same-state-id-admit` (L1076730) | ADMIT | REFUSE JOURNAL_LOST | Unattributed |
| `d17-mut-target-auth-exec-ref-label-mismatch-refuse` (L1090032) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-target-auth-missing-mailbox-bindings-refuse` (L1090580) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-target-auth-mailbox-origin-mismatch-refuse` (L1091242) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-target-auth-mailbox-entry-missing-refuse` (L1091908) | REFUSE GRANT_TARGET_UNAUTHORIZED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-admit-bundle-manifests-nondict-refuse` (L1092578) | REFUSE WIRE_JSON | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-admit-fido2-name-recipient-no-rp-refuse` (L1093724) | REFUSE WIRE_SIGNATURE | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-maxbytes-arg-fails-pred` (L1095496) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-maxbytes-arg-lt-actual-refuse` (L1096013) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-sender-domain-meta-fail` (L1097051) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-nonmeta-arg-missing` (L1097564) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-nonmeta-arg-pred-fail` (L1098074) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-where-nonmailread-actual-meta-fail` (L1098587) | REFUSE INVOKE_CONSTRAINT_FAILED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-admit-nbh-lt-recent-refuse` (L1099100) | REFUSE GRANT_WINDOW_CLOSED | REFUSE CHAIN_RECENCY_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-admit-depth2-parent-template-missing-req-quota-refuse` (L1100850) | REFUSE QUOTA_EXCEEDED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d17-mut-contract-seal-depth-insufficient-unavailable-refuse` (L1101631) | REFUSE SEAL_UNAVAILABLE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-contract-seal-missing-tx-refuse` (L1102473) | REFUSE CONTRACT_SEAL_MISSING | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-iss-anchor-fee-input-same-height-refuse` (L1104973) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-mut-iss-anchor-0x02-sibling-linkage-same-h-admit` (L1105658) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d17-mut-delegation-child-wider-not-after-refuse` (L1106407) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d17-mut-bearer-session-missing-executor-cfg-refuse` (L1109830) | ADMIT | FAIL | use-no-ecfg: got REFUSE SESSION_INVALID, expected REFUSE GRANT_EXECUTOR_MISMATCH |
| `d17-mut-bearer-session-contract-env-boundaries` (L1111230) | ADMIT | FAIL | open-cbs: got REFUSE CHAIN_TX_CONSTRUCTION, expected ADMIT  |
| `d17-mut-bearer-session-mechanical-terms-text-refuse` (L1114234) | REFUSE GRANT_TEXT_FORBIDDEN | REFUSE SESSION_INVALID | Unattributed |
| `d17-mut-bearer-session-depth2-parent-missing-req-quota-refuse` (L1114733) | REFUSE QUOTA_EXCEEDED | REFUSE SESSION_INVALID | Unattributed |
| `d17-mut-mig-missing-dest-manifest-refuse` (L1116895) | REFUSE SERVICE_MIGRATION_INVALID | REFUSE MANIFEST_UNAVAILABLE | Unattributed |
| `d17-logic-witness-w-p2wpkh-bad-prefix-refuse` (L1122112) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-witness-w-p2wsh-bad-prefix-refuse` (L1122777) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-0x02-sib-vout0-same-h-refuse` (L1123442) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-0x02-sib-missing-seal-same-h-refuse` (L1124160) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-0x02-sib-bad-witw-same-h-refuse` (L1124878) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-target-auth-wrong-label-refuse` (L1125599) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-target-auth-wrong-provider-pin-refuse` (L1126299) | REFUSE SERVICE_PROVIDER_UNBOUND | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d17-logic-delegation-child-drops-quota-refuse` (L1126999) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d17-logic-delegation-member-class-mode-key-refuse` (L1127779) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d17-logic-delegation-member-class-weak-presence-refuse` (L1129035) | REFUSE GRANT_CHILD_WIDER | REFUSE CHAIN_TX_CONSTRUCTION | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid / missing indexed zero-value frame in invocation.payload.proof_path[1].issuance_txid |
| `d18-pos-revocable-credential-admit` (L1140521) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d18-neg-revocable-credential-seal-spent-refuse` (L1141146) | REFUSE SEAL_SPENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d18-pos-revocable-notary-act-admit` (L1141778) | ADMIT | REFUSE CHAIN_TX_CONSTRUCTION | Unattributed |
| `d18-neg-revocable-notary-act-seal-spent-refuse` (L1142398) | REFUSE SEAL_SPENT | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in anchor_txid |
| `d18-dec3-stateful-peaks-mismatch-compromised` (L1146272) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d18-dec3-stateful-cum-entries-mismatch-compromised` (L1146875) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d18-b08-cross-handover-predecessor-equivocation-compromised` (L1152025) | REFUSE LOG_COMPROMISED | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in checkpoint_txid |
| `d18-dec7b-historical-assent-within-block-time-slack-admit` (L1152718) | ADMIT | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d18-dec7b-historical-assent-over-block-time-slack-refuse` (L1153180) | REFUSE CONTRACT_ASSENT_INVALID | REFUSE CHAIN_FRAME_INVALID | Unattributed |
| `d18-dec2-0x13-withheld-b2-matured-blocks-b2-to-b3` (L1155667) | REFUSE ORIGIN_STATUS_INCOMPLETE | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in origin_bundle.origin_anchor_txid / missing indexed zero-value frame in origin_bundle.name_binding_txid |
| `d18-dec4-witness-w-non-empty-non-01-item-refuse` (L1160142) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |
| `d18-dec4-missing-funding-prevout-height-refuse` (L1160808) | REFUSE CHAIN_TX_CONSTRUCTION | REFUSE CHAIN_FRAME_INVALID | missing indexed zero-value frame in invocation.payload.proof_path[0].issuance_txid |

### `vectors/trace-02-guardian-succession-assent.json`

| Case (source line) | Expected | Observed | Evidence / first failed assertion |
| --- | --- | --- | --- |
| `trace-02-guardian-succession-assent` (L1218) | PASS | FAIL | branch_a_timely_0x10_cancel_restores_b1: expected ADMIT_WARD , observed REFUSE CHAIN_FRAME_INVALID |

### `vectors/trace-03-delegation-pool-single-use.json`

| Case (source line) | Expected | Observed | Evidence / first failed assertion |
| --- | --- | --- | --- |
| `trace-03-delegation-pool-single-use` (L1010) | PASS | FAIL | crash reservation: expected ADMIT , observed REFUSE CHAIN_OBSERVATION_VOID |

**No. SealLink v1.0.0-draft.18 is not 100% clean-room interoperable without guessing and is not ready to freeze as v1.0.0-rc1.**
