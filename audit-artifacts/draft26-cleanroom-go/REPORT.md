# SealLink draft.26 independent Go conformance audit

**GAP — 4,562 / 4,572 (99.78%).** All 11 suites ran to completion with 10 failed comparisons and zero skipped or unimplemented rows. All ten disagreements occur in the grants/sessions/modules shard. The Go implementation reproduces the three previously disputed draft.25 cases.

| Canonical NDJSON | SHA-256 |
| --- | --- |
| Observed, 4,572 LF-terminated rows | `8f29b0172b19ef6de8e5521def696cac3c9ddbcc7f98bd00dfc6e28101337693` |
| Required for 100.00% parity | `08e200020a124785159dcaa67097f87996e13fef77a49c6dee07b3d6d013f1ab` |

The observed file contains every verifier decision, including the ten rows where `ok` is false. As a separate diagnostic, substituting just those ten published expectations into an in-memory hash calculation reproduces the target SHA-256. This accounts for the entire byte difference. Both verifier runs used the original tagged fixtures.

## Revisions and isolation

| Item | Verified Git object |
| --- | --- |
| Annotated tag `v1.0.0-draft.26` | `12c0342b10813668a2dd990721b70fe6eb02c2c7` |
| Peeled commit | `5008b12cd9009ea95a45027e8b82189ac7322012` |
| Base tree | `fb0c81db65f24824440fa3663ea39456d00cb5c3` |
| Authorized draft.25 Go source | `569389621d4316befe53bc5541793b8b43180cd6` |
| Reproducible draft.26 Go implementation | `cf561e5efb7fa6313beb2d3c8d16920713419a24` |

The audit used a private sparse checkout of the permitted specification, registries, schemas, vectors, and support documents. The only imported application code came from the authorized prior Go module. The upstream reference tools and Rust implementations were excluded from the checkout and from execution. Dependencies are pinned in `go.mod` and `go.sum`. Build directories, diagnostics and transcript staging were isolated per checkout. The release comparison ran with Go 1.25.14 on darwin/arm64 and `CGO_ENABLED=0`.

## Suite results

| Suite | Passed | Failed | Executed |
| --- | ---: | ---: | ---: |
| `constraints-and-schemas.json` | 131 | 0 | 131 |
| `ledger-scripts-and-opreturn.json` | 109 | 0 | 109 |
| `refusal-coverage-matrix.json` | 90 | 0 | 90 |
| `security-conformance-01-wire-identity-origin.json` | 1,515 | 0 | 1,515 |
| `security-conformance-02-logs-contracts-spv.json` | 1,423 | 0 | 1,423 |
| `security-conformance-03-grants-sessions-modules.json` | 1,050 | 10 | 1,060 |
| `trace-01-mail-offline-revoke.json` | 4 | 0 | 4 |
| `trace-02-guardian-succession-assent.json` | 8 | 0 | 8 |
| `trace-03-delegation-pool-single-use.json` | 9 | 0 | 9 |
| `trace-04-agent-guardian-intake.json` | 4 | 0 | 4 |
| `wire-jcs-and-hashes.json` | 219 | 0 | 219 |
| **Total** | **4,562** | **10** | **4,572** |

The 727 additional rows comprise 243, 265 and 183 rows in the three security shards, eight ledger rows and 28 wire rows. The 3,998 security fixtures dispatch to all 43 security runner names. Their module tags cover Core (3,077), artifact-notarization (342), federated-screening (167), bearer-sessions (157), service-migration (149), and webauthn-fido2 (106). Explicit `inputs.enabled_modules` overrides the case default. All 90 refusal-matrix entries and all 25 stateful trace steps passed.

The emitter validates each five-field row against `CanonicalNdjsonRow` and checks the refusal registry. The transcript also passed a separate byte and inventory check covering final LF, whitespace, escaping, types, unique suite/ID pairs, suite order, direct-section order, exact dispatch order and all four trace manifests.

## The ten failed comparisons

All source-line numbers in this table are from `vectors/security-conformance-03-grants-sessions-modules.json` at the pinned tag. Each entry is Class B. The three causes and their independent controls follow the table. No residual row was attributed to a Go implementation defect.

| Line | Vector ID | Expected | Observed | Cause |
| ---: | --- | --- | --- | --- |
| 573 | `d19-mc2-su-recovery-boundary-eq` | `SEAL_SPENT` | `INVOKE_REPLAY` | Recovery boundary |
| 967 | `d26m-s7-grant-eref-preauth-bad-prov-of-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 968 | `d26m-s7-grant-eref-preauth-miss-hman-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 969 | `d26m-s7-grant-eref-preauth-bad-lbl-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 970 | `d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 972 | `d26m-s7-grant-eref-preauth-miss-prov-name-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 973 | `d26m-s7-grant-eref-preauth-miss-pman-0w` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` | Issuance output |
| 989 | `d26m-s7-zd-halt-refused-settlement-releases-starts-admit` | `ADMIT` | `JOURNAL_LOST` | Settlement lines |
| 990 | `d26m-s7-zd-halt-refused-settlement-releases-starts-and-duration-admit` | `ADMIT` | `JOURNAL_LOST` | Settlement lines |
| 1002 | `d26m-s10-inv-spent-seal-write-race-fence-refuse` | `JOURNAL_FENCED` | `CHAIN_FRAME_INVALID` | Issuance output |

**Recovery-boundary refusal.** At line 573, the grantee's matching `0x11` spend is confirmed at height 750005, exactly the attended-recovery boundary. After recipient authentication, cache lookup, issuance validation, spend attribution, commitment and depth checks, `spec/SPEC-06-grants-and-delegation.md:163` specifically requires `INVOKE_REPLAY`. The general recovery rule at line 217 permits either refusal. The vector requires `SEAL_SPENT`. Both decisions deny execution, but their protocol codes differ. Align the vector and general rule with Step 10c or choose one alternative explicitly in both places. `TestSingleUseRecoverySpendAttribution` and `TestSingleUseCachedReceiptAfterRecovery` distinguish issuer revocation, foreign use, invalid witness, authenticated cached retry and a retry signed by another key.

**Seven issuance anchors lack their indexed output.** Each referenced issuance transaction has `outputs: {}` plus a legacy `opreturn_hex` hint. A valid prerequisite transaction must supply its indexed zero-satoshi SLNK output under `vectors/RUNNERS.md:133` and `conformance/schemas/chainview.schema.json:225`. Step 10c checks issuance before seal liveness or the closure CAS (`spec/SPEC-06-grants-and-delegation.md:161`). In `TestDraft26IssuanceOutputPrerequisite`, adding only `outputs["0"] = {"value_sat":0,"script_pubkey_hex":opreturn_hex}` to each private copy produced all six expected `SEAL_SPENT` refusals and the one expected `JOURNAL_FENCED`, including the zero-write assertions where required.

**Two refused settlements omit the reserved meter lines.** Lines 989 and 990 seed one and two zero-valued reservation lines respectively, followed by `settlements: []`. The signed receipt and journal settlement must reconcile one-to-one with those reservations, including zero amounts (`spec/SPEC-06-grants-and-delegation.md:76–82,219` and `schemas/invocation.schema.json:640`). Invalid persisted history fails reconstruction with `JOURNAL_LOST`. Restoring just the corresponding zero-settled, zero-released lines in private copies produces `ADMIT` for both. The published duration-halt control at line 1053 passes unchanged. A missing blob prevents cached receipt return for that invocation. Another request may use a correctly witnessed and reconciled settlement. The regression test is `TestDraft26ZeroHaltSettlementReconstruction`.

## Draft.25 closure

The S1 and S3 abbreviations below denote the first and third security suites in the results table. Lines refer to the current draft.26 versions.

| Prior finding | Current fixture and location | Observed evidence |
| --- | --- | --- |
| B1, standalone ClauseObject | S1:1235 `d25m-g-wire-untyped-clause-exact3-admit` | ADMIT. Raw bytes pass canonical parsing, the 65,536-byte bound, the closed clause schema, time checks and quota/predicate semantics under RUNNERS §4.1. |
| B2, unbounded R8.5 parent | S3:79 `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` and S3:884 `d26-fix14-fork3-cl2-unbounded-parent-axis-admit` | Both ADMIT. A child may introduce a quota on an unbounded axis. Exact shared tuples still obey the parent ceiling. |
| B3, session-state open seed | S3:883 `d25m-l-bearer-extra-count-other-max0-admit` | ADMIT. The published bearer seed now satisfies `request_id == session_id`. The mismatched-ID and Core-only controls at S3:894–895 refuse. The matching-ID control at S3:913 admits. |

## Normative upgrade coverage

| Scope | Evidence and result |
| --- | --- |
| FIX-01–04, FORK-6(2), FORK-8(1) | Applied Ed25519 canonical decoding, nonidentity and prime-subgroup checks, Ed25519/P-256 point deduplication, FIDO2/CBOR limits, Step 7b and top-level Step 9b.4. Checked raw clause handling, RFC 3986 locator rules, IPv6 endpoint normalization, role-key separation and Nostr relay keys. S1 and the wire suite both pass. Normative locations include SPEC-01:87,93,125,215,235,237,245 and SPEC-03:23,43,95. |
| FIX-05–08, FORK-8(2) | Exercised terminal binding before a trusted epoch anchor, persisted `tea_verified_at`, custody-on defaults and mandatory pre-segment checks, four fraud modes, the `0x0b` rollback limit and registration-scoped handover gossip vetoes. Closed fraud/policy schemas were loaded directly. `TestDraft26LogHeadPersistence` checks the stored head and TEA state identifier. See SPEC-05:128,162,184,193,215,245 and RUNNERS:248–252. |
| FIX-09–12, FORK-1, FORK-5, FORK-8(4) | Checked indexed recovery/cancel events, inert non-SegWit-v0 rebinds, emancipation by HASH160 of either compressed-key parity and the two P2WSH paths. Verified incoming assent anchors, pending recovery after a burned continuation, calendar and guardian boundaries, active-block/parent causality, Witness W and paginated Tier‑2 SPV. S1, ledger and S2 all pass. See SPEC-02:68, SPEC-04:130,193,230,246,258–264 and PROFILE-artifact-v1 §5. |
| FIX-13–14, FORK-2, FORK-3 | Exercised contract formation-height precedence including a zero lower bound at tip, and verified all 271 assent, contract-assent, termination and verdict cases. Implemented deterministic quota-class collapse, forced assignments, an eight-class bound and memoized allocation with shared-tuple ceilings, unbounded axes and orphan-pool rejection. See SPEC-05:71 and SPEC-06:105–108. |
| FIX-15–16, FORK-4, FORK-6(1), FORK-8(3) | Replayed fenced journals, scoped nonces, open/close and optional-module gates, zero-debit halt accounting, and risk-class-2 session opening. Exercised staged pre-authentication and journal postconditions, migration spend hints, federation approval and metering, mail metadata, and local host pinning. The CL-1 through CL-5 cases run in the regular suites. All ten remaining row differences are documented above. The additional witness-handoff observation below qualifies the scope of atomicity. |
| FORK-7 and FIX-17 | CONFORMANCE:68,70 and ADR-038 describe signer trust roots, promotion and maturity requirements. The draft has ten `vectors` maturity headers and one `prose`; the 11/11 `dual-impl` header requirement applies at RC/final. This audit verified the draft corpus and local Go measurements. Release workflows, signing authority and the live daemon were outside the permitted execution scope. |
| FIX-18 and FIX-19 | ADR-007:31 documents the locator registry. The S2 termination case mentioning FIX-18 passed. All 72 vector notes explicitly tagged FIX-19 were checked: seven ledger rows plus 12, 37 and 16 rows in S1, S2 and S3. |
| FIX-20 | No definition under the literal identifier `D26-FIX-20` was located in the permitted corpus or vector notes. All published suites ran. Specific attribution of a rule or row to this identifier remains unverified. |

## Additional observations outside the ten row differences

- The independent physical-coherence audit examined 3,583 snapshots and honored 76 explicitly exempt negative cases. It found one non-exempt contradiction at `vectors/security-conformance-02-logs-contracts-spv.json:1400`, `d26m-s12f-pt-hop-tx-construction-propagate-refuse`. Outpoint `6eeba0ed…1396:1` names `a736d5aa…b2b9` as spender while its indexed input list is empty. The protocol row gets its intended refusal. Correct the reciprocal spend, or declare the intended malformed-chain exemption under RUNNERS:138.
- A separate persisted-state check found that S2:1229, `d26m-s4-pretea-journal-1hop-h-eq-tea-admit`, places transaction `0f41b029…7883` at height 749905 in the seed and 749904 in the supplied transaction index. Both block hashes map to active heights. The warm-TEA rule accepts the persisted active block and reproduces ADMIT. The two coordinates should agree.
- At S3:946, `d26m-s7-fed-p2-preauth-rcpt-key-mode-0w`, the scalar SLNK hint and the indexed output of transaction `334255…c193` carry different commitments. The expected pre-authentication SEAL_SPENT and zero writes are observed. This fixture cannot also serve as evidence of an intact issuance frame. See SPEC-02:270.
- RUNNERS:182 still describes the `device_proof` ban using “non-FIDO2” expected policies. SPEC-03:102 makes the ban unconditional when an explicit expected policy is supplied. The runner applies the unconditional rule. The published corpus produces no comparison failure on this point.
- **Atomicity under a writer handoff.** In `TestAuthenticatedOverlayWitnessHandoff`, staging two authorized closures leaves both heads unchanged. Moving the writer token on the second external advance yields `JOURNAL_FENCED` with one durable closure and both heads at position 1. SPEC-06:203 uses the word “atomically” for buffered writes. SPEC-06:212–214 defines per-entry CAS and SPEC-03:204 anticipates a CAS split between two writes. The Go runner guarantees pre-authentication isolation and per-entry fencing on this path. Indivisibility across a whole multi-entry flush would require an additional witness guarantee. The pinned write-race selector cannot inject a handoff on a chosen advance. This distinction merits clarification before claiming whole-batch atomicity.

## Independent attestation measurements

Both worked examples in CONFORMANCE §4.1 pass: `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` for the two-file manifest and `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` for the normalized runner heading.

| Field | Observed SHA-256 | Input and comparison |
| --- | --- | --- |
| `normative_tree_sha256` | `2ffc739806a8edb3699359d16f0eb21c5b844c03fe5813825ee81d5a846c2442` | 41 source files, raw bytes. Matches pin. |
| `normative_content_sha256` | `c1710dab23b90aa427e2058698590beac1fed9c28d0522d4f338187c342f87fc` | 41 files after the exact §4.1 label substitutions. Matches pin. |
| `vectors_tree_sha256` | `7917ff457460ba91dcbfdc1e16b4be024ab6cb28d8a911844fd3e5071da89f31` | 11 raw suite files in ASCII path order. Matches pin. |
| `live_traces_sha256` | `7434424e28c027660f15743f402c58c4d5ae227effa779e4719d9edbdc6fc176` | Parsed the observed-traces.json entry in conformance/traces-regtest/SHA256SUMS:1, as permitted by §4.1. Matches pin. The trace archive itself was outside the allowlist. |

The tool independently hashed all 11 suite files and validated their filename-to-digest mapping against `VectorSuiteDigests`. The §4.1 signing preimage has exactly eleven fields. Its suite commitment is `vectors_tree_sha256`. The schema reserves `status: "pass"` for qualifying results. Accordingly, [attestation-metadata.json](attestation-metadata.json) contains the eleven measured fields with `status: "fail"` as an unsigned diagnostic. It cannot qualify for signing. The actual transcript is [out.ndjson](out.ndjson), with its byte hash and row count in [out.ndjson.sha256](out.ndjson.sha256).

## Reproduction

Run from `audit-artifacts/draft26-cleanroom-go/go-runner/` in the delivered branch, using Go 1.25 or later.

```sh
CGO_ENABLED=0 go test -count=1 ./...
go vet ./...
go mod verify
./run.sh --out ../out.ndjson
go run ./cmd/attest --digests
go run ./cmd/attest --repo-commit cf561e5efb7fa6313beb2d3c8d16920713419a24 --observation --out ../attestation-metadata.json
(cd .. && shasum -a 256 -c out.ndjson.sha256 && wc -l out.ndjson)
```

The ordinary tests, vet and module verification pass. The runner returns 1 after writing all 4,572 rows because ten vectors disagree. The attestation command independently reruns every suite and compares the emitted stream with the saved bytes. The optional physical audit above can be repeated with `CGO_ENABLED=0 go test -tags fixtureaudit -count=1 -run '^TestPhysicalFixtures$' -v .` and returns 1 for its published-fixture finding.
