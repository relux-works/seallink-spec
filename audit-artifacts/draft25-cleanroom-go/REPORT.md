# SealLink draft.25 independent Go conformance audit

**GAP — 3,842 of 3,845 checks passed (99.92%).** The runner executed every row in all eleven suites, with three failures and zero skips. Each disagreement is a Class B conflict between a published fixture and its normative contract. All three draft.24 discrepancies cited in the audit request now pass. The Go result does not qualify for the rc1 parity gate.

| Transcript | SHA-256 |
|---|---|
| Emitted `out.ndjson` (654,182 bytes, 3,845 LF-terminated rows) | `f3386199a9590b1815c0e52efa647284684e964acddc31d87fa8cc61724d8539` |
| Required draft.25 transcript | `03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9` |

An independent readback found exactly three `ok:false` rows. Substituting the three published expectations in memory for a digest comparison reproduced the required hash. This localizes the entire byte difference, including suite and row ordering, to those three decisions. The checked-in transcript contains the original Go observations.

## Target and inputs

| Item | Verified value |
|---|---|
| Tag | `v1.0.0-draft.25` |
| Annotated tag object | `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548` |
| Spec commit | `93eb5971579f5acc0088fda1f06384f96fe53363` |
| Spec tree | `a974ab2ebef14acd141e7d84697e9a1edb97a81c` |
| Authorized prior Go source | `efbdf6ee997ff16f9743b16287281962e84ea92e` |
| Audited Go implementation commit | `2b9ffce2031aeb31f46790e2dc012f80f4d9e70e` |
| Toolchain | `go1.25.5 darwin/arm64`, `CGO_ENABLED=0` |

A sparse checkout exposed the allowed release inputs and the delivery directory. The implementation used the prior Go module and the pinned draft.25 documents and vectors. No file from the repository's tools directory or a Rust branch was read or executed. One reviewer inadvertently opened two external Rust build-status logs in shared temporary storage while looking for Go diagnostics. They contained build progress and suite/schema counts. The reviewer stopped upon recognizing their origin and reported no use of them in implementation or debugging.

## Suite results

| Pinned suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| constraints-and-schemas.json | 131 / 131 | 0 | 0 |
| ledger-scripts-and-opreturn.json | 101 / 101 | 0 | 0 |
| refusal-coverage-matrix.json | 90 / 90 | 0 | 0 |
| security-conformance-01-wire-identity-origin.json | 1,271 / 1,272 | 1 | 0 |
| security-conformance-02-logs-contracts-spv.json | 1,158 / 1,158 | 0 | 0 |
| security-conformance-03-grants-sessions-modules.json | 875 / 877 | 2 | 0 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 | 0 |
| wire-jcs-and-hashes.json | 191 / 191 | 0 | 0 |
| **Total** | **3,842 / 3,845** | **3** | **0** |

The net increase from 3,414 rows comprises 416 security cases, eleven direct constraints/schema rows and four direct wire rows. The runner covers Core, WebAuthn/FIDO2, bearer sessions, service migration, federated screening and artifact notarization. Direct fixtures compare computed results with goldens. Dispatched cases compare observed decisions and postconditions. The four traces use one-based step IDs in manifest order. All emitted rows passed the release row schema and refusal-registry checks.

## Discrepancies

**B1. Untyped clause expects admission through the registered-type pipeline.** `vectors/security-conformance-01-wire-identity-origin.json:1235`, `d25m-g-wire-untyped-clause-exact3-admit`. Expected `ADMIT`, observed `REFUSE / WIRE_TYPE`. The canonical three-key clause passes the LF-in-text and canonical spelling checks. `vectors/RUNNERS.md:206` requires Steps 1–10 and describes `allow_untyped` as enabling the LF exception. `spec/SPEC-01-wire-and-crypto.md:213` requires a registered type at Step 6. Even explicit standalone clause validation rejects the fixture's empty `machine_terms`, since `schemas/contract.schema.json:9` requires `capabilities` and line 31 references that definition. A standalone clause containing just the multiline text passes clause validation. The adjacent noncanonical control at shard 01 line 1236 produces `WIRE_NOT_CANONICAL` as expected. The two validation paths are exercised in `go-runner/wire_draft25_test.go:5`. To preserve a positive ingress case, specify the untyped success path and use a schema-valid clause.

**B2. A delegated ten-call pool has no parent quota to fund it.** `vectors/security-conformance-03-grants-sessions-modules.json:79`, `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit`. Expected `ADMIT`, observed `REFUSE / GRANT_CHILD_WIDER`. The only parent capability permits `mail/read` on the specified mailbox but declares no quotas. The delegated group has two rows at five calls each, backed by a pool of ten. R8.5 requires the pool maximum to be bounded by the sum over matched parent capabilities carrying that quota. The first inequality is satisfied (10 ≤ 10). The second fails (10 > 0). The parent carries no bound contract as an alternative source. Adding the matching ten-call quota to the parent in memory makes the budget check succeed. A separate control exercises an assignment that requires backtracking. See `spec/SPEC-06-grants-and-delegation.md:105` and `go-runner/journal_draft25_test.go:23`. To preserve the ordinal-boundary test, fund the parent and regenerate the dependent signed evidence and hashes.

**B3. The bearer quota case starts from an impossible session-open entry.** `vectors/security-conformance-03-grants-sessions-modules.json:883`, `d25m-l-bearer-extra-count-other-max0-admit`. Expected `ADMIT`, observed `REFUSE / SESSION_INVALID` during seed replay. For `op="open"`, both `request_id` and `session_id` must equal `object_id(open.payload)`. The seed supplies `7b68b63cf993c715f9e091c6c72805ba93d37dfb3895019d51a6e86142c9cf29` and `dbdf66218b6ef28b96d91cecaa7a46d7939493cba34197bba298a70a42e0ac86`, respectively. Correcting only `request_id` in memory makes the entire published lifecycle return `ADMIT`, including the target-scoped quota check that ignores the unrelated resource's zero ceiling. See `spec/SPEC-06-grants-and-delegation.md:183`, `vectors/RUNNERS.md:100` and `go-runner/journal_draft25_test.go:5`. Align the seed IDs to retain this positive control.

No residual Class A failure was identified among the 3,845 observations. The previous three disputed vectors now match at shard 01 line 1126 (unauthenticated issuer role) and shard 02 lines 630 and 677 (policy anchor and persisted predecessor root heights). The height regression test also refuses an inconsistent height introduced in memory for each repaired positive case.

## Independent digest checks

The Go implementation reproduced both §4.1 worked examples. The two-file manifest yielded `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. The normalized RUNNERS heading example yielded `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`.

| Measurement | Input and method | Result, matching release pin |
|---|---|---|
| normative_tree_sha256 | Raw bytes of the 41 normative files, §4.1 manifest framing | `a7f6e3658912cc9986f8bac73fc3e75563cbc76b057d2e4eabf2908e0764c155` |
| normative_content_sha256 | Same files, applying only the specified release-label normalization before hashing | `bad465b92752a7a39d982e747e56816a0d6061346f13be23869372456af23094` |
| vectors_tree_sha256 | Raw bytes of all eleven pinned suites, §4.1 manifest framing | `9a24a29550f56699044978f04ca9876d7a09e71cee6e438f55f536d4e549965d` |
| live_traces_sha256 | Digest for `observed-traces.json` read from `conformance/traces-regtest/SHA256SUMS:1` as authorized by `CONFORMANCE.md:78` | `c02af398fbd201afb7ced3bf0fc88a754c3bcfe7f81169cb02d6c15cc56251f6` |

The live-trace bytes are outside the reader allowlist, so this last check verifies the pinned manifest entry. The program also computes each suite's SHA-256 and validates all eleven names and values against the closed `VectorSuiteDigests` definition. Those individual hashes belong to the release manifest. The unsigned §4.1 preimage carries their aggregate tree digest.

The delivered `attestation-metadata.json` has eleven fields and records the observed output and implementation commit. Its `status` is `fail`. The release schema requires `pass`, so this diagnostic cannot qualify as an rc attestation. It carries no signature.

## Draft.25 changes checked

| Reference | Verification and limits |
|---|---|
| FIX-01, -03, -15, -18 | The allowed corpus supplies no explicit mapping for these four identifiers. The pinned inventory, sharding, suite membership and outputs were independently checked at `CONFORMANCE.md:76`, `vectors/RUNNERS.md:24` and `conformance/floor.json:8`. An identifier-level claim about each of these four changes would require a cross-reference. |
| FIX-02 | `CONFORMANCE.md:70` specifies numeric RC selection, promotion scope and fresh manifest verification. This was a document review. Release workflows and scripts are outside the clean-room inputs. |
| FIX-04 / FORK #1 | Shard 02 exercises pre-TEA ancestry, non-root predecessor denials root, issuer/role/log-ID binding, active-chain spine and the root-height freeze, including same-epoch inclusion. See `spec/SPEC-05-contracts-and-credentials.md:155` and `schemas/log.schema.json:454`. |
| FIX-05, -06 | Root-height consistency, warm predecessor persistence, proof rejection on cold/reorg paths, anchored head upgrade, reorg and authenticated equivocation, Mode 3 root height and Mode 4 continuation all pass. Shard 02 includes 729 log, fraud, credential, notary, release and artifact-ticket cases. See SPEC-05 lines 156, 177, 186, 189, 195–197 and 219–227. |
| FIX-07 | Authenticate-before-write and journal fencing were exercised across admission, session, migration, fraud, member proof, artifact ticket and continuity. A mismatched caller member pin against an authenticated spent-seal leaf produces zero journal writes. See SPEC-06 lines 153, 200 and 215, and SPEC-07 lines 39–45. |
| FIX-08 / FORK #4 | Per-parent quota assignment, exact windows, starts/duration halt limits (including zero ceilings), config on each operation, per-capability session quotas, mail restrictions, export path segments, six-part migration watermarks, seal bounds and member seal behavior were checked. B2 and B3 above prevent two intended positive cases. See SPEC-06 lines 69, 105, 183 and 191, PROFILE-agent lines 105–107, PROFILE-mail line 86 and SPEC-07 lines 30 and 43. |
| FIX-09 | Ward/guardian moderator and arbiter key disjointness, including dormant hashed role pins, and verdict active-chain/Profile-W funding evidence were checked in the contract runners. See SPEC-05 lines 28, 43, 71 and 85–87. |
| FIX-10 / FORKs #2 and #3 | Origin/guardian cases cover the inclusive error-height cutoff, truncated B2 history during activation, over-cap B2 invalidation, B1 veto forfeiture and unknown pre-trigger scripts. See SPEC-04 lines 193, 213–214, 246–248, 257–258 and 265. |
| FIX-11, -12 | Tier-1 historical stop, unsupported script, confirmed-break scan and baseline checks were exercised. Tier-2 verifies the historical snapshot and last block hash across pages, stop marker, compact target conversion and the 18,144-block boundary. See SPEC-02 lines 150 and 153 and PROFILE-artifact lines 58, 68, 71 and 134. |
| FORK #5 | SPEC-05 line 205 attributes the operational TEA/hop-budget fork to D22-FIX-09. ADR-027 line 24 uses the same number for a rejected SPV alternative. The audit found no mapping to a newly identified draft.25 FORK #5 in the allowed inputs. |
| FIX-13, -14 / FORKs #6 and #7 | Checked FIDO2 exact-host defaults and localhost flag, Namecoin service namespaces, endpoint grammar and binary CIDv1, on-curve Nostr keys, `names._` disjointness, x-only policy re-sort across thresholds, auth/owner/issuer precedence, `forward_only` and explicit null executor configuration. See SPEC-01 lines 93, 173 and 235–246, SPEC-03 lines 23, 43, 178–192 and 202, SPEC-05 line 121 and RUNNERS lines 84–85 and 319. |
| FIX-16 | 348 security-row notes explicitly cite FIX-16, distributed 118, 145 and 85 across the three shards. All were executed. The net suite increase of 431 also includes other rows. |
| FIX-17 | A separate structural ChainView audit checked 3,008 snapshots with zero findings, honoring 47 exempt negative cases under RUNNERS line 138. It distinguishes optional omitted cross-references from contradictory materialized evidence. Cross-class statement sequencing is described in ADR-022 line 32. |

One additional editorial inconsistency does not change the transcript. `decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md:31` describes WSS as forbidden in a LocatorUri. `spec/SPEC-01-wire-and-crypto.md:235` and `registry/locator-schemes.json:41` require a WSS locator to pass RelayUri validation. The Go verifier follows the normative registry.

## Reproduction

From `audit-artifacts/draft25-cleanroom-go/go-runner/`, with Go 1.25.5 and its matching GOROOT:

```sh
export CGO_ENABLED=0
go test -count=1 ./...
go vet ./...
go test -count=1 -tags fixtureaudit -run '^TestPhysicalFixtures$' -v .
go run ./cmd/attest --digests
./run.sh --out ../out.ndjson
```

The Go tests, static checks and optional fixture audit pass. The last command returns 1 after writing the complete transcript. To verify its checksum and regenerate the diagnostic metadata from a fresh verifier replay, run:

```sh
(cd .. && shasum -a 256 -c out.ndjson.sha256)
go run ./cmd/attest --observation \
  --repo-commit 2b9ffce2031aeb31f46790e2dc012f80f4d9e70e \
  --out ../attestation-metadata.json
```
