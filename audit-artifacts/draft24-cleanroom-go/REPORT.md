# SealLink draft.24 independent Go conformance audit

**100.00% parity checkpoint — GAP.** The verifier matched **3,411 / 3,414** published expectations (**99.91%**). Three security fixtures expect admission despite conflicting evidence in their own inputs. All nine suites ran, with zero skipped or unimplemented rows. The unsigned metadata records the failed qualification. A passing Go release attestation cannot be issued for this run.

| Input or output | Verified value |
|---|---|
| Release | `v1.0.0-draft.24` |
| Annotated tag object | `d54911cd6e383e234950fcc8861bf9f5e1da5620` |
| Release commit | `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` |
| Release tree | `487552175261ab2c8d2a81c6b785d1ef597ac5d5` |
| Go source commit | `72a16c95578def635b66827751d2f2a03acbbd3b` |
| Observed canonical NDJSON SHA-256 | `cc393a802fdd927bfe8d21fc180d0ba36cfcd0f82806a8fad2faf0df25924ed9` |
| Requested canonical NDJSON SHA-256 | `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff` |

The implementation starts from the authorized clean-room Go source at `21e0bb17810e81f057c44554df5f128ac4e06f13`. A sparse checkout exposed the permitted normative documents, schemas, registries, vectors and trace checksum inventory. The audit used zero repository reference-tool files and zero Rust branches. The initial run matched 3,319 rows. The changes recovered 92 net matches and implemented checks that exposed three legacy fixture defects.

## Portable suite results

An expected refusal that matches its computed refusal code counts as a pass. Each multi-step scenario also checks its declared side effects.

| Suite | Cases | Passed | Failed | Skipped |
|---|---:|---:|---:|---:|
| constraints-and-schemas | 120 | 120 | 0 | 0 |
| ledger-scripts-and-opreturn | 101 | 101 | 0 | 0 |
| refusal-coverage-matrix | 90 | 90 | 0 | 0 |
| security-conformance | 2,891 | 2,888 | 3 | 0 |
| trace-01-mail-offline-revoke | 4 | 4 | 0 | 0 |
| trace-02-guardian-succession-assent | 8 | 8 | 0 | 0 |
| trace-03-delegation-pool-single-use | 9 | 9 | 0 | 0 |
| trace-04-agent-guardian-intake | 4 | 4 | 0 | 0 |
| wire-jcs-and-hashes | 187 | 187 | 0 | 0 |
| **Total** | **3,414** | **3,411** | **3** | **0** |

`out.ndjson` contains 510,274 bytes. A separate check verified every line's UTF-8 canonical serialization, single LF, exact five keys, verdict enum, refusal-code registry membership, suite order, unique identifiers and trace-step order. The 90 refusal-matrix IDs and 2,891 security IDs match their respective arrays in order. Controlled changes to expected outcomes left observed verdicts intact. As a diagnostic only, hashing the published expected representations of the three disputed rows in place of their observed representations in memory reproduced the requested SHA-256 exactly. The delivered file contains the three original Go observations with `ok:false`.

## Three blocking fixture discrepancies

All three are **class B, fixture versus normative rule**. There are zero outstanding class A Go defects among the three differing rows. Each control uses a newly parsed in-memory copy and the same verification path as the unmodified case.

| Source and vector ID | Expected → observed | Evidence and single-field control |
|---|---|---|
| `vectors/security-conformance.json:770` · `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` | `ADMIT_AUTONOMOUS` → `REFUSE / ORIGIN_STATUS_INCOMPLETE` | `SPEC-04-origin-and-guardianship.md:265` requires a truncated, superseded B₁ history to have `first_error_height > cutoff`. The fixture gives 749744, exactly `749600 + 144`. Both 749743 and 749744 refuse. Changing only the first error to 749745 admits. |
| `vectors/security-conformance.json:2172` · `d19-mc5-sri-cross-handover-tea-admit` | `ADMIT` → `REFUSE / CHAIN_FRAME_INVALID` | The TEA is itself the root epoch's sequence-one checkpoint. Its declared `log_root_height` is 749980 and its confirmed transaction height is 749200. `SPEC-05-contracts-and-credentials.md:155–157` defines the field as the latter height. The Go verifier applies the invalid-anchor refusal to this semantic conflict. It uses the anchor transaction itself, with no traversal below the TEA. Changing only the declared height to 749200 admits. |
| `vectors/security-conformance.json:2219` · `d19-mc5-fraud-target-sid-journal-head-admit` | `ADMIT` → `REFUSE / CHAIN_FRAME_INVALID` | Two persisted terminal heads belong to the same lineage. The root head establishes 749200. The descendant stores its own confirmation height, 749220, as the root height. `SPEC-05-contracts-and-credentials.md:157,186,189` requires the root height to propagate and a mismatched interior head to refuse. `schemas/invocation.schema.json:931,949` gives the same field meaning. Changing only the second head's `log_root_height` to 749200 admits. |

The fixture repairs are small. For line 770, retaining the equality case and changing its expected verdict would test the newly tightened boundary directly. For lines 2172 and 2219, correcting the two height fields would preserve the intended positive scenarios. The regression tests cover both the published inputs and the single-field controls. [Origin controls](go-runner/origin_draft24_test.go) · [Log controls](go-runner/log_draft24_test.go)

## Independent §4.1 digests

The Go code hashed each regular file, formed `rel:lowercase_sha256\n` entries sorted by relative path, and hashed the resulting manifest bytes. The raw and normalized manifests each cover 41 paths. The vector manifest covers nine. The fourth value comes from the unique `observed-traces.json` entry in the permitted checksum file, as prescribed for a clean-room run. [Digest implementation](go-runner/internal/attestation/corpus.go) · [Normalizer](go-runner/internal/attestation/normalize.go)

| Field | Independently obtained SHA-256 | Release pin |
|---|---|---|
| normative_tree_sha256 | `0b9d827c47466ead1d98220c9e24626ce3186156684b9a7f836e18c11d5793ce` | Match |
| normative_content_sha256 | `0f0a264802b61644853257fdb64af826cea7eaee9d8c1fd43c82f879d6f167df` | Match |
| vectors_tree_sha256 | `a1a0c9351fc693a3db30e7772eab186e2753bbf607def4e2bf750838ec8346d7` | Match |
| live_traces_sha256 | `3d6570d21d0e82653a978674de54ac13d66b5156c505f6d0e6dd01ba41b88a05` | Match |

Both worked examples pass. The two-file mini-manifest gives `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. The normalized runner heading and version line, including the original backticks, give `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`. [Golden tests](go-runner/internal/attestation/corpus_test.go)

## Draft.24 upgrade coverage

| Fixes | Evidence from the permitted inputs and the Go run |
|---|---|
| 01 | Invocation and bearer paths bind actual body, brief, tool input or guardian message bytes to their signed digests. A signed tool path requires an actual execution path. Dedicated tests distinguish omitted, null, empty, malformed and mismatched bytes. Security lines 2820–2824 pass. |
| 02, 04–07 | Checked TEA historical inclusion and consistency, anchor stopping, Mode 4 permanent-EOL handling, same-epoch evidence, K1 rotation, persisted predecessor walks, freeze scope, cold peaks and reorg state. Security lines 2825–2847 pass. The two older height witnesses above prevent full log parity. |
| 03 | All eight specification headers and three profile headers report decided status. `OPEN-QUESTIONS.md:16` records chain-tested maturity for OQ-006 while its production propagation question stays open. |
| 08–10 | Checked post-authenticated guardian closures, ordered rebind, recovery and cancellation, MTP causality, the 16-attempt bound, straddle/resignation rules, and historical custody boundaries. Tier 2 checks cover header binding, SegWit rejection for legacy firstupdate, policy compilation, cursor `h_seg` and `last_tx_index`, and direct historical lookup. Security lines 2848–2858 and 2864 pass. The superseded B₁ equality witness remains disputed. |
| 11–12 | Checked whole-parent R8.5, duplicate clauses/quotas, root-first contract issuance, multi-capability quota fallback, fenced recovery and restart, shared seal closures, statement-head ordering, session metering, migration fencing and federation limits. Security lines 2861–2869 and 2870–2893 pass. |
| 13–15 | Checked exact RP and host binding, native origin and CBOR validation, restricted locators and endpoints, curve validation for every Nostr name, and the primary-name-only disjointness rule. Includes future clock skew, multisignature dormant-pin conflicts and legacy fixture alignments. Security lines 2859–2860 and 2894–2897 pass. All 187 wire rows pass. |
| 16–17 | Checked runner journal defaults, the physical-coherence scope in `vectors/RUNNERS.md:134`, and Mode 4's conclusive refusal set in `SPEC-05:226`. Reviewed the corresponding ADR scope updates. |
| 18–22 | Checked the available release-contract language for signer grammar and promotion byte identity in `CONFORMANCE.md:68–70,107`, the allowed trace inventory, and the published portable scenarios, including the ten 0x13 fixtures carrying the FIX-21 annotation. The release also describes SSH-key extraction, numeric RC ranking, floor and mutation gates, and release traceability. Their implementation and release CI execution are outside the permitted inputs. The Go result covers the portable runner and attestation digest contract. |

The four portable traces contributed 25 independently executed steps. The released regtest README separately records 111 live checks and four offline assertions. This audit read its checksum inventory and did not run a Namecoin node. [Portable trace contract](../../vectors/RUNNERS.md) · [Regtest inventory](../../conformance/traces-regtest/README.md)

## Additional contract findings

- **Class B, quota wording.** `SPEC-06-grants-and-delegation.md:69` specifies zero starts for a checkpoint and describes absent duration as an error. `PROFILE-agent-v1.md:106` and `registry/constraints.json:75,87` require one start for a checkpoint, and zero starts and duration for a halt. Go follows the action profile and registry. The fixture at `vectors/security-conformance.json:2884`, `d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered`, passes.
- **Class B, Tier 2 runner coverage.** `SPEC-02-ledger-and-names.md:153` and `PROFILE-artifact-v1.md:71` define historical queries before a custody break. `vectors/RUNNERS.md:248` and the closed inputs at `schemas/runner-contract.schema.json:6732,6743` omit `at_height` for `tier2_name_history`. The Tier 1 counterpart is `vectors/security-conformance.json:2850`, `d24-fix10-f14-at-height-before-hseg-survives-spam-admit`. A direct Go test verifies the pre-break owner and stop height, then confirms the runner schema rejects that otherwise valid request. [Tier 2 control](go-runner/wire_draft24_test.go)
- **Class B, log-head representation.** `vectors/RUNNERS.md:180` lists `ancestor_log_ids` among persisted log-head fields. The closed journal body in `schemas/invocation.schema.json:925–988` excludes it. Go reconstructs lineage from `predecessor_log_id` as required by `SPEC-05:186`. The warm-ancestor cases at `vectors/security-conformance.json:2836–2837` pass.
- **Class B, recoverable legacy seed.** In `vectors/security-conformance.json:1602`, `d17-mut-log-reorg-same-state-id-admit`, the orphaned root sequence-one head has confirmed height 749990 and declares root height 749200. The winning checkpoint is actually at 749200. Verified re-anchoring restores a consistent head and the row admits as expected.
- **Physical fixture evidence.** A separate tagged audit examined 2,708 snapshots and exempted 26 explicitly malformed negative cases. It reported 29 missing corroborations, comprising 26 named spenders without indexed inputs and three confirmed inputs without a reverse spend entry. It found zero contradictory physical facts under its checks. `vectors/RUNNERS.md:134` permits partial negative snapshots. The tagged test exits nonzero on missing evidence and prints the suite, case ID and affected outpoint. These observations add zero portable verdict mismatches.

## Reproduction and metadata

From `audit-artifacts/draft24-cleanroom-go/go-runner`, using Go 1.25.14 on darwin/arm64 with CGO disabled:

```sh
export CGO_ENABLED=0
go test ./...
go vet ./...
./run.sh --out ../out.ndjson
go run ./cmd/attest --digests
go run ./cmd/attest --observation --repo-commit 72a16c95578def635b66827751d2f2a03acbbd3b --out ../attestation-metadata.json
(cd .. && shasum -a 256 -c out.ndjson.sha256)
```

The unit tests and vet pass. The canonical run writes all rows and exits 1 for the three disagreements. An independent replay in the attestation command verified the on-disk byte digest. To reproduce the optional snapshot audit, run `go test -tags fixtureaudit -count=1 -run '^TestPhysicalFixtures$' -v`.

`attestation-metadata.json` contains all eleven field names, independently obtained digests, the observed 3,414-row transcript hash and the implementation commit. Its `"status":"fail"` marks an unsigned diagnostic. `CONFORMANCE.md:101–105` and `independent-verification.schema.json:85–86` permit only `"status":"pass"` for an implementer attestation. The standard attestation command enforces that requirement. No key was used.
