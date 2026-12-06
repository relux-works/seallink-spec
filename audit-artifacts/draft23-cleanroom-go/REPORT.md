# SealLink draft.23 independent Go conformance audit

**GO for the Go portable conformance gate. NO-GO for an unconditional v1.0.0-rc1 freeze.** All 3,261 published rows passed, with zero skips, failures, waivers or byte discrepancies against the release digest. The four attestation inputs match. One rule-precedence question remains outside the corpus when a post-custody-break cutoff predates registration. Before freezing, resolve the Tier 1 / Tier 2 behavior and pin it in a paired vector. The release gate in `CONFORMANCE.md:63–68` also requires signed Go and Rust evidence. This submission supplies the unsigned Go signing payload.

## Revisions and isolation

| Item | Verified value |
| --- | --- |
| Specification tag | `v1.0.0-draft.23` |
| Annotated tag object | `d750960bd4acf0d7b05a84d4cec09d95024faff6` |
| Specification commit | `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` |
| Specification tree | `5aa98fec19359ed4784e03819babb7cd29c42ca1` |
| Prior clean-room Go source | `949913481e5c6a9a26150bad1b11a790d13c6ff5` |
| Go implementation commit bound by the payload | `e8ea107bc0ad4410c775bc941dd5708a8d13f6d5` |
| Runtime | `go1.25.14 darwin/arm64`, `CGO_ENABLED=0` |

The source checkout was sparse. The only implementation imported was the authorized draft.22 Go module. The verifier, diagnostics, tests, corpus reader and digest checks used the allowed specification, schemas, registries and fixtures. No Python reference program, repository tool, Rust source, previous Go output or previous attestation was used as an oracle. The requested Git object identities were checked directly. The signer trust lists are outside this reader corpus.

## Portable results

| Required vector suite | Passed / total | Failed | Skipped |
| --- | ---: | ---: | ---: |
| constraints-and-schemas.json | 68 / 68 | 0 | 0 |
| ledger-scripts-and-opreturn.json | 100 / 100 | 0 | 0 |
| refusal-coverage-matrix.json | 90 / 90 | 0 | 0 |
| security-conformance.json | 2,813 / 2,813 | 0 | 0 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 | 0 |
| wire-jcs-and-hashes.json | 165 / 165 | 0 | 0 |
| **Total** | **3,261 / 3,261 (100.00%)** | **0** | **0** |

`out.ndjson` is 486,575 bytes. Its SHA-256 is `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`. All rows use restricted JCS, a final LF, five closed fields, a registered code exactly for `REFUSE`, the §7 suite and case order, and the 1-based trace step identifiers. A correct negative predicate can emit `verdict="FAIL"` and `ok=true`. The SHA comparison follows execution and serialization. Tests also change a fixture oracle in memory and check that the underlying observed decision survives the resulting failed assertion.

## Independent attestation digests

| Field | Computed SHA-256 | Pinned comparison |
| --- | --- | --- |
| normative_tree_sha256 | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` | Match |
| normative_content_sha256 | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` | Match |
| vectors_tree_sha256 | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` | Match |
| live_traces_sha256 | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` | Match |

The Go code hashes the 41 normative files and nine vector files using sorted relative POSIX paths, a literal colon, the lowercase file digest and one LF per entry. Its content pass normalizes only the prescribed release labels, including the release-qualified references in the two conformance schemas. The code tests both component hashes of the worked example and the final mini-golden `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. For live traces it reads the unique `observed-traces.json` entry at `conformance/traces-regtest/SHA256SUMS:1`, as §4.1 permits.

`attestation-metadata.json` contains the eleven-field §4.1 signing preimage with a single trailing LF. Its `repo_commit` identifies the commit containing the code and transcript. A later commit adds the payload to avoid a self-referential hash. No authorized Go signing key was provided. The closed schema at `conformance/schemas/independent-verification.schema.json:67–108` defines signed implementation records and the combined manifest. The standalone unsigned preimage is defined in `CONFORMANCE.md:99–103`.

## Five prior Go discrepancies

References below point to the single physical line of each case in `vectors/security-conformance.json`.

| Line and vector ID | Replayed observation |
| --- | --- |
| 999 · `d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit` | `ADMIT`. The verifier derives the new multisig owner and a false tip-value-validation bit. An authorized rotation preserves continuous custody. |
| 1592 · `d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse` | The chain observation passes, then the truncated ward history produces `ORIGIN_STATUS_INCOMPLETE`. The separate stale-tip control at line 2779 refuses `CHAIN_TIP_STALE`. |
| 1863 · `d19-mc1-inv-unbound-journal-ew-wrong-net` | Explicit `chain_scope: null` and the conflicting witness network produce `CHAIN_MISMATCH`. |
| 1864 · `d19-mc1-inv-unbound-journal-ew-wrong-gen` | Explicit null scope and the conflicting witness genesis produce `CHAIN_MISMATCH`. The Go tests also exercise omission of the scope. |
| 2050 · `d19-mc3-cand-fin-bad-owner-policy-refuse` | With a genuine `NAME_NEW` funding prevout, execution reaches the candidate's mismatched owner policy and refuses `ORIGIN_BINDING_INVALID`. |

## Draft.23 verification coverage

The numbered topics below follow the pinned commit message. Several fixtures use finer or different identifiers, such as `d23-fix07b` for part of FIX-08. Security line numbers refer to `vectors/security-conformance.json`. Wire line numbers refer to `vectors/wire-jcs-and-hashes.json`.

| Release change | Evidence and result |
| --- | --- |
| 01 · Release issuer selection | The global longest eligible prefix must identify one issuer. A more specific issuer wins, a broader issuer loses and a multi-issuer tie refuses `ARTIFACT_POLICY_DENIED`. Artifact profile line 31 and security lines 2722–2724. |
| 02–04 · Rebind, Mode 4 and Namecoin script decoding | The Go verifier discards self-change, foreign-name decoys and ineligible offer heights, isolates presenter origin evidence from fraud conviction, and accepts an `OP_NOP`-only separator while checking minimal pushes. Security lines 2725–2734 and 2816–2817. |
| 05 · Trusted epoch anchors and consistency | Mandatory ancestor lists and endpoint checks, stop-at-anchor, historical batch membership, direct continuation state-ID binding and durable `LOG_COMPROMISED` are exercised. The RFC 9162 reducer uses both initializer branches, refuses `first=0`, and checks proof size and endpoint roots. SPEC-05 lines 155–160 and 195, log schema lines 399–406, security lines 2735–2744, 2782–2783, 2799 and 2805–2814. |
| 06 · Pre-authentication writes | The runner inspects the actual journal head and new closure entries where the input requests zero writes. Tests also inspect the CAS witness and demonstrate that a matching refusal with an unexpected append fails the row. SPEC-06 line 204 and security lines 2745–2753. |
| 07–08 · Custody and compromise cutoff | Page handoff uses the computed cursor, keeps `custody_broken` monotonic and enforces the terminal custody requirement. Tier 1 checks the confirmed segment floor, the exact-height boundary and durable log-seal cutoff by root height. Artifact profile lines 67–71, SPEC-02 line 153, SPEC-05 line 105, security lines 2754–2760 and 2800–2802. See finding B1 below. |
| 09 · Bearer tokens | Closed, superseded and cross-session token reuse are refused. An active session can extend with its current token. A Go control checks both journal and witness state after a name-recipient token collision. SPEC-06 lines 186–188 and security lines 2761–2764, 2788 and 2815. |
| 10 · ChainView coherence | The separate physical-fixture scan covers 2,624 snapshots. Results and the negative-case annotation issue appear below. |
| 11–12 · Migration, SSRF and WebAuthn | The migration checker strips MIME parameters and denies all four named secret basenames. The wire verifier applies the registered public-host grammar and address exclusions. WebAuthn compares the expected host and effective port. SPEC-07 line 30, SPEC-01 lines 90 and 233, security lines 2765–2772 and wire lines 1535–1554. |
| 13–14 · Rule, runner and schema parity | All 98 security cases appended since the previous Go baseline executed. The crypto suite checks signature equations and FIDO2 challenge, RP ID hash, type and CBOR handling. Additional tests cover the ward lifecycle, administrative override bounds, policy pairing, true journal deltas and trace-02 recovery inputs. See the runner-contract errata below. |
| 15–18 · Attestation, promotion and release controls | The raw and normalized 41-file hashes, nine-vector hash, mini-golden and unsigned payload were recomputed. The release obligations appear in CONFORMANCE lines 63–103 and ADR-038 line 34. Signer separation, workflow ancestry enforcement, promotion execution and reference-gate self-tests require evidence outside the allowlist and were not qualified by this audit. |
| 19–20 · Vector regeneration, live evidence and floors | Repeated independent Go executions reproduce the pinned transcript. The runner validates the required suite list in `conformance/floor.json`. The allowed regtest README line 3 records 111 live and four supplementary verdicts with 19 action bytes. This run checked the published live-trace hash entry. It did not execute the reference generator, live nodes, CI promotion or Python mutation-rate calibration. |

## Findings and release impact

**A — Go implementation.** The upgrade corrected implementation and harness issues, including the script separator, custody handoff, historical log checks, token collision handling, WebAuthn port comparison and trace-02 recovery inputs. All published cases and assertions pass after the corrections. No known residual Go-versus-corpus discrepancy.

**B1 — Decide the post-break cutoff precedence before freeze.** For an owner-authored `0x0b` after a custody break with `h_c < registration_height <= h_seg`, `spec/SPEC-02-ledger-and-names.md:153` requires the frame to be strictly inert and expressly forbids a frame error. Line 268 requires the registration lower bound. `profiles/PROFILE-artifact-v1.md:71` says Tier 2 follows Tier 1 and requires `registration_height <= h_c` on every page, with `TICKET_PROOF_INVALID` on failure. Go applies the post-break exception in Tier 1 and the page-specific rule in Tier 2. The signed suite exercises the lower bound in `d18-dec5-tier2-0x0b-below-registration-height-refuse` (security line 1711) and post-break inertness in `d23-fix07b-post-theft-0x0b-cred-before-hseg-inert-admit` (line 2758). It provides no paired vector for their intersection. Specify which test takes precedence, or explicitly define the intended tier difference, and add a cross-tier case.

| Other category B findings | Affected fixtures and impact |
| --- | --- |
| `vectors/RUNNERS.md:277` describes `*_bad_sig` members under `device_signature_algorithms`. | The five actual `negative_signaturesets` IDs are `sigset-p256-tampered-sig`, `sigset-ssh-ed25519-tampered-sig`, `sigset-ssh-ed25519-wrong-namespace`, `sigset-fido2-es256-tampered-sig`, `sigset-fido2-eddsa-tampered-sig` in `vectors/wire-jcs-and-hashes.json:3236,3272,3308,3344,3384`. The runner evaluates the signatures at those published IDs. |
| `vectors/RUNNERS.md:307` names `expected_action`, `expected_criticality` and `expected_loc_type` fields. | `opreturn_criticality#future-0x15-forward_only` and its neighboring entries instead provide a `decoded` object. Go checks the actual decoded fields, including `action` and `critical_scope`. See `vectors/ledger-scripts-and-opreturn.json:447–454`. |
| Policy-apply pairs a typed statement before checking its host, but the equality list places the host check before the kind check. | `d23-fix14-m21-policy-apply-wrong-statement-kind-refuse` (security line 2791) presents a `profile-section` without a host member. `spec/SPEC-03-identity-and-custody.md:193` and `vectors/RUNNERS.md:171,219` should explicitly discriminate the statement kind before reading a kind-specific subject. Go returns the specified pairing refusal `MANIFEST_MISMATCH`. |
| Negative-fixture annotations under `vectors/RUNNERS.md:127–128`. | Five non-exempt negatives intentionally contain incomplete or inconsistent block observations. Their verifier refusals all match. The rows listed below should explicitly label the intended observation defect or the contract should clarify the permitted negatives. |

The optional physical scan flagged five negative cases in `vectors/security-conformance.json`. Four lack an active block mapping for a reported confirmed record. Line 2024 supplies conflicting confirmation information across name history and the transaction record.

| Line | Case |
| ---: | --- |
| 1926 | `d19-mc2-name-orphan-update-block` |
| 2024 | `d19-mc3-v13-tx13-height-mismatch-rejected` |
| 2421 | `d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse` |
| 2603 | `d21-fix28-orig-b1-missing-block-hash-refuse` |
| 2645 | `d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse` |

The scan honored 21 explicit negative exemptions and found no contradictory positive snapshot. Its other 29 diagnostics concern missing corroboration across 25 referenced spending transactions absent from the projection but never asserted absent by the node, one spender without indexed inputs, and three outputs without an optional reverse-spend field. These observations establish no physical contradiction. The diagnostic test exits nonzero when it emits findings, independently of the canonical suite result.

## Reproduction

From the delivery branch, with Go 1.25 or newer and the modules in `go.sum` available, run the following commands.

```sh
cd audit-artifacts/draft23-cleanroom-go/go-runner
export CGO_ENABLED=0
go test ./...
go vet ./...
./run.sh --out ../out.ndjson
go run ./cmd/attest --digests
go run ./cmd/attest --repo-commit e8ea107bc0ad4410c775bc941dd5708a8d13f6d5 --out ../attestation-metadata.json
(cd .. && shasum -a 256 -c out.ndjson.sha256 && wc -l out.ndjson)
```

To reproduce the separate physical-fixture diagnostics, run `go test -tags fixtureaudit -run '^TestPhysicalFixtures$' -v -count=1` in the Go module. The unit tests and portable suites run without a Namecoin node. The pinned corpus and exact toolchain identify the evidence for this submission.
