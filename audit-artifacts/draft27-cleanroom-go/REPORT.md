# SealLink draft.27 independent Go conformance audit

## Verdict

**100.00% PARITY PASS against the pinned Go transcript target.** All 4,584 checks passed across 11 suites, with zero failed, skipped or unimplemented checks and zero remaining parity blockers. The 779,690-byte transcript has SHA-256 `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194`, exactly the requested digest. All ten previous discrepancies are closed.

An independent scan of the saved bytes checked the five-field canonical serialization, final LF, suite and manifest ordering, unique IDs, refusal invariant, and `ok:true` on every row. The observed verdicts were 3,244 REFUSE, 888 ADMIT, 177 PASS, 162 ADMIT_AUTONOMOUS, 96 ADMIT_WARD, 15 FAIL and 2 UNCERTAIN. All 15 literal FAIL verdicts are expected false primitive results. Each one passed its golden comparison.

| Suite under `vectors/` | Passed | Executed |
|---|---:|---:|
| `constraints-and-schemas.json` | 133 | 133 |
| `ledger-scripts-and-opreturn.json` | 109 | 109 |
| `refusal-coverage-matrix.json` | 90 | 90 |
| `security-conformance-01-wire-identity-origin.json` (S1) | 1,516 | 1,516 |
| `security-conformance-02-logs-contracts-spv.json` (S2) | 1,425 | 1,425 |
| `security-conformance-03-grants-sessions-modules.json` (S3) | 1,067 | 1,067 |
| `trace-01-mail-offline-revoke.json` | 4 | 4 |
| `trace-02-guardian-succession-assent.json` | 8 | 8 |
| `trace-03-delegation-pool-single-use.json` | 9 | 9 |
| `trace-04-agent-guardian-intake.json` | 4 | 4 |
| `wire-jcs-and-hashes.json` | 219 | 219 |
| **Total** | **4,584** | **4,584** |

The run exercised Core, bearer sessions, service migration, federated screening, artifact notarization and WebAuthn/FIDO2. Each dispatched case used its declared module selection. Negative protocol decisions count as passed checks when the observed refusal and postconditions match. The transcript contains five fields per row, restricted JCS and one trailing LF per row. Suite order matches the ASCII-sorted floor. Matrix and security IDs follow their fixture arrays. Direct sections retain their specified order, and trace IDs use one-based step numbers. Each row passed the canonical-row schema before emission.

## Provenance and independence

| Object | Verified Git identity |
|---|---|
| Annotated tag `v1.0.0-draft.27` | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` |
| Peeled spec commit | `bff37882bcfdc0c13a3f72920d9c4699480a575b` |
| Spec tree | `d42d7b36c3cc271510377954d7864dadacdca163` |
| Previous Go implementation | `fa94aef292e6f34c108984092f9b7a633897fa68` |
| Go implementation used for this measurement | `1192634c3610f526f4a92988f5619fc1adf7fc06` |
| Toolchain | `go1.25.14 darwin/arm64`, `CGO_ENABLED=0` |

I imported the previous Go module into a private sparse checkout. Verification and debugging used the allowlisted draft.27 documents, schemas, registries, vectors and the independent Go code. I also consulted a filtered excerpt of my previous Go report to cross-check the historical discrepancy line numbers. This was outside the enumerated source list for draft.27. The historical cross-check supplied no verifier rules or expected-output substitutions. For the raw trace hash, the requester explicitly authorized streaming the single tagged blob into SHA-256. The checkout excluded repository tools and Rust implementations. Build scratch, diagnostic output and temporary copies were private to this checkout.

This audit measures the Go side of the checkpoint. Its Lean Wave 1 evidence is the specified behavior and its Go reproduction. Lean proof sources, Rust execution and live node operation were outside the source and execution scope. The attestation is the unsigned eleven-field §4.1 signing preimage. The closed dual-implementer manifest separately holds signatures, signers and per-suite hashes. The verifier checks the eleven individual suite hashes against its `VectorSuiteDigests` schema. The recorded implementation commit precedes the evidence commit so the payload identifies the exact measured code without a circular hash.

## Independent digest verification

| §4.1 field | Input | Recomputed SHA-256 | Release pin |
|---|---|---|---|
| `normative_tree_sha256` | 41 raw normative files | `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952` | Match |
| `normative_content_sha256` | Same 41 files, release-label-normalized | `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b` | Match |
| `vectors_tree_sha256` | 11 raw suite files | `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249` | Match |
| `live_traces_sha256` | Raw pinned `observed-traces.json` Git blob streamed to SHA-256 | `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` | Match, also `SHA256SUMS:1` |

Both worked examples passed before qualification. The two-entry manifest produced `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. The normalized runner heading, including its backticks and trailing LF, produced `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`. The Go tool hashed the ASCII-sorted path/digest/LF manifest for each tree and checked normalization counts and JSON validity. A separate standard-library calculation reproduced the three tree digests. The raw trace digest also matched a separate `shasum -a 256` run. No raw trace data was inspected or parsed.

## The ten draft.26 discrepancies

Each row below ran unmodified from draft.27. Line numbers refer to the pinned S3 file named in the suite table.

| Line | Vector ID | Observed result | What changed |
|---:|---|---|---|
| 573 | `d19-mc2-su-recovery-boundary-eq` | `REFUSE / SEAL_SPENT` | Confirmed consumption at boundary equality, zero closure writes |
| 967 | `d26m-s7-grant-eref-preauth-bad-prov-of-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 968 | `d26m-s7-grant-eref-preauth-miss-hman-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 969 | `d26m-s7-grant-eref-preauth-bad-lbl-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 970 | `d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 972 | `d26m-s7-grant-eref-preauth-miss-prov-name-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 973 | `d26m-s7-grant-eref-preauth-miss-pman-0w` | `REFUSE / SEAL_SPENT` | Indexed issuance output |
| 989 | `d26m-s7-zd-halt-refused-settlement-releases-starts-admit` | `ADMIT` | One reservation line reconciles with one settlement line |
| 990 | `d26m-s7-zd-halt-refused-settlement-releases-starts-and-duration-admit` | `ADMIT` | Two reservation lines reconcile with two settlement lines |
| 1002 | `d26m-s10-inv-spent-seal-write-race-fence-refuse` | `REFUSE / JOURNAL_FENCED` | Indexed issuance output lets the check reach the witness race |

Removing the evidence of the indexed issuance output from each of the seven private fixture copies made each return `CHAIN_FRAME_INVALID`. Removing, duplicating, substituting or misaccounting a settlement line in copies of S3:989, 990 and control 1053 produced `JOURNAL_LOST` in all twelve trials. A separate reservation-time test checks the recovery boundary again under the journal lock.

### Five previous observations

| Evidence | Current check |
|---|---|
| S2:1400 `d26m-s12f-pt-hop-tx-construction-propagate-refuse` | Indexed `spent_by_txid` references now agree with supplied inputs. The intended malformed construction still returns `CHAIN_TX_CONSTRUCTION`. |
| S2:1229 `d26m-s4-pretea-journal-1hop-h-eq-tea-admit` | The warm cached head and its indexed transaction now agree at height 749905 and on the block hash. The row admits. |
| S3:946 `d26m-s7-fed-p2-preauth-rcpt-key-mode-0w` | The indexed output supplies the issuance frame. The conflicting scalar hint is gone. The row returns `SEAL_SPENT` with the expected write count. |
| `vectors/RUNNERS.md:182` | The trust-root requirement applies to any supplied `expected_policy`, including the FIDO2 case. |
| `spec/SPEC-06-grants-and-delegation.md:203` | Authenticated buffered writes use sequential, per-entry CAS. Fencing the second append leaves one durable closure with matching local and witness position 1 and returns `JOURNAL_FENCED`. |

### Physical fixture audit

`TestPhysicalFixtures` opened all eleven files and checked 3,602 operational ChainView snapshots, including supplied multi-step and trace state changes. **Zero non-exempt violations.** Exactly 76 negative cases explicitly set `allow_malformed_chain` under `vectors/RUNNERS.md:138` (matrix 1, S1 42, S2 26, S3 7). All 76 expect `REFUSE`. The three primitive suites include deliberately schema-invalid inputs and contribute no operational snapshots. Every canonical runner row, including the exempt physical-negative cases, still ran.

## Normative changes and targeted regressions

| Fork | Rule and independent checks |
|---|---|
| D27-FORK-1 | SPEC-06:163,217. A confirmed `0x11` spend at or below the recovery boundary returns non-closing `SEAL_SPENT`. Verified in ordinary invocation and the reservation recheck, including S3:573. |
| D27-FORK-2 / SBUG-001 | SPEC-01:180–185, `registry/actions.json`, `schemas/runner-contract.schema.json:9234`, RUNNERS:333. Registry and local profile argument types govern cross-form narrowing. For `eq`/`in` under `prefix`/`suffix`, a known string field permits matching values. An integer or unknown field refuses `GRANT_CHILD_WIDER`. The direct adapter uses its separately specified default. |
| D27-FORK-3 / SBUG-017 | SPEC-05:108,128,149. A revocable notary resolves the signing role at the tip. The compromise cutoff compares to the act's anchor height. A cutoff one block after the anchor admits, equality refuses, and a later role rotation rejects the old live policy. |
| D27-FORK-4 / SBUG-028 | SPEC-06:186,191. Sealed backing grants require a persisted, non-empty path that binds every grant in order. Missing/empty, wrong length and wrong root/leaf IDs refuse `SESSION_INVALID`. |
| D27-FORK-5 / SBUG-015 | SPEC-04:211,253. Missing or invalid initial binding material yields `ORIGIN_BINDING_INVALID`. Missing required active post-rebind material yields `ORIGIN_STATUS_INCOMPLETE`. A valid promoted binding can survive the absence of the superseded initial disclosure. |

All twelve new published checks were executed. This count is independent of Go-only regressions.

| Suite and lines | Added vector IDs | Observation |
|---|---|---|
| constraints:4486,4501 | `d27-sbug001-uint53-eq-prefix-refuse`, `d27-sbug001-uint53-in-suffix-refuse` | Both `GRANT_CHILD_WIDER` |
| S1:1522 | `d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit` | `ADMIT_AUTONOMOUS`. The cap short-circuits before reading the truncated target. |
| S2:1430–1431 | `d27-sbug013-hist-guardian-slot-closure-le-hanchor-refuse`, `d27-sbug013-hist-guardian-slot-closure-gt-hanchor-admit` | `GUARDIAN_INACTIVE` through the cutoff, `ADMIT` for a closure observed after it |
| S3:1067–1068 | `d27-sbug004-role-then-device-same-seq-persists-device-head`, `d27-sbug004-dev-superseded-by-role-updates-device-head` | Both admit with the expected journal deltas and distinct per-signer-class heads |
| S3:1069 | `d27-sbug021-root-seq1-honest-reanchor-updates-lrh` | Root log ID validated. Both confirmed height and root height update from 749900 to 749902. Four deltas of 1, 0, 1, 0. |
| S3:1070–1071 | `d27-sbug001-uint53-eq-prefix-narrowing-refuse`, `d27-sbug001-string-eq-prefix-narrowing-admit` | `GRANT_CHILD_WIDER`, then `ADMIT` |
| S3:1072–1073 | `d27-sbug028-bearer-session-missing-proof-path-refuse`, `d27-sbug028-bearer-session-empty-proof-path-refuse` | Both `SESSION_INVALID` |

### Strictness, contract alignment and other Wave 1 clarifications

| Topic | Evidence and behavior checked |
|---|---|
| Journal replay, issuance frames, bearer validation | SPEC-06:76–82,189–192,219 and RUNNERS:133. Replay reconciles all meter lines. Empty indexed outputs cannot obtain a frame from `opreturn_hex`. The root epoch is checked before required-notary policy. S3:996 `d26m-s8-hs509-f19-bs-agent-session-no-contract-refuse` returns `GRANT_CONTRACT_REQUIRED`. |
| SBUG-002,003 | SPEC-03:43 and SPEC-02:153,156. Known key sets are checked against other roles, including Nostr keys and dormant pins. A known-to-unknown script transfer distinguishes authorized transfer, broken custody and unavailable witness evidence. |
| SBUG-004,005,007 | SPEC-03:102,184–187. Statement writes skip only an identical head for the same signer class. Auth upgrade checks provisional key continuity and optional RP before chain/set authentication. The statement device branch requires a proof before using a manifest. |
| SBUG-009,010,011,012,013,014 | SPEC-04:104,196,209,241–242,259–264 and SPEC-06:151,154. Checked the capped offer, validated target name, recovery/cancellation and same-block activation order, durable end precedence and guardian closure cutoff. The roster carry-over exception retains the later on-chain confirmation of the same mempool spend. |
| SBUG-016,018 | SPEC-05:43,118 and RUNNERS:102. Standalone assent distinguishes party binding and signature failure. Aggregate verification collapses non-propagated refusals. The `log_seal` key retains `:mrh=<min_log_root_height>` when supplied, distinguishing absence, zero and a positive minimum. |
| SBUG-019,020,021,022,023 | SPEC-05:162–163,202,205,223–225. Verified the exact trusted-epoch-anchor shortcut, endpoint and exclusion checks, persisted root re-anchor height, preceding-head inclusion/consistency candidates, and state-first evaluation in log fraud. |
| SBUG-025,027,030,033,034 | SPEC-06:157,161–164,185,213–216, PROFILE-mail:70, PROFILE-agent:58. Concrete executor binding precedes delegation checks. Replay resolves cached signed receipts and unsettled reservations before the fresh-request cutoff. Staged and committed journal positions stay distinct. Closing a session still checks capability support, and a refused close preserves its journal coordinate. |
| SBUG-032 and artifact profile | RUNNERS:185 and PROFILE-artifact:29. Checkpoint verification checks observation, journal, active anchor and witness before authenticated state transitions. Both policy paths with forbidden dot segments return schema-stage `WIRE_MEMBER`. See the depth interpretation below. |

The D27-FIX-01–10 review used the published behavior, contract, changed fixtures and twelve-row corpus delta. The allowed normative sources do not individually label FIX-09 and FIX-10. No independent Lean build or release-engineering verification is claimed for those labels.

### Checkpoint depth interpretation

One interoperability detail merits an explicit sentence in the contract. At S2:356, `d14-b07-predecessor-insufficient-depth-refuse`, the caller supplies `required_depth=1` and `operator_min_depth=6`. The target at height 750010 has depth 1. The immediately preceding terminal has depth 3 and the root terminal has depth 17. Under RUNNERS:32,38,55,185,251 and SPEC-05:184,193,196, the runner applies the explicit verifier argument to the presented checkpoint and uses the operator-derived default when independently authenticating the cold predecessors. The closed predecessor object has no depth override (schemas/log.schema.json:428–444). This gives the published first refusal `CHAIN_FRAME_INVALID` at the predecessor. The prose leaves the scope of the nested default implicit.

Independent controls confirm that omitting the override yields `CHAIN_DEPTH_INSUFFICIENT` at the target. With target depth set to 1, an operator minimum of 3 admits, and 4 refuses at the predecessor. Raising the target requirement to 2 refuses at the target first. An unrelated root checkpoint has the same explicit/omitted behavior. These choices come from trusted verifier configuration. This is a non-blocking clarification for the standalone checkpoint API. The specified floors on credential/notary anchors and revocable seal evaluation continue to apply.

**Defect disposition.** Class A implementation issues fixed during this audit included typed narrowing, per-signer statement persistence, the locked recovery recheck, and checkpoint refusal ordering. Each fix was tested against the unmodified corpus and relevant inverse controls. There are zero unresolved Class A or Class B discrepancies in the measured output. The implicit depth scope above is recorded for editors.

## Reproduce

Use Go 1.25.14 and a checkout containing this audit directory and the pinned spec/tag. From `go-runner/` a private scratch directory also isolates the direct Go commands. In an environment with conflicting installed Go versions, unset a stale `GOROOT` so the selected executable locates its matching standard library.

```sh
export CGO_ENABLED=0 GOWORK=off
scratch=$(mktemp -d "$PWD/.audit.XXXXXXXX")
export TMPDIR="$scratch" GOTMPDIR="$scratch" GOCACHE="$scratch/build" GOMODCACHE="$scratch/mod"
trap 'rm -rf "$scratch"' EXIT
go test ./...
go test -tags fixtureaudit -run '^TestPhysicalFixtures$' -v .
./run.sh --out ../out.ndjson
(cd .. && shasum -a 256 -c out.ndjson.sha256 && wc -l out.ndjson)
trace='bff37882bcfdc0c13a3f72920d9c4699480a575b:conformance/traces-regtest/observed-traces.json'
git cat-file blob "$trace" | go run ./cmd/attest --live-traces-stdin --digests
git cat-file blob "$trace" | go run ./cmd/attest --live-traces-stdin --repo-commit 1192634c3610f526f4a92988f5619fc1adf7fc06 --out "$scratch/attestation.json"
cmp "$scratch/attestation.json" ../attestation-metadata.json
```

Exact metadata reproduction uses the recorded Go version, OS and architecture. The canonical NDJSON is independent of the toolchain string.
