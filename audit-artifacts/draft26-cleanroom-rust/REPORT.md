# Draft.26 independent Rust conformance audit

**GAP — 4,562 / 4,572 (99.78%), 10 mismatches, 0 skipped.** The runner emitted all 4,572 canonical rows. The measured SHA-256 is `fd616451e4db5f9d8338e7dd55ab5f2a3e29bf407e66e43e1da9a89206a3d8e5`. The requested all-pass checkpoint is `08e200020a124785159dcaa67097f87996e13fef77a49c6dee07b3d6d013f1ab`.

## Qualification inputs

The remote annotated tag `v1.0.0-draft.26` resolves from object `12c0342b10813668a2dd990721b70fe6eb02c2c7` to commit `5008b12cd9009ea95a45027e8b82189ac7322012`, tree `fb0c81db65f24824440fa3663ea39456d00cb5c3`. A private sparse checkout materialized the allowed normative, schema and vector inputs. The Rust crate derives from the authorized prior Rust crate at `96ee3dde439fb315e7fd27949d8434614bae5f08`. Only the requested Rust ref and release tag were fetched. No project reference tools, Go implementations, release workflows or raw live-trace JSON were consulted. The original vectors stayed byte-identical throughout.

## Pinned results

All five optional modules were exercised. Each matrix and security row used its own explicit module context or the default associated with its manifest tag. Each direct primitive result and trace postcondition contributed to the row score.

| Suite file | Passed | Failed | Rows | SHA-256 of pinned suite file |
| --- | ---: | ---: | ---: | --- |
| `constraints-and-schemas.json` | 131 | 0 | 131 | `8daa085714337cdbf856370e1b79cb66e111ced9628d14745baa282266b9f888` |
| `ledger-scripts-and-opreturn.json` | 109 | 0 | 109 | `e39ea08f341feef22a33b18eea73fb404ef8084f875c25a516e52a4f411b7eaa` |
| `refusal-coverage-matrix.json` | 90 | 0 | 90 | `cbbb042c7aa1fd543e693d2752839639bf9e557ec7902e3fbbbe79787ff87cc7` |
| `security-conformance-01-wire-identity-origin.json` | 1,515 | 0 | 1,515 | `397187200c4ec7c0130df8e3f833fddcfcd3149032a59a569ec15c5bbec4c5ac` |
| `security-conformance-02-logs-contracts-spv.json` | 1,423 | 0 | 1,423 | `3865ea708dc2c78159d6080e45abbe662a9d3e988de454b33d4597de3c600439` |
| `security-conformance-03-grants-sessions-modules.json` | 1,050 | 10 | 1,060 | `0ce9070612690e6d1217ae0e83f71e57c5c20cf8ad2897ae7783b2d2a08a2daf` |
| `trace-01-mail-offline-revoke.json` | 4 | 0 | 4 | `c9da91fd5255a20bb62905444e276ca99a2412ca80c2abf71a93b9784cb3dff0` |
| `trace-02-guardian-succession-assent.json` | 8 | 0 | 8 | `7a4033e1ec17559d97c2d0b464f6e4c2c377a2707ceb442cb82bd53b8969805c` |
| `trace-03-delegation-pool-single-use.json` | 9 | 0 | 9 | `dfe326ee3d79bf666b7ad25d8cd91e6f51ec371701437750817a24f22382e0bd` |
| `trace-04-agent-guardian-intake.json` | 4 | 0 | 4 | `6b03caec8740a120c8ad193836a9eaa2f7d9e0f1d07fc5278a862589b0f9beac` |
| `wire-jcs-and-hashes.json` | 219 | 0 | 219 | `cc4036c975c5d1d9d14a70ec60f81ddbee0e95987b258355e3a9b133ab5015fa` |
| **All suites** | **4,562** | **10** | **4,572** | |

All 133 locked release-mode Rust tests passed. The case-schema audit accepted all 90 matrix entries and all 3,998 security entries. The output validator checked the row schema, JCS bytes, final LF, suite ordering and unique suite/ID pairs. A separate manifest comparison checked security, matrix and trace row identity and ordering. The runner reserves `FAIL` for a nonmatching direct predicate and records the assertion result separately in `ok`.

## Discrepancies on pinned inputs

The following row IDs and line numbers refer to the original files under `vectors/`.

| Suite | Line | Vector ID | Observed | Expected |
| --- | ---: | --- | --- | --- |
| security-conformance-03-grants-sessions-modules.json | 967 | `d26m-s7-grant-eref-preauth-bad-prov-of-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 968 | `d26m-s7-grant-eref-preauth-miss-hman-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 969 | `d26m-s7-grant-eref-preauth-bad-lbl-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 970 | `d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 972 | `d26m-s7-grant-eref-preauth-miss-prov-name-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 973 | `d26m-s7-grant-eref-preauth-miss-pman-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| security-conformance-03-grants-sessions-modules.json | 991 | `d26m-s7-bs-req-notary-missing-refuse` | `SESSION_INVALID` | `NOTARY_REQUIRED` |
| security-conformance-03-grants-sessions-modules.json | 992 | `d26m-s7-bs-req-notary-badsig-refuse` | `SESSION_INVALID` | `NOTARY_REQUIRED` |
| security-conformance-03-grants-sessions-modules.json | 993 | `d26m-s7-bs-req-notary-shallow-propagates-refuse` | `SESSION_INVALID` | `CHAIN_DEPTH_INSUFFICIENT` |
| security-conformance-03-grants-sessions-modules.json | 1002 | `d26m-s10-inv-spent-seal-write-race-fence-refuse` | `CHAIN_FRAME_INVALID` | `JOURNAL_FENCED` |

### Missing indexed issuance output in seven grant cases

Shard 3 lines 967–970, 972–973 and 1002 use a prerequisite issuance transaction with a legacy `opreturn_hex`, empty `outputs` and no indexed zero-value frame. RUNNERS.md:133 explicitly reserves that representation for malformed-frame negatives. SPEC-06:161 requires validating the issuance before opening the seal and reaching the subsequent journal write. All seven transactions therefore produce `CHAIN_FRAME_INVALID`.

For each affected fixture, set the transaction at `inputs.chain.txs[inputs.invocation.payload.proof_path[0].issuance_txid].outputs["0"]` to `{"script_pubkey_hex": tx.opreturn_hex, "value_sat": 0}`. The paired tests execute both versions. On private copies the six executor-ref rows returned `SEAL_SPENT` with their original zero-write assertions, and the write-race row returned `JOURNAL_FENCED`. Shard 3 lines 971 and 974 carry the same incomplete projection. Their earlier executor mismatch already returns the expected code.

### Persisted session height disagrees with the root grant in three notary cases

Shard 3 lines 991–993 record `root_recent_height = 749995` in the journal opening. The same session’s root grant points to block `543a756ce9eaf98201ccb6afbe71c0ba8e119818fea89209ed0e6a2d80c7b564`, which its ChainView places at 749990. SPEC-06:189–192 rechecks the backing grant and its exact recorded height before verifying the notary act. Shard 3 line 329 independently requires `SESSION_INVALID` when the recent block changes height.

Change only `inputs.journal.initial_entries[0].body.root_recent_height` to `749990` in these three fixtures. The altered copies reach the notary check and return, in order, `NOTARY_REQUIRED`, `NOTARY_REQUIRED` and `CHAIN_DEPTH_INSUFFICIENT`.

### Additional contract and fixture findings

| Location and case | Observation | Surgical correction |
| --- | --- | --- |
| Shard 2:1229, `d26m-s4-pretea-journal-1hop-h-eq-tea-admit` | The cached head and the transaction map place the same txid in different active blocks at heights 749905 and 749904. The cached block-height mapping passes the specific warm-cache check in SPEC-05:193. | Align the transaction placement with the authenticated cached head and recheck the chain projection. |
| Shard 3:946, `d26m-s7-fed-p2-preauth-rcpt-key-mode-0w` | Indexed output 0 and deprecated `opreturn_hex` in tx `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193` expose different 0x01 commitments. The earlier seal refusal masks this conflict. RUNNERS.md:133 and SPEC-02:270 require consistent frame evidence. | Materialize the verified issuance commitment at the indexed output and synchronize or remove the conflicting legacy projection. |
| PROFILE-artifact-v1.md:29, profile-artifact.schema.json:551–553, RUNNERS.md:188 | The profile assigns `ARTIFACT_POLICY_DENIED` to release-floor keys containing a dot **segment**, while the closed schema rejects these at the preceding policy-validation stage with `WIRE_MEMBER`. The changed-input control in `tests/draft24_checkpoint.rs` exercises the conflict. | Specify `WIRE_MEMBER` for this schema failure in the profile. |
| RUNNERS.md:266, runner-contract.schema.json:1444–1451 and 1532–1541 | The multi-step runner contract advertises `expect_root_log_id`. The closed `MultiStepJournalStep` schema omits the property. A private extension of shard 3:407, `d17-dec1-0x14-3step-parent-swap-rbf-admit`, exposes the discrepancy. | Add the optional property referencing `common.schema.json#/$defs/Hex64` and pin a positive assertion. |
| RUNNERS.md:269, runner-contract.schema.json:4965 | The CAS runner makes the append operation optional but specifies no behavior for a case supplying neither an ordinary append nor a closure operation. All 68 pinned CAS cases select an operation. | Require the appropriate append fields on the ordinary branch, preserving the closure branch, or specify and test a default. |

A second full qualification run used private copies with only the seven indexed outputs and three stored heights repaired. It passed **4,572/4,572** and produced `08e200020a124785159dcaa67097f87996e13fef77a49c6dee07b3d6d013f1ab`. The committed output comes exclusively from the pinned inputs. The counterfactual confirms the impact of the proposed repairs and establishes no pass claim for the published tag.

## Draft.25 closure

Re-executing the prior crate against its own eleven published suite files reproduced **3,836/3,845**, including all nine discrepancies. Its observed NDJSON digest was `f3e261b6ea7d538a844211bef8c90c266b4f929b85687a39c8b84fb81f7b5ca0`. Each former mismatch was then located by ID and rechecked in the draft.26 stream.

| Closure | Draft.26 file and line | Vector ID | Prior Rust observation | Draft.26 Rust observation |
| --- | --- | --- | --- | --- |
| CL-3 / CL-4 | security-conformance-01-wire-identity-origin.json:1002 | `d20-fix22-own-host-session-terminate-admit` | `JOURNAL_LOST` | `ADMIT` |
| CL-5 | security-conformance-01-wire-identity-origin.json:1212 | `d25m-d-ac-nonce-in-journal-nonces-refuse` | `ADMIT` | `AUTH_CHALLENGE_INVALID` |
| CL-5 | security-conformance-01-wire-identity-origin.json:1216 | `d25m-d-au-nonce-in-journal-refuse` | `ADMIT` | `AUTH_CHALLENGE_INVALID` |
| CL-1 | security-conformance-01-wire-identity-origin.json:1235 | `d25m-g-wire-untyped-clause-exact3-admit` | `WIRE_TYPE` | `ADMIT` |
| CL-2 | security-conformance-03-grants-sessions-modules.json:79 | `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` | `GRANT_CHILD_WIDER` | `ADMIT` |
| CL-3 / CL-4 | security-conformance-03-grants-sessions-modules.json:833 | `d25m-g-j-ss-dup-open-refuse` | `JOURNAL_LOST` | `SESSION_INVALID` |
| CL-3 / CL-4 | security-conformance-03-grants-sessions-modules.json:834 | `d25m-g-j-ss-open-reused-tok-refuse` | `JOURNAL_LOST` | `SESSION_INVALID` |
| CL-3 / CL-4 | security-conformance-03-grants-sessions-modules.json:835 | `d25m-g-j-ss-extend-closed-refuse` | `JOURNAL_LOST` | `SESSION_INVALID` |
| CL-3 / CL-4 | security-conformance-03-grants-sessions-modules.json:836 | `d25m-g-j-ss-extend-reused-tok-refuse` | `JOURNAL_LOST` | `SESSION_INVALID` |

CL-1 supplies a standalone clause validation path, including the UTF-8 byte ceiling. CL-2 permits a consumed quota axis that the matched parent leaves unbounded. CL-3 requires the opening journal request ID to equal the session ID. CL-4 enables bearer-session entry kinds only under their module. CL-5 keys replay state by the pair of scope and nonce. Draft.26 supplies consistent seeded opening entries and module contexts for the historical session cases.

The net gain was 727 rows. Matching (suite, ID) pairs gives 728 added and one retired. The S1 Nostr shared-role case changed from an admit ID to a refusal ID. The 11-suite totals grew by 8 ledger primitive rows, 243, 265 and 183 security rows, and 28 wire primitive rows.

## Independent release digests

The Rust calculator checks the enumerated inputs and uses their raw bytes. For the content digest it replaces only the release metadata specified in CONFORMANCE.md §4.1. It hashes each file and frames the sorted relative path and lowercase hash with a colon and one final LF per entry. The tag records all 52 normative and vector files as regular Git blobs in mode 100644.

| Payload field | Source | Computed SHA-256 | Pinned comparison |
| --- | --- | --- | --- |
| `normative_tree_sha256` | 41 raw normative files | `2ffc739806a8edb3699359d16f0eb21c5b844c03fe5813825ee81d5a846c2442` | Match |
| `normative_content_sha256` | 41 metadata-normalized normative files | `c1710dab23b90aa427e2058698590beac1fed9c28d0522d4f338187c342f87fc` | Match |
| `vectors_tree_sha256` | 11 raw suite files | `7917ff457460ba91dcbfdc1e16b4be024ab6cb28d8a911844fd3e5071da89f31` | Match |
| `live_traces_sha256` | Unique observed-traces.json entry in the allowed SHA256SUMS | `7434424e28c027660f15743f402c58c4d5ae227effa779e4719d9edbdc6fc176` | Match |

The two worked Rust tests reproduced `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` for the two-file tree and `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` for normalized RUNNERS heading bytes. The allowlist permits independent checksum-manifest extraction for the live digest. Rehashing the raw live-trace file or replaying the producer’s live nodes was outside the input boundary.

## Draft.26 changes examined

The references below point into the pinned tag. The Rust entrypoints run on the verifier inputs. Fixture expectations are compared after execution. The gate measures the portable verifier with a declarative ChainView, an in-memory fenced journal, and supplied host observations.

| Decision or fix | Normative evidence and Rust verification |
| --- | --- |
| FIX-01, FORK-8(1) | SPEC-01 lines 125 and 244–245. The wire and signature checks reject identity, noncanonical encodings and mixed-order Ed25519 points. Device policies reject canonical point duplicates. Step 9b.4 binds only the top-level signing construct. Direct signature cases and independent torsion tests cover the distinction between WIRE_KEY and WIRE_SIGNATURE. |
| FIX-02, FORK-6(2) | SPEC-01 lines 87 and 215, SPEC-05 line 36, RUNNERS line 206. Strict client JSON and CBOR, depth limits, Step 7b module gating and the explicit untyped ClauseObject path are implemented. The grant verifier hashes the disclosed clause, checks the 65,536-byte cap and validates its machine terms. |
| FIX-03, FIX-04, FIX-18 | SPEC-01 lines 93 and 235–237, SPEC-03 lines 23, 43 and 95, ADR-007 line 31. Wire and name resolution cover transport-specific paths, public hosts, relay keys, key separation and FIDO origins. Equivalent transport-binding endpoints share a journal sequence scope. |
| FIX-05, FORK-8(2) | SPEC-05 sections 4.2 and 6. Historical issuer resolution, default custody checking, pre-segment custody, terminal pre-TEA descent and the persisted verified height are exercised by the checkpoint, notary, release and credential runners. |
| FIX-06, FIX-07, FIX-08 | SPEC-02 line 287 and SPEC-05 lines 117, 126, 143, 162, 186–193. The verifier checks all four fraud modes, the 0x0b ratchet, matching handover gossip, checkpoint consistency and proof/policy schemas. Warm checkpoint behavior is also exercised through multi-step journal calls. |
| FIX-09, FORK-1, FORK-8(4) | SPEC-04 sections 6 and 6.1. Origin recovery and voluntary rebinding use the update index at the cap and distinguish unsupported historical outputs. Ward emancipation checks both compressed-key HASH160 values, the childhood recovery pre-trigger and Path-1 versus Path-2 P2WSH behavior. |
| FIX-10, FORK-5 | SPEC-04 lines 94–104 and 129–130, RUNNERS line 150. Ward decisions use calendar, roster and anchor-depth evidence. Incoming assent requires independently verified 0x01 or 0x02 anchoring. The two guardian traces pass the manifest's anchor map to the same origin verifier. |
| FIX-11, FIX-12 | SPEC-02 lines 63, 66, 68 and 206, PROFILE-artifact sections on standalone SPV. The Rust code checks observation brackets, header heights, conflicting frame materializations and Witness-W parent causality. Tier-2 tests cover checkpoint seeds, header work, name scripts, pagination, historical custody and AuxPoW. |
| FIX-13, FORK-2 | SPEC-05 lines 70–79. Contract assent, termination and verdict use the formation-height cascade for role and guardian neutrality. Tests exercise rotation, dormant commitments and historical disclosure. |
| FIX-14, FORK-3 | SPEC-06 lines 100–108. The runner groups equal quota maps and candidate sets, propagates forced assignments, bounds residual ambiguity to eight classes, and checks complete assignments with memoization. Checks include unbounded axes, the shared four-tuple ceiling, orphan pools and permutation invariance. |
| FIX-15, FORK-4 | SPEC-06 lines 163 and 203–214. Journal calls stage changes, authenticate before publishing writes, count writes and closures, and distinguish witness-ahead fencing from continuity loss. Paired inputs cover authenticated closures, quiet pre-authentication refusals, CAS races and restart. |
| FIX-16, FORK-6(1), FORK-8(3) | SPEC-06 lines 69, 77 and 185–194, SPEC-07 lines 36–40 and 56–70, PROFILE-mail line 86, PROFILE-agent line 107. The runner applies zero-debit halt counting and refunds, risk class 2 at session open, live session backing checks, migration spend hints, federation limits and verifier-local host observations. |
| FIX-17, FORK-7 | CONFORMANCE lines 68–70. Release-gate source and workflows fall outside this audit's input set. The draft has ten normative document headers at vectors and one at prose. The eleven dual-impl headers become mandatory at RC, together with the signer and promotion checks. |
| FIX-19, FIX-20 | The pinned commit identifies the portable regression suite, monotonic floors and nc28.0 regtest release preparation as FIX-19..20. FIX-19 is explicitly named in cases including ledger-scripts-and-opreturn.json line 1171. The allowed text does not supply a distinct FIX-20 verifier algorithm. This audit measures the portable suites, pins and published live-trace checksum. The nine-trace live execution described in conformance/traces-regtest/README.md was performed by the release producer. |

## Reproduce

Toolchain `rustc 1.96.1 (31fca3adb 2026-06-26) aarch64-apple-darwin`. The source commit `58efddab59bf901e4fe41efc0170dfc8d34b500c` contains the measured implementation and lockfile. A subsequent evidence commit adds this report, checksum, output and unsigned metadata. The 11-field metadata records `status: fail`. CONFORMANCE.md:101–104 and the implementer schema require `pass` for an attestable result. The normal attestation command refuses this stream. Only the diagnostic mode emits the unsigned failure record. The per-suite digests belong to the enclosing manifest and are listed above.

Run from `audit-artifacts/draft26-cleanroom-rust/rust-runner/`.

```sh
mkdir -p target
export TMPDIR="$(mktemp -d "$PWD/target/audit.XXXXXXXX")"
cargo test --release --locked
cargo run --release --locked --example audit_abi -- ../../../vectors
cargo run --release --locked --example attestation -- ../../.. v1.0.0-draft.26
./run.sh --out "$TMPDIR/replay.ndjson" --details "$TMPDIR/replay-details.ndjson"
# The completed run exits 1 when it observes any discrepancy.
cmp "$TMPDIR/replay.ndjson" ../out.ndjson
(cd .. && shasum -a 256 -c out.ndjson.sha256)
```
