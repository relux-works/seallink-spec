# SealLink draft.25 independent Rust qualification

**Verdict — GAP.** Rust matched **3,836 / 3,845 (99.77%)**, with **9 mismatches, 0 skipped and 0 missing rows**. Nine of the eleven suites matched in full. The four prior draft.24 discrepancies are resolved.

The release gate requires agreement on every protocol verdict, refusal, asserted postcondition, and output byte (`CONFORMANCE.md:64`, `vectors/RUNNERS.md:376`). The artifact contains the verifier's observations, including each discrepancy. The unsigned 11-field metadata records the actual result. The release schema accepts only `status: "pass"` for an implementer (`conformance/schemas/independent-verification.schema.json:89`), so the failure record is diagnostic and ineligible for signing.

## Provenance and execution

| Input | Verified value |
|---|---|
| Tag | `v1.0.0-draft.25` |
| Annotated tag object | `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548` |
| Target commit | `93eb5971579f5acc0088fda1f06384f96fe53363` |
| Target tree | `a974ab2ebef14acd141e7d84697e9a1edb97a81c` |
| Prior Rust crate | `audit/draft24-cleanroom-rust` at `c53d2420a32a64794392ac0e4777c447ec19ef8b` |
| Qualified implementation commit | `51cc047ac11d5ffa4a8a0bb536bd26ceb8fb6925` |
| Measured toolchain | `rustc 1.91.0 (f8297e351 2025-10-28) aarch64-apple-darwin` |

An isolated sparse checkout contained the allowed draft.25 inputs. The prior implementation import was confined to its Rust crate. The runner uses Cargo-locked Rust libraries, including serde_json, jsonschema, sha2, k256, p256, curve25519-dalek, and bitcoin. The qualification used no repository `tools/` files, Go branches, or reference-verifier output. Target identity was verified by the three supplied Git object IDs.

### Results by suite

| Suite | Matched | Failed | Skipped |
|---|---:|---:|---:|
| `constraints-and-schemas.json` | 131 / 131 | 0 | 0 |
| `ledger-scripts-and-opreturn.json` | 101 / 101 | 0 | 0 |
| `refusal-coverage-matrix.json` | 90 / 90 | 0 | 0 |
| `security-conformance-01-wire-identity-origin.json` | 1,268 / 1,272 | 4 | 0 |
| `security-conformance-02-logs-contracts-spv.json` | 1,158 / 1,158 | 0 | 0 |
| `security-conformance-03-grants-sessions-modules.json` | 872 / 877 | 5 | 0 |
| `trace-01-mail-offline-revoke.json` | 4 / 4 | 0 | 0 |
| `trace-02-guardian-succession-assent.json` | 8 / 8 | 0 | 0 |
| `trace-03-delegation-pool-single-use.json` | 9 / 9 | 0 | 0 |
| `trace-04-agent-guardian-intake.json` | 4 / 4 | 0 | 0 |
| `wire-jcs-and-hashes.json` | 191 / 191 | 0 | 0 |
| **Total** | **3,836 / 3,845** | **9** | **0** |

Direct suites use stable ordering by section, the matrix and security shards use case-array order, and the four traces emit 4, 8, 9, and 4 sequential steps. Canonical rows use compact restricted JCS, a single final LF per row, the closed verdict vocabulary and registered refusal codes. All 3,397 matrix and sharded security input envelopes pass their respective draft.25 `MatrixCase` and `SecurityCase` JSON Schema definitions. An independent comparison against the §5–7 manifest order verified all 3,845 row identifiers. Each emitted row passed the `CanonicalNdjsonRow` schema and a byte-for-byte JCS/LF check.

- Actual canonical SHA-256 — `f3e261b6ea7d538a844211bef8c90c266b4f929b85687a39c8b84fb81f7b5ca0`
- Requested canonical SHA-256 — `03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9`
- Locked release tests — 116 passed, zero failed or ignored.

As a diagnostic, an in-memory comparison replaced only the nine disagreeing rows with their published expectations and `ok: true`. Its hash reproduced the requested checkpoint exactly. The delivered `out.ndjson` retains the observed results.

## Discrepancies and minimal corrections

Paths `S1`, `S2`, and `S3` in the evidence tables denote the exact files below. Line numbers refer to the unmodified target commit.

| Abbreviation | Release path |
|---|---|
| S1 | `vectors/security-conformance-01-wire-identity-origin.json` |
| S2 | `vectors/security-conformance-02-logs-contracts-spv.json` |
| S3 | `vectors/security-conformance-03-grants-sessions-modules.json` |

| Release location and case ID | Published expectation | Observed Rust outcome | Cause |
|---|---|---|---|
| S1:1002 `d20-fix22-own-host-session-terminate-admit` | `ADMIT` | `REFUSE / JOURNAL_LOST` | Session module selection |
| S1:1212 `d25m-d-ac-nonce-in-journal-nonces-refuse` | `REFUSE / AUTH_CHALLENGE_INVALID` | `ADMIT` | Auth nonce scope |
| S1:1216 `d25m-d-au-nonce-in-journal-refuse` | `REFUSE / AUTH_CHALLENGE_INVALID` | `ADMIT` | Auth nonce scope |
| S1:1235 `d25m-g-wire-untyped-clause-exact3-admit` | `ADMIT` | `REFUSE / WIRE_TYPE` | Untyped clause ingress |
| S3:79 `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` | `ADMIT` | `REFUSE / GRANT_CHILD_WIDER` | Delegation pool conservation |
| S3:833 `d25m-g-j-ss-dup-open-refuse` | `REFUSE / SESSION_INVALID` | `REFUSE / JOURNAL_LOST` | Session module selection |
| S3:834 `d25m-g-j-ss-open-reused-tok-refuse` | `REFUSE / SESSION_INVALID` | `REFUSE / JOURNAL_LOST` | Session module selection |
| S3:835 `d25m-g-j-ss-extend-closed-refuse` | `REFUSE / SESSION_INVALID` | `REFUSE / JOURNAL_LOST` | Session module selection |
| S3:836 `d25m-g-j-ss-extend-reused-tok-refuse` | `REFUSE / SESSION_INVALID` | `REFUSE / JOURNAL_LOST` | Session module selection |

**Session module selection.** `vectors/RUNNERS.md:94` selects Core alone for the five affected cases. Each seeds a persisted `session-state` entry. Seed entries are replayed in order (`RUNNERS.md:100`), the entry needs `bearer-sessions` (`spec/SPEC-01-wire-and-crypto.md:215`), and an entry rejected during reconstruction yields `JOURNAL_LOST` (`spec/SPEC-06-grants-and-delegation.md:216`). Change each case's `module` from `core` to `bearer-sessions`. This single change reached the advertised outcome in each of the five controls.

**Auth nonce scope.** `vectors/RUNNERS.md:103` encodes `JournalSeed.nonces` as a scope-to-nonce map. The two fixtures put the request nonce in the scope position and a different digest in the value. Their separate issuance records have `used: false`. A valid request thus has no prior consumption in the `auth` scope (`spec/SPEC-03-identity-and-custody.md:190`). Set `journal.nonces` to `{"auth": "<request nonce>"}`. Both independently replayed requests then refuse with `AUTH_CHALLENGE_INVALID`. The Rust regression also checks that a spent nonce in a different scope cannot impersonate an auth replay.

**Untyped clause ingress.** `vectors/RUNNERS.md:206` requires wire Steps 1–10. Its `allow_untyped` flag enables the precisely scoped LF exception at Step 4. The canonical input survives the LF and JCS checks, then Step 6 expressly refuses a missing type (`spec/SPEC-01-wire-and-crypto.md:21,213`). The fixture also uses `machine_terms: {}`, which lacks the required capabilities if treated as a schema-validated ClauseObject (`schemas/contract.schema.json:9,31`). Under the published pipeline, change the expected result to `REFUSE / WIRE_TYPE`. To retain a positive syntax-only check, define that separate operation and its stopping point in the runner contract. A paired test checks that noncanonical input still fails earlier with `WIRE_NOT_CANONICAL`.

**Delegation pool conservation.** At S3:79, two rows receive five calls apiece and the pool grants ten. The only parent capability declares no corresponding quota and the grant has no bound contract. The final inequality in `spec/SPEC-06-grants-and-delegation.md:105` therefore compares ten to an empty sum. The helper-level control rejects the original parent, accepts a matching parent maximum of ten and rejects nine. To preserve the positive ordinal/window boundary test, add the exact ten-call quota to the root capability and regenerate dependent identifiers, signatures and chain commitments. Alternatively, classify the unchanged input as a negative conservation case and update its expected verdict, refusal code and description.

## Independent attestation values

Framing follows `CONFORMANCE.md:74–97`. The Rust example sorts the exact relative paths by ASCII and hashes each file, then hashes the UTF-8 manifest of `path:lowercase_sha256\n` records with final LF. Content normalization applies the release-label substitutions prescribed for each file type. The 11 suite checksums belong to the manifest-level schema and are committed collectively by `vectors_tree_sha256`. The §4.1 signer payload contains exactly 11 scalar fields.

| §4.1 field or worked example | Independent result | Input and comparison |
|---|---|---|
| Two-entry normalized example | `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` | Recomputed, matches §4.1 |
| Runner heading example | `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` | Recomputed with literal backticks, matches §4.1 |
| `normative_tree_sha256` | `a7f6e3658912cc9986f8bac73fc3e75563cbc76b057d2e4eabf2908e0764c155` | 41 original files, matches pin |
| `normative_content_sha256` | `bad465b92752a7a39d982e747e56816a0d6061346f13be23869372456af23094` | 41 normalized files, matches pin |
| `vectors_tree_sha256` | `9a24a29550f56699044978f04ca9876d7a09e71cee6e438f55f536d4e549965d` | 11 original suites, matches pin |
| `live_traces_sha256` | `c02af398fbd201afb7ced3bf0fc88a754c3bcfe7f81169cb02d6c15cc56251f6` | Extracted from `conformance/traces-regtest/SHA256SUMS:1` and compared with the pin |

The live-trace entry follows the allowlist in `CONFORMANCE.md:78,85`. The underlying `observed-traces.json` was outside the authorized read set. Its bytes were not independently hashed and the live regtest was not rerun.

## Normative changes checked

The four cases behind the prior Rust discrepancies now all match on the untouched release inputs. S1:335 and S1:876 exercise the exact cutoff and pre-offer authorship. S2:669 and S2:677 exercise the fraud predecessor identity and inherited root height. Paired controls in `rust-runner/tests/draft24_origin.rs` and `draft24_checkpoint.rs` change the decisive input independently.

| Change | Evidence and result |
|---|---|
| Pre-TEA opening and fork 1, persisted/TEA state and log fraud (FIX-04–06) | S2:999–1010 exercise the pre-TEA predecessor denial root, distinct epoch/log identity, 0x0b freeze height, authenticated root-height agreement, warm anchor/reorg, same-sequence equivocation and superfluous consistency proofs. Mode 3 inherits the root height into the successor. Mode 4 binds the omitted predecessor to seq 1 and uses the continuation predicate for raw and structured evidence. A composed Rust control independently varies the policy upgrade and reorg proofs. |
| Authenticate-before-write (FIX-07) | S3:781–782 and :793, the member-proof, ticket and fraud cases in S1/S2, and the journal write observer exercise caller authentication, fencing and persisted state. A failed postcondition is carried separately from a protocol refusal. |
| Grants, sessions, fork 4, migration, mail (FIX-08) | S3:783–798 exercise per-parent assignment and windows, starts/checkpoint/halt debit and anti-flood bounds, a zero maximum, duration-only ceiling of one, config binding, multi-capability F-31(b), mail constraints, export denylist and six-field migration watermarks. Direct and session suites cover the Seal.vout upper bound and mandatory/forbidden member_entry_seal. The separate R8.5 fixture conflict is listed above. |
| Guardian neutrality and issuer authority (FIX-09,14) | S2:1018–1021 exercise ward guardian/moderator and hashed grant/arbiter disjointness, verdict 0x03 anchoring and distinct policy keys. S1:1158–1162 and focused Rust controls cover named auth, presence, seal and owner-command precedence, and signature versus issuer compromise at height. |
| Name history, forks 2 and 3 (FIX-10–11) | S1:1133–1145 exercise truncated B2 while awaiting activation, inclusive superseded-B1 cutoff, the 16,384 cap with 0x0c and 0x10, unsupported pre-trigger scripts, the historical horizon, and establishing the role baseline. Controls cover stopping at the last provable custody segment on unsupported scripts or 0x0b. |
| Tier-2 (FIX-12) | S2:1022–1026 and continuation tests evaluate historical values/rotation, stopped_at_h_seg, same-height cursor block-hash binding and the four at_height cases. The Rust header verifier implements compact-target decoding and the checkpoint time rule at `B >= 18144`. See `profiles/PROFILE-artifact-v1.md:58,134` and `vectors/RUNNERS.md:254`. |
| Wire, identity, fork 7 (FIX-13–14) | S1:1147–1162 and direct FIDO2 vectors exercise scoped RP defaults, namespace-shaped service IDs, host/port and localhost policy, endpoint syntax and binary CIDv1, all Nostr alias curve points, x-only resorting and subthreshold owner-policy disjointness. The untyped raw clause conflict is listed above. |
| Runner ABI, fork 6 (FIX-14), sharding and FIX-16–17 | `vectors/RUNNERS.md:319` and the direct ledger suite agree on `forward_only`. Per-step null executor configuration overrides inheritance (`vectors/RUNNERS.md:84`). Fixture notes label 348 security rows FIX-16. S3:800–801 check subject-scoped cross-class statement-head rollback. A separate read-only structural check examined 2,996 ChainView snapshots after excluding 47 explicitly exempt cases. It found zero violations of the checked UTXO, script, transaction-height, lineage and bracket relationships. It does not run a node or validate mining. |
| Documented fork 5 and fix-label provenance | `spec/SPEC-05-contracts-and-credentials.md:205` attaches “FORK #5” to an earlier TEA/hop-budget decision. The permitted draft.25 text does not assign a distinct new change to that label. `CONFORMANCE.md:70` identifies FIX-02. The exact FIX-01, FIX-03, FIX-15 and FIX-18 labels have no individual requirement mapping in the allowed corpus. The pinned tag, 11-suite inventory, release labels and checksum manifest were verified. These four IDs remain individually unverified under the read boundary. |

The 431 added checks can be accounted for by release IDs, relative to the supplied 3,414-row baseline. The three security shards contribute 147, 166 and 103, direct constraints add 11, and direct FIDO2 adds four. This is a net increase of 431, giving 3,845 rows.

## Other contract and coverage findings

- **Historical Tier-2 count.** `spec/SPEC-02-ledger-and-names.md:153` counts updates through `at_height` for the historical cap. `profiles/PROFILE-artifact-v1.md:53` describes a cumulative `entries_seen`, limited to 16,384 by `schemas/profile-artifact.schema.json:155`. S1:1142 and S2:1038 cover the two ingredients separately. With a cursor already at 16,384, the Rust control accepts a provably later renewal while validating custody and refuses the corresponding live query. Clarify in the profile that later custody/0x0b scans are outside the historical counter.
- **RC promotion wording.** `CONFORMANCE.md:70` permits label changes across the 41-file corpus but also freezes all of `vectors/**`. One member of that corpus is `vectors/RUNNERS.md`, whose heading and Version header are release-labelled (`vectors/RUNNERS.md:1,3`, `CONFORMANCE.md:77,88`). Explicitly exempt those two substitutions in the blanket freeze. This is a promotion-text conflict with no corresponding vector.
- **Termination fixture coverage.** S2:1154–1156 reach the expected origin/compromise refusals before the contract seal branch is checked. Their input contracts omit the seal needed by `spec/SPEC-05-contracts-and-credentials.md:69`. To isolate the intended checks, include a compatible seal, recompute the contract ID, and re-sign the dependent envelopes. All three rows currently match.

## Reproduction

Run from `audit-artifacts/draft25-cleanroom-rust/rust-runner` in the delivery branch.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson --details /tmp/seallink-draft25-rust-details.ndjson
wc -l ../out.ndjson
(cd .. && shasum -a 256 -c out.ndjson.sha256)
cargo run --release --locked --example audit_abi -- ../../../vectors
cargo run --release --locked --example attestation -- ../../.. v1.0.0-draft.25
cargo run --release --locked --example attestation -- --diagnostic ../../.. v1.0.0-draft.25 ../out.ndjson 51cc047ac11d5ffa4a8a0bb536bd26ceb8fb6925
python3 ../check_fixture_coherence.py
```

For example, from the crate directory, this control enables the session module for the duplicate-open case and reaches the advertised `SESSION_INVALID` refusal.

```sh
jq -c '.cases[] | select(.id == "d25m-g-j-ss-dup-open-refuse") | .inputs + {enabled_modules:["core","bearer-sessions"]}' ../../../vectors/security-conformance-03-grants-sessions-modules.json | ./run.sh --eval journal_cas_fence
```

The corpus command exits 1 on the reported discrepancies and still completes the output file. The strict attestation command with rows and a commit rejects these bytes. The explicit diagnostic command reproduces the unsigned failure metadata.
