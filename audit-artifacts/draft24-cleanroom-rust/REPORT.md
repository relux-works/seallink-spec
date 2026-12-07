# SealLink v1.0.0-draft.24 Rust clean-room conformance audit

**100.00% parity checkpoint — GAP.** The Rust runner emitted all 3,414 canonical rows from the tagged corpus. **3,410 matched (99.88%), four failed, and zero were skipped.** Each failure is a positive security vector whose input and expected verdict disagree under the draft.24 rules. All 108 Rust tests passed. In a separate copy, correcting only those four inputs produced 3,414 matches and the requested SHA-256. The shipped NDJSON and metadata record the original tag run.

| Input to the same Rust executable | Matched | Canonical NDJSON SHA-256 |
| --- | ---: | --- |
| Tagged draft.24 | 3,410 / 3,414 | `2e23af3d977eaf65250d0035112d31426c2a2f2e2978d5744f5be46f62de9bf2` |
| Four corrected inputs, original case IDs and expectations | 3,414 / 3,414 | `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff` |

## Qualification by suite

| Suite from `conformance/floor.json` | Matched | Failed | Skipped |
| --- | ---: | ---: | ---: |
| constraints-and-schemas.json | 120 / 120 | 0 | 0 |
| ledger-scripts-and-opreturn.json | 101 / 101 | 0 | 0 |
| refusal-coverage-matrix.json | 90 / 90 | 0 | 0 |
| security-conformance.json | 2,887 / 2,891 | 4 | 0 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 | 0 |
| wire-jcs-and-hashes.json | 187 / 187 | 0 | 0 |
| **Total** | **3,410 / 3,414** | **4** | **0** |

The security suite exercised 2,215 Core cases and all five optional modules: 255 artifact-notarization, 119 bearer-sessions, 91 webauthn-fido2, 98 federated-screening and 113 service-migration. All 2,891 security inputs and 90 matrix inputs validated against their runner ABI schemas. The runner executes the protocol operation before comparing the result and postconditions. An expected refusal can therefore be a passing row. The canonical output retains the four observed refusals with `ok:false`. The attestation utility checks row schema, JCS bytes, LF termination, unique suite/ID pairs and suite ordering. The corrected replay reproduced the target ordering, including numbered steps for all four sequential traces.

## Four fixture discrepancies

Line numbers refer to the exact draft.24 tag. All four corrections were exercised independently on copies. A whole-corpus replay applied them together, preserving the other eight suites, all case IDs and all expected results.

| Tagged location and vector ID | Published | Observed |
| --- | --- | --- |
| `vectors/security-conformance.json:770` · `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` | ADMIT_AUTONOMOUS | REFUSE · ORIGIN_STATUS_INCOMPLETE |
| `vectors/security-conformance.json:1990` · `d19-mc3-b2inv-idx0-authorship-guard-rejected` | ADMIT_AUTONOMOUS | REFUSE · ORIGIN_STATUS_INCOMPLETE |
| `vectors/security-conformance.json:2211` · `d19-mc5-fraud-authcp-exf-eq-seq-admit` | ADMIT | REFUSE · LOG_COMPROMISED |
| `vectors/security-conformance.json:2219` · `d19-mc5-fraud-target-sid-journal-head-admit` | ADMIT | REFUSE · CHAIN_FRAME_INVALID |

1. **The old binding first fails at the maturity cutoff.** At line 770, `h_13 = 749600` and `D = 144`. The first erroneous B1 update is at `749744`. The superseded-history rule requires `first_error_height > h_13 + D`. Equality fails. To retain an exact-boundary test, change its expected verdict to the observed refusal and update its ID and note. To retain the published positive verdict, move the first error, update, indexed transaction and corresponding block evidence to `749745`. The latter control admits without changing B2 activation. See `spec/SPEC-04-origin-and-guardianship.md:265` and [the maturity-boundary test](rust-runner/tests/draft24_origin.rs).
2. **The proposed B2 transfer has contradictory custody evidence.** At line 1990, the spent FIRSTUPDATE for `id/alice-v2` at height `749400` is labelled `unknown_unspent_spk`. Its successor at `749420` omits `prev_input`, while the indexed spend exposes a supported P2WPKH key and a witness sighash suffix of `01`. The vector note describes an unsupported script. The observer must resolve the spent policy and supply consistent authorship evidence. To preserve the intended non-owner update and B1 admission, set the FIRSTUPDATE owner to the revealed witness key, populate the transfer's `prev_input` with that outpoint and policy and `sighash_bytes:[2]`, and change the synthetic witness suffix to `02`. The corrected case admits. Using matching `01` evidence instead returns `ORIGIN_BINDING_INVALID`. Tier-1 fixtures establish structural coherence with synthetic witness bytes. See `spec/SPEC-02-ledger-and-names.md:137,150`, `vectors/RUNNERS.md:134` and [the custody evidence test](rust-runner/tests/draft24_origin.rs).
3. **The persisted head claims sequence 2 with the sequence-1 state ID.** At line 2211, the active cached checkpoint identifies the transaction at height `749200` and state ID `43aaae94db77b534fee961a09407e7096863ccd0de8e5df8c17f2dad88912783`. The signed, confirmed `fraud.cp_prev` at height `749990` also has sequence 2, with state ID `15859cb764610f195a67655b22f295324e6ac169cadde1ee9da0051ce17cf682`. Same-sequence equivocation must be checked even for historical authentication with `is_head=false`. To retain the intended equal-sequence positive control, derive its seven stale seed fields from the actual sequence-2 checkpoint: checkpoint envelope ID, payload ID, state ID, checkpoint txid, next outpoint txid, confirmed height and block hash. Keep `max_seq=2` and the original root height. This yields `ADMIT`. See `spec/SPEC-05-contracts-and-credentials.md:183,189,221` and [the same-sequence fraud test](rust-runner/tests/draft24_checkpoint.rs).
4. **The successor journal head records the wrong root confirmation height.** At line 2219, both heads belong to the same lineage. L0 checkpoint 1 confirmed at `749200`. The L1 entry sets `log_root_height` to its own checkpoint height, `749220`. The verifier must carry L0's height through every handover for custody-freeze checks. Set only `inputs.journal.initial_entries[1].body.log_root_height` to `749200` to recover the published admission. See `spec/SPEC-05-contracts-and-credentials.md:105,157,186,189` and [the persisted root-height test](rust-runner/tests/draft24_checkpoint.rs).

## Draft.24 changes exercised

Both prior draft.23 discrepancies are resolved. The tagged bearer stop-coin sequence at `vectors/security-conformance.json:631` and executor-TEA notary invocation at `:2799` pass with their supplied host bindings. The Rust controls remove the applicable host evidence and verify refusal. Same-epoch historical checkpoint membership and head consistency use separate proofs. Altering either proof changes the outcome. See [the host-binding tests](rust-runner/tests/draft24_host_bindings.rs) and [the checkpoint tests](rust-runner/tests/draft24_checkpoint.rs).

| Area | Verification in this run |
| --- | --- |
| Log checkpoint, fraud and Gatekeeper | Raw and structured Mode 4, signed continuation and spent handover seal, ancestor journal walks, terminal and pre-TEA scope, RFC 9162 inclusion/consistency, root-height and same-block freeze scope, sequence and peaks. 78/78 artifact-ticket cases matched. The two log-fraud discrepancies are itemized above. |
| Origin, guardians and rebind | Confirmed guardian-slot recheck after persisted spend, resignation and straddling, MTP and block time for `0x13`/`0x0c`/`0x10`, and exact maturity and transaction ordering. The two origin discrepancies are itemized above. |
| Tier-2 SPV and names | Header identity, ordered same-block pages, segment floors, bounded historical queries, SegWit rejection for legacy first-update evidence, and ScriptPolicy compilation. All 169 Tier-2 cases matched. The library also exercises a two-page historical query with a retry after a rejected page. |
| Quotas, contracts and journal | Whole-parent and duplicate-clause R8.5 checks, session-only quotas and matched-action budgets, pending recovery and fencing, seal-scoped durable revocation, host path/payload bindings, effective ward issuer and recipient keys, party/arbiter disjointness. |
| Wire and services | Migration acceptance fencing statement and registration scope, product `.`/`..` exclusion, exact WebAuthn RP ID and host binding, CBOR, SSRF locator/endpoint filtering, and validation of secp256k1 x-only keys in Nostr names. All 187 wire cases and all 120 constraints/schema cases matched. |

The tagged corpus adds 153 rows over draft.23. Explicit labels found across the permitted material are `D24-FIX-01,02,04–14,16,17,21`. For example, `vectors/RUNNERS.md:134` defines the Tier-1 evidence boundary and `decisions/ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md:5` records the corresponding editorial change. The permitted documents do not supply an explicit ID-to-requirement mapping for `03,15,18,19,20,22`. The feature and test results above establish what was verified independently. A release-side crosswalk would allow those six IDs to be audited individually.

## Additional specification and runner-contract findings

These findings affect independent implementation or test coverage. None adds a differing row to the four counted above.

| Source in draft.24 | Finding and surgical change |
| --- | --- |
| `spec/SPEC-06-grants-and-delegation.md:69`, `profiles/PROFILE-agent-v1.md:106`, `registry/constraints.json:75,87` | The generic count formula still charges zero starts for checkpoint and halt. The profile, registry and `vectors/security-conformance.json:2884` meter checkpoint as one start and halt as zero starts and zero duration. Rust follows the latter rule. Align the generic formula and its duration exception. |
| `profiles/PROFILE-artifact-v1.md:71`, `spec/SPEC-02-ledger-and-names.md:153`, `vectors/RUNNERS.md:248`, `schemas/runner-contract.schema.json:6743` | The Tier-2 historical rule takes `at_height` and returns `stopped_at_h_seg`. The closed runner inputs cannot express this call. The existing historical spam case at `vectors/security-conformance.json:2850` exercises Tier 1. Add the optional height and a stop-height assertion to the Tier-2 ABI, with a multi-page vector. The [Rust Tier-2 tests](rust-runner/tests/draft24_tier2.rs) exercise this path directly. |
| `profiles/PROFILE-artifact-v1.md:68`, `schemas/profile-artifact.schema.json:130` | Same-height continuation requires the same block hash. The cursor records height and transaction index but omits that hash. Rust binds the continuation to a verifier-carried checkpoint. Require retention of that checkpoint at the cursor height, or put the hash in the cursor and require its verification. |
| `vectors/RUNNERS.md:105`, `schemas/runner-contract.schema.json:7557`, `spec/SPEC-05-contracts-and-credentials.md:186` | The ABI prose lists optional `ancestor_log_ids` on a persisted head. The closed `LogHeadSeed` omits it, and the normative algorithm walks authenticated predecessor heads. Remove it from the seed field list. TEA retains its specified ancestor list. |
| `spec/SPEC-05-contracts-and-credentials.md:153,155,157,161` | For a non-root pre-TEA epoch, a historical checkpoint at sequence 2 or later lacks the predecessor terminal denials root used to recompute its epoch ID. The specified cold item spine alone does not disclose that value. Rust uses an authenticated retained predecessor terminal head when available and otherwise refuses. Specify authenticated epoch-opening evidence for this cold case and add a positive vector. |
| `spec/SPEC-05-contracts-and-credentials.md:221,225,227`, `vectors/RUNNERS.md:246` | Both Mode 4 representations require the physical handover spend. The raw terminal-log conviction rule explicitly binds the signed outpoint, increasing sequence, genesis and role. The structured rule lists equality of three log IDs without repeating those bindings. Rust requires the signed continuation binding on both paths. State the common predicate once and exercise each representation with paired controls. |

## Provenance and attestation

| Pinned object | Verified Git object ID |
| --- | --- |
| Annotated tag `v1.0.0-draft.24` | `d54911cd6e383e234950fcc8861bf9f5e1da5620` |
| Commit | `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` |
| Tree | `487552175261ab2c8d2a81c6b785d1ef597ac5d5` |
| Independent Rust source commit | `ddf55bc4dd97866c394e05e29e29ddeef58b8b48` |

The implementation starts from the authorized draft.23 Rust crate at `b4a67f4f776040386783d83a08a49983c48abf04`. The draft.24 checkout was restricted to the permitted documents, schemas, registries and vector inputs. No reference-tool source or Go branch was inspected. Crypto and execution ran in Rust using the locked dependencies, including RustCrypto, rust-bitcoin and serde_json. Tag identity was verified by Git object ID. The published live-trace checksum was read from the permitted checksum file.

| Attestation field | Independently obtained value | Release pin |
| --- | --- | --- |
| `normative_tree_sha256` | `0b9d827c47466ead1d98220c9e24626ce3186156684b9a7f836e18c11d5793ce` | Match |
| `normative_content_sha256` | `0f0a264802b61644853257fdb64af826cea7eaee9d8c1fd43c82f879d6f167df` | Match |
| `vectors_tree_sha256` | `a1a0c9351fc693a3db30e7772eab186e2753bbf607def4e2bf750838ec8346d7` | Match |
| `live_traces_sha256` | `3d6570d21d0e82653a978674de54ac13d66b5156c505f6d0e6dd01ba41b88a05` | Match |

Rust computes the first three digests over the prescribed ASCII-sorted 41 or 9 paths using `rel:sha256\n` framing with a final LF. The normalized tree follows the per-file release-label substitutions. The fourth value comes from the unique `observed-traces.json` entry in `conformance/traces-regtest/SHA256SUMS`. This qualification covers the offline corpus. Live two-node replay and cross-implementation signature verification are separate release evidence.

| Normalization test | Rust result |
| --- | --- |
| Two-entry framed manifest, `CONFORMANCE.md:95` | `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` |
| Backticked RUNNERS heading and version line, `CONFORMANCE.md:97` | `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` |

[attestation-metadata.json](attestation-metadata.json) is an unsigned 11-field diagnostic with `status:"fail"` and the observed digest. A release attestation would assert `status:"pass"` under `CONFORMANCE.md:104`. The schema root is the combined manifest and its implementer record requires a principal, signature and passing status (`conformance/schemas/independent-verification.schema.json:6,67,86`). A signable passing payload cannot be issued for this tagged result.

## Reproduction

Run in `audit-artifacts/draft24-cleanroom-rust/rust-runner/` on the delivery branch. The tested toolchain is `rustc 1.91.0 (f8297e351 2025-10-28) aarch64-apple-darwin`. The first command runs 108 unit and integration checks, including the attestation goldens. The second writes the tagged result and exits 1 to signal the four discrepancies.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
(cd .. && shasum -a 256 -c out.ndjson.sha256 && wc -l out.ndjson)
cargo run --quiet --release --locked --example audit_abi -- ../../../vectors
cargo run --quiet --release --locked --example attestation -- ../../.. v1.0.0-draft.24
cargo run --quiet --release --locked --example attestation -- --diagnostic \
  ../../.. v1.0.0-draft.24 ../out.ndjson ddf55bc4dd97866c394e05e29e29ddeef58b8b48
```

The fixture repair tests dispatch each case against its tagged input, then run the corrected input through the same protocol entry point. They are in [draft24_origin.rs](rust-runner/tests/draft24_origin.rs) and [draft24_checkpoint.rs](rust-runner/tests/draft24_checkpoint.rs). All published audit outputs use the original inputs.
