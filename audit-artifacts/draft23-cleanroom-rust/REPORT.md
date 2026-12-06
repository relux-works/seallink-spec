# SealLink draft.23 independent Rust qualification

**NO-GO for v1.0.0-rc1.** The Rust runner matched **3,259 of 3,261 checks (99.94%)**, emitted all 3,261 rows, and skipped none. Two positive security cases omit host evidence required to admit an `agent/tool` operation. One also depends on the scope of a trusted checkpoint. A second complete run with repairs confined to those two fixture inputs passed 3,261/3,261 and reproduced the target NDJSON hash. Only the unmodified release corpus counts for qualification.

| Run | Matched | Failed | Emitted | Canonical NDJSON SHA-256 |
| --- | ---: | ---: | ---: | --- |
| Pinned draft.23, delivered as `out.ndjson` | 3,259 | 2 | 3,261 | `88c4ad043ea0d00625479b9d39902dcc97471315e74a199a49490ea63d91f080` |
| Two repaired inputs in a separate copy, original expectations | 3,261 | 0 | 3,261 | `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2` |

## Corpus and execution

Verified annotated tag object `d750960bd4acf0d7b05a84d4cec09d95024faff6`, commit `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`, and tree `5aa98fec19359ed4784e03819babb7cd29c42ca1` against the supplied pins. The isolated checkout materialized the permitted documents, schemas, registries, floor, trace README and checksum file, vector contract and corpus. The starting Rust crate came from the expressly permitted commit `1a46521e2cccc5789190a61984713e49530e44f3`. No implementation from `tools/` or Go was inspected, executed, or imported. The Git object check used the supplied tag pin. The signer trust store and live node execution are outside this audit.

The build uses Rust 1.91.0 on `aarch64-apple-darwin` with locked dependencies including `serde_json`, `jsonschema`, `bitcoin`, `k256`, `p256`, `curve25519-dalek`, `ciborium` and `sha2`. All 83 Rust tests passed. The independent ABI check accepted all 2,813 security and 90 matrix inputs. All nine suites ran under their declared modules, including all five optional modules. The 2,813 security cases comprise 2,158 core, 246 artifact-notarization, 113 bearer-sessions, 109 service-migration, 96 federated-screening, and 91 webauthn-fido2 cases.

| Required suite | Matched | Failed | Skipped |
| --- | ---: | ---: | ---: |
| constraints-and-schemas.json | 68 / 68 | 0 | 0 |
| ledger-scripts-and-opreturn.json | 100 / 100 | 0 | 0 |
| refusal-coverage-matrix.json | 90 / 90 | 0 | 0 |
| security-conformance.json | 2,811 / 2,813 | 2 | 0 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 | 0 |
| wire-jcs-and-hashes.json | 165 / 165 | 0 | 0 |
| **Total** | **3,259 / 3,261** | **2** | **0** |

## Freeze blockers and tested repairs

### 1. The successful bearer-use step lacks raw input

`vectors/security-conformance.json:631`, `d10-b2-bearer-depth2-stop-coin-spent-refuse`, expects an overall `ADMIT`. The opening step now admits with the confirmed, unspent output and the dedicated stop policy required by `spec/SPEC-06-grants-and-delegation.md:120,158`. The next step, `unspent-stop-admit`, supplies an input digest but omits `raw_input_hex`. The observed step returns `INVOKE_CONSTRAINT_FAILED`. The same profile binding applies to bearer use under `spec/SPEC-06-grants-and-delegation.md:194`, `profiles/PROFILE-agent-v1.md:50`, and `vectors/RUNNERS.md:259–260`.

**Tested repair.** In `inputs.steps[1]`, set `raw_input_hex` to the empty string and set the unsigned `arguments.input_sha256` to SHA-256 of the empty byte string, `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. The opening step and unspent use then admit, and the final spent-stop use gives its expected `SESSION_INVALID`. Replacing only the supplied bytes with hex `01` makes the unspent step refuse again. The original expected outcomes and signed grants are preserved.

### 2. The positive notary invocation lacks the tool input and executed path

`vectors/security-conformance.json:2799`, `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit`, expects `ADMIT`. The invocation commits to input SHA-256 `26f9a6d63db7a3365a6980777566882d5d0026bd0b7be75fb3b84c92bcc3125b` and path `/workspace/tests`. Its runner inputs omit both `raw_input_hex` and `executed_resource_path`. The profile requires the host to verify both observations before execution. The runner contract supplies no defaults for them. See `profiles/PROFILE-agent-v1.md:50`, `spec/SPEC-06-grants-and-delegation.md:170`, and `vectors/RUNNERS.md:28–79,248`.

The **first observed refusal** on the unmodified fixture is `CHAIN_FRAME_INVALID`. The current head at sequence 4 descends from the configured trusted epoch anchor (TEA) at sequence 2. The notary act was included at sequence 1. Rust applies the configured anchor to each independent checkpoint walk, including the historical checkpoint. That walk cannot reach sequence 2. There is also a valid RFC 9162 inclusion proof for the sequence-1 state in the sequence-4 head.

**Specification question.** `spec/SPEC-05-contracts-and-credentials.md:141,155–158,164,185` requires an encounter on a walk against a TEA and defines head commitments to older checkpoint states. It leaves room for a verifier to authenticate the head against the TEA and verify historical inclusion separately. The historical transaction, its height and issuer authority still need authentication. Maintainers should specify which walks receive the TEA and add separate controls for acceptance as historical evidence and refusal as a current head. Under either reading, the missing host observations prevent admission.

**Tested repair.** Add `raw_input_hex = 7b22636d64223a22707974657374222c2261726773223a5b222d71225d7d` and `executed_resource_path = /workspace/tests` to the invocation runner inputs. These bytes, also present at `vectors/security-conformance.json:267`, hash to the existing signed digest. To exercise the intended TEA forwarding under both readings, use the sequence-1 checkpoint as the fixture's local TEA. Change only these three TEA fields.

| Field | Value |
| --- | --- |
| seq | 1 |
| checkpoint_txid | `bc024840f52299ae096ce6e394458855e01285383e5ee8874f9a95ad148e216a` |
| checkpoint_state_id | `af42ff9af17fdbbe884807fd5422ee809a950baaca85eee09bb925b7522326de` |

With this reachable anchor, omitting either host field returns `INVOKE_CONSTRAINT_FAILED`. Supplying both returns `ADMIT`. The original and repaired case envelopes pass the closed `SecurityCase` schema. Both fixture repairs are exercised by `rust-runner/tests/draft23_host_bindings.rs`. Publishing amended fixtures requires new vector-tree evidence and full requalification.

## Draft.23 behavior checked

| Area | Evidence in the pinned corpus | Rust result |
| --- | --- | --- |
| Previous Rust discrepancies | `security-conformance.json:1592,2050,2051`, `vectors/RUNNERS.md:173`, `SPEC-04:244,256` | Risk-class-1 observation and truncated history, the genuine NAME_NEW prevout, and unresolved activation return the specified refusals. At line 631 the opening step now passes. The subsequent step is finding 1. |
| Gatekeeper and checkpoints | `PROFILE-artifact-v1.md:31`, `SPEC-05:155–158,195`, `schemas/log.schema.json:405` | Global longest prefix, cross-issuer ties, required multihop ancestor lists, the stop at the TEA, direct continuation mismatch with durable closure, and RFC 9162 power-of-two and non-power-of-two initialization pass. First size zero is rejected. |
| Name operations and custody | `SPEC-02:123–139,153`, `PROFILE-artifact-v1.md:67–71`, `SPEC-05:105` | NOP-only separators, non-minimal pushes, cursor propagation, writer reset, and the segment floor on live and persisted closures pass, including exact-height boundaries. |
| Origin, guardians and fraud | `SPEC-04:130,157,244,256`, `SPEC-05:226`, `security-conformance.json:2725–2731,2773–2781,2816–2819` | Self-change and decoy consent are inert. Same-block updates and post-activation links follow the binding rules. External origin-bundle faults remain non-convicting in Mode 4. |
| Authentication and bearer sessions | `SPEC-06:187–188,204,215`, `security-conformance.json:2745–2753,2761–2764,2815` | Pre-authentication journal controls, token reuse after close or rotation, cross-session reuse, and a non-rotating extend on the same active token pass. |
| Migration, SSRF and FIDO2 | `SPEC-07:30`, `SPEC-01:83–90,233`, `wire-jcs-and-hashes.json:1344,1539,3236` | All four forbidden basenames and parameterized MIME, host syntax and port, challenge, rpIdHash, client-data type, CBOR, and signature-equation controls pass. All 165 wire rows match. |

The permitted texts and fixtures explicitly identify fixes 01–07, 09, 10, 12, 14 and 17. The table and suite results cover their executable checks, with the exceptions above. Fixes 15–16 describe RC-to-final release policy in `CONFORMANCE.md:70`. Fix 18 describes CI and provenance in `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:34`. Those policies were read. Their workflows were outside the clean-room execution. The allowed corpus supplies no explicit mapping for IDs 08, 11, 13, 19 or 20. A numbered closure claim for those IDs would require an authorized mapping to the corresponding requirements.

## Independent attestation evidence

| Field | Independently obtained SHA-256 | Compared with target |
| --- | --- | --- |
| normative_tree_sha256 | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` | Match, 41 files |
| normative_content_sha256 | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` | Match, 41 normalized files |
| vectors_tree_sha256 | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` | Match, nine raw suites |
| live_traces_sha256 | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` | Match, `observed-traces.json` entry in the allowed SHA256SUMS |

The Rust code hashes ASCII-sorted relative paths and lower-case SHA-256 values in LF-terminated manifest lines. Its test reproduces both component hashes and mini-golden `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. The trace checksum came directly from the tagged checksum file as prescribed. The raw live-trace blob and Go results were outside the read allowlist.

`attestation-metadata.json` is unsigned 11-field **failure evidence**. It records the real NDJSON digest, the implementation commit, and `status:"fail"`. The signing contract in `CONFORMANCE.md:99–103` permits only `status:"pass"`. A qualifying Rust attestation cannot be issued for this corpus. The schema in `conformance/schemas/independent-verification.schema.json:6,67,108` describes the signed implementation record and combined release manifest. It has no separate definition for the unsigned 11-field signing payload.

## Editorial findings

- `CONFORMANCE.md:88` specifies the heading suffix without its literal Markdown backticks. The actual heading at `vectors/RUNNERS.md:1` surrounds the release tag with two backticks, one on either side. Replacing the tag bytes while retaining those delimiters gives the published normalized digest. A literal match of the documented suffix finds zero occurrences. Specify the raw heading bytes and add a heading example to the mini-golden.
- `vectors/RUNNERS.md:277` locates negative signature cases at `device_signature_algorithms.*_bad_sig`. The dictionary starting at `vectors/wire-jcs-and-hashes.json:943` contains five positive cases and metadata. The published negatives occur under `three_hashes_and_signatureset.negative_signaturesets` at lines 3236, 3272, 3308, 3344 and 3384. Update the inventory sentence to point there. The Rust runner evaluated the actual negative fixtures under their published row IDs.

## Reproduction

From `audit-artifacts/draft23-cleanroom-rust/rust-runner/` on the delivery branch, run the following commands. The canonical run exits 1 on this draft and still completes the output file. The diagnostic example validates its canonical row schema, framing, suite ordering and total.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
cargo run --release --locked --example attestation -- ../../.. v1.0.0-draft.23
cargo run --quiet --release --locked --example attestation -- \
  --diagnostic ../../.. v1.0.0-draft.23 ../out.ndjson \
  09f37c40188767502c16c9173b91eff240241f1c
(cd .. && shasum -a 256 -c out.ndjson.sha256 && wc -l out.ndjson)
```

A passing count in the fixture-repair experiment cannot substitute for a clean-room pass on the tagged inputs. The release gate still requires qualifying Go and Rust runs and their authorized detached signatures on the release being promoted.
