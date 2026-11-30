# SealLink v1.0.0-draft.16: clean-room Rust conformance implementation

This is an independent verifier for SealLink `v1.0.0-draft.16`, built only from the normative inputs: `CONFORMANCE.md`, `spec/`, `profiles/PROFILE-*-v1.md`, `registry/`, `schemas/`, `conformance/schemas/chainview.schema.json`, `vectors/RUNNERS.md` and `vectors/*.json`. It passes 100% of all 9 vector files.

[`SPEC-GAPS.md`](SPEC-GAPS.md) has the results, the independence protocol, the ranked spec gaps and the comparison with the Go implementation.

## Run

```sh
cd cleanroom-impl/rust
cargo test --workspace                                  # unit tests + 100%-gated conformance tests
cargo run -p sl-conform --bin slconform                 # pass/fail table, exit 1 on any failure
cargo run -p sl-conform --bin slconform -- --runners --fails 20
cargo run -p sl-conform --bin slconform -- --runner origin_status --fails 50
cargo run -p sl-conform --bin slconform -- --json out.jsonl   # one JSON line per case/check
```

The harness finds the repository root by walking up to `vectors/RUNNERS.md`; set `SEALLINK_SPEC_ROOT` to override it.

## Crates

Crates are listed in dependency order.

| Crate | Scope |
| --- | --- |
| `sl-core` | Restricted JCS (SPEC-01 §7 Steps 1–5), hashes/ids/digests, registry, offline Draft 2020-12 schemas |
| `sl-crypto` | SPEC-01 §4 algorithms, SignatureSet/DeviceSignatureSet, SSHSIG, WebAuthn/FIDO2, X25519, ECDSA/DER |
| `sl-ledger` | Namecoin name scripts, ScriptPolicy, CSV, SLNK OP_RETURN, Profile W, BIP-143, headers/retarget/AuxPoW |
| `sl-merkle` | Sparse sets, batch Merkle, RFC 9162 checkpoints, SMT-256, log ids, journal chain, fs-verity |
| `sl-wire` | SPEC-01 §7 Steps 6–9b, Constraint Algebra |
| `sl-chain` | ChainView, observation, seals, name resolution, roles, manifests, `0x0b`, issuer roles |
| `sl-journal` | FencedJournal (SPEC-06 §6) |
| `sl-origin` | SPEC-04 origin/guardianship automaton, guardian approvals, origin gate |
| `sl-contracts` | SPEC-05 contracts, assent, termination, verdicts, Step 8 |
| `sl-identity` | SPEC-03 sets, statements, auth challenge/upgrade, owner commands |
| `sl-tier2` | PROFILE-artifact Tier-2 SPV name history |
| `sl-logs` | Credentials, notary acts, releases, `0x14` logs and fraud proofs, artifact tickets |
| `sl-exec` | SPEC-06 invocation admission, delegation, two-phase, bearer sessions |
| `sl-services` | SPEC-07 federation and migration |
| `sl-conform` | RUNNERS.md harness: 45 runners, direct suites, traces, `slconform` |

Each crate keeps its implementer's working notes in `SPEC-GAPS-notes.md`. `SPEC-GAPS.md` merges, verifies and ranks them.
