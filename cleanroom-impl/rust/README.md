# SealLink v1.0.0-draft.16 — clean-room Rust conformance implementation

An independent verifier for SealLink `v1.0.0-draft.16`, written only from `CONFORMANCE.md`, `spec/`,
`profiles/`, `registry/`, `schemas/`, `conformance/schemas/chainview.schema.json` and `vectors/RUNNERS.md`
(no reference implementation was read). It runs every vector suite under `vectors/`; the findings — every
place where the corpus did not determine the behaviour a vector requires — are in
[`SPEC-GAPS.md`](SPEC-GAPS.md) and [`gaps/`](gaps/).

## Run

```bash
cargo test --release
```

```bash
./target/release/conformance
```

`cargo test --release` builds everything, runs the whole-suite test (published case counts, zero failures),
the harness control plant (planted vector corruptions must be detected) and the mutation tests.
`./target/release/conformance` prints the per-suite table.

## Tools

| Tool | Purpose | How to run | Output |
| --- | --- | --- | --- |
| `cargo` / `rustc` (1.91) | Build and test | `cargo build --release`, `cargo test --release` | `target/` (gitignored) |
| `conformance` binary (`src/bin/conformance.rs`) | Run the vector suites | `./target/release/conformance [--suite <substr>] [--verbose] [--max-fail N]` | stdout |
| Environment filters | Narrow a run | `SEALLINK_RUNNER=<runner>`, `SEALLINK_CASE=<id substring>`, `SEALLINK_PER_RUNNER=1` | stderr per-runner counts |
| `SEALLINK_SPEC_ROOT` | Point the harness at another corpus root (used by the control plant) | `SEALLINK_SPEC_ROOT=<dir> ./target/release/conformance` | stdout |

The repository root is found by walking up from this crate until a directory holding `registry/` and
`vectors/` is reached.

## Layout

- `src/json.rs`, `src/hash.rs`, `src/crypto.rs`, `src/schema.rs`, `src/wire.rs` — restricted JCS, the three
  hashes, signature algorithms, closed Draft 2020-12 validation, the SPEC-01 §7 wire pipeline.
- `src/merkle.rs`, `src/script.rs`, `src/spv.rs`, `src/constraints.rs` — set trees / RFC 9162 / SMT, ledger
  scripts and `SLNK` frames, Namecoin SPV / AuxPoW, the constraint algebra.
- `src/chain.rs`, `src/names.rs`, `src/journal.rs`, `src/issuer.rs` — ChainView observation and seals, name
  resolution, the fenced journal, issuer roles and `0x0b`.
- `src/origin.rs`, `src/guardian.rs`, `src/sets.rs`, `src/identity.rs`, `src/contracts.rs`,
  `src/credentials.rs`, `src/logs.rs` — origin / guardianship, set entries, statements and authentication,
  contracts, credentials / notary acts / releases, `0x14` logs.
- `src/grants.rs`, `src/sessions.rs`, `src/migration.rs`, `src/federation.rs`, `src/artifact.rs`,
  `src/tier2.rs` — the invocation pipeline and the optional modules.
- `src/runners/` — the 44 runners of RUNNERS.md §4; `src/suites/` — suite drivers (direct, runner, traces).
- `tests/` — whole-suite test, control plant, mutation tests.
