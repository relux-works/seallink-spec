# SealLink draft.20 Rust conformance runner

From this checkout, using the pinned crate dependencies:

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson --details ../checks.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
```

The runner writes only observed protocol outcomes to the requested path. Its exit
codes are **0** for a passing run, **1** for a completed but nonconformant run,
and **2** for an execution or inventory error. See the parent REPORT.md for
the observed digest, the suite inventory and the NO-GO verdict. Unit tests
include deliberately changed inputs and justified fixture repairs; neither
enters the scored conformance run.

The crate can be copied and built outside the spec repository. Supply
`--vectors /absolute/path/to/the/tag/vectors` when running the executable
outside this layout. Runtime uses no network, Python or Go. Rust/Cargo and a C
build toolchain are required to build the locked dependency graph; an initial
build can download the registry crates. The closed schemas, relevant registries,
and floor in `contract/` are verbatim data from the target tag.
`tests/data/` is for unit tests only: direct/trace files are copies and the two
large dispatched suites contain only the cases used by tests. The default CLI
never reads that test corpus.

`--suite STEM` runs one full suite. `--eval RUNNER` reads one JSON input object
from stdin. `--details FILE` records each original comparison, including
incomplete computations and failed assertions; `null` is allowed in those
diagnostics, never in the five-field conformance stream. The ABI example checks
the two dispatched suites against the corresponding Draft 2020-12 case schemas.
Schema conformance alone says nothing about whether a claimed chain snapshot
or the signed state transitions are physically possible.
