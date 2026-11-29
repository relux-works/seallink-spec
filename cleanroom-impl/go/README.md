# Independent Go conformance audit for SealLink draft.16

This module evaluates the published draft at base `5a33f315939b85a7c750747fd039f48c3cbe2cb9`. See [SPEC-GAPS.md](SPEC-GAPS.md) for the pass/fail table, interpretation choices, proof limits and specification amendments. [RESULTS.json](RESULTS.json) records every case outcome.

Run the full suite from the repository root:

```sh
cd cleanroom-impl/go
go test -count=1 ./...
```

To export a fresh machine-readable result:

```sh
go run ./cmd/seallink-audit -root ../.. -json /tmp/seallink-go-results.json
```

A nonmatching or unresolved case makes the CLI and the full conformance test fail. A `pass` requires a matching verdict/refusal and any applicable checked postconditions. An incomplete operation does not yield a protocol refusal. Use `-suite FILE-STEM` on the CLI to examine one suite, or `go test -count=1 -v ./internal/kat` to run all direct known-answer checks.

The CLI checks [AUDIT-INPUTS.sha256](AUDIT-INPUTS.sha256) before it reads the fixtures. You can supply a standalone copy of those inputs via `-root` (or `SEALLINK_INPUT_ROOT` in tests). Package dependencies are pinned in `go.mod` and `go.sum`; after downloading them, the audit runs with `GOPROXY=off`. It does not need a Namecoin node, a reference verifier or a Python interpreter. The counted end-to-end traces use supplied snapshots, not live consensus observations.
