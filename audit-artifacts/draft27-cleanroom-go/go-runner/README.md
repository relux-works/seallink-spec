# SealLink draft.27 Go conformance runner

From this directory at the pinned release, run

```sh
CGO_ENABLED=0 go test ./...
./run.sh --out ../out.ndjson
CGO_ENABLED=0 go test -tags fixtureaudit -run '^TestPhysicalFixtures$' -v .
```

The module requires Go 1.25 or later. The release run used Go 1.25.14 with CGO disabled. The script builds into a private directory and writes output paths relative to the caller. It returns 0 when all 11 suites and the release digest match, 1 when an observed verdict, postcondition or release digest differs, and 2 for runner errors. File output is replaced after every suite has completed. Use `--out -` for stdout, `--json` for diagnostic rows and `--summary` for per-suite counts and input hashes. The `--suite` flag takes a suite filename without its `.json` extension.

The verifier receives the case inputs and enabled modules. The harness compares observed decisions, state changes and direct primitive results with published expectations. The canonical writer validates each row against the pinned schema before encoding it. The release digest check runs after emission.

To reproduce the worked examples, four release digests and unsigned metadata, see [REPORT.md](../REPORT.md). The attestation command accepts `--live-traces-stdin` to hash the raw tagged trace bytes, checks the result against `SHA256SUMS`, and verifies the saved transcript against another complete execution.
