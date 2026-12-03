# Independent Go replay

The original Go executable evaluated all nine suites from its clean checkout at `d219b555a47cf21409fae096068132c18b7c9586`. Its Git parent is the release commit `fe8cc226fa1f4105bb15206e7299936c70227b0c`. The Go sources and the two previously published output files are in the same commit. Go's build metadata recorded `vcs.modified=false`. Compilation and replay used Go 1.25.14 on macOS arm64.

Both the per-case run and the independent summary run exited with status 1 after processing all nine suites. The harness emits this status for conformance mismatches. It emitted 2,712 case records, of which 1,907 passed and 805 failed. It reported zero unimplemented cases. The replay's stdout matched both original Go evidence files byte for byte.

| File | Records | SHA-256 |
| --- | ---: | --- |
| baseline.ndjson | 2,712 | `5f5a61da3550bf45610829a1fc32cadc754fb73718c02036f61b8503dde14104` |
| summary.ndjson | 9 | `194168f59bcb9cf76276eea4cee944e0cef5c8e9affcaf7af0f10321afd6663d` |

The per-case stream preserves Go's suite and case IDs, verdicts, refusal codes, harness status, detail and optional evidence. `summary.ndjson` contains Go's suite denominators and fixture hashes. The other files under the comparison directory document how those records align with the independently frozen Rust output.

## Reproduce

Run the following with a Go 1.25.14 installation on PATH. The six commands at the end verify the replay output and source checkout.

```sh
set -eu
work=$(mktemp -d)
git clone --quiet --no-checkout --single-branch --branch audit/draft19-cleanroom-go \
  https://github.com/relux-works/seallink-spec "$work/go"
git -C "$work/go" checkout --quiet --detach d219b555a47cf21409fae096068132c18b7c9586
cd "$work/go/cleanroom-impl/go"
unset GOROOT
export GOTOOLCHAIN=local
go version
go build -mod=readonly -trimpath -o "$work/seallink" ./cmd/seallink
go version -m "$work/seallink"
case_status=0
"$work/seallink" --root "$work/go" --json > "$work/baseline.ndjson" || case_status=$?
summary_status=0
"$work/seallink" --root "$work/go" --summary > "$work/summary.ndjson" || summary_status=$?
test "$case_status" -eq 1
test "$summary_status" -eq 1
cmp "$work/baseline.ndjson" conformance-results.ndjson
cmp "$work/summary.ndjson" verification-summary.ndjson
test "$(git rev-parse HEAD^)" = fe8cc226fa1f4105bb15206e7299936c70227b0c
test -z "$(git status --porcelain=v1)"
```
