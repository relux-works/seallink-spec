# Replay of the two published clean-room implementations

Both source checkouts were fresh clones pinned to the delivery commit shown below. Their top-level Git tree entries match `945e99c` outside the added `audit-artifacts` directory. We built each published runner, executed it against its original nine suites, and wrote a new transcript outside the checkout. Both transcripts match their respective published `out.ndjson` byte for byte. [Suite logs, differing rows and both digest outputs](ports.json)

| Runner | Delivery commit | Toolchain | Exit | Matched / emitted | Bytes | SHA-256 |
|---|---|---|---:|---:|---:|---|
| Go | `21e0bb17810e81f057c44554df5f128ac4e06f13` | Go 1.25.14, darwin/arm64, CGO disabled | 0 | 3,261 / 3,261 | 486,575 | `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2` |
| Rust | `b4a67f4f776040386783d83a08a49983c48abf04` | rustc 1.96.1, aarch64-apple-darwin, Cargo release build with the checked-in lockfile | 1 | 3,259 / 3,261 | 486,622 | `88c4ad043ea0d00625479b9d39902dcc97471315e74a199a49490ea63d91f080` |

Both digest commands independently returned the same four values as the allowlist-only computation. Both ports emitted all rows. Go's bytes match the newly generated strict Python transcript. Rust differs at exactly two lines of `security-conformance.json`, both of which the canonical transcript admits. [Go delivery](https://github.com/relux-works/seallink-spec/tree/21e0bb17810e81f057c44554df5f128ac4e06f13/audit-artifacts/draft23-cleanroom-go) · [Rust delivery](https://github.com/relux-works/seallink-spec/tree/b4a67f4f776040386783d83a08a49983c48abf04/audit-artifacts/draft23-cleanroom-rust)

| NDJSON line | Fixture and adjudication | Rust observation |
|---:|---|---|
| 883 | `d10-b2-bearer-depth2-stop-coin-spent-refuse` is a positive lifecycle containing both allowed and denied steps. Its second step, `unspent-stop-admit`, invokes `agent/tool` with a declared input digest. Inspection of the step found no raw tool input. The schema allows omission of the argument's `resource_path`. The missing input bytes alone prevent checking the mandatory binding. | `REFUSE / INVOKE_CONSTRAINT_FAILED` |
| 3051 | `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit` uses `agent/tool` with an input digest and a signed `resource_path` of `/workspace/tests`. The runner input omits both `raw_input_hex` and `executed_resource_path`. The independently observed path and input cannot be recovered from the signed declarations. | `REFUSE / CHAIN_FRAME_INVALID` at the earlier trusted epoch anchor check |

The registry names the action `agent/tool`. The agent profile requires comparing host-observed tool bytes to the signed input digest and the observed path to the declared path before execution. SPEC-06 explicitly applies those checks to a bearer operation. The runner contract forwards these host observations and supplies no byte or path default that would establish those bindings. Tagged Python and the published Go implementation make the comparisons conditional on the presence of the observations. This explains how the expected admissions reproduce alongside a stricter Rust implementation. [Action registry](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/registry/actions.json#L122) · [PROFILE-agent §4](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/profiles/PROFILE-agent-v1.md#L46-L51) · [SPEC-06 bearer rule](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/spec/SPEC-06-grants-and-delegation.md#L194) · [Runner contract](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/vectors/RUNNERS.md#L248-L260) · [Python invocation check](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/tools/seallink_verifier.py#L15538-L15549) · [Python bearer check](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/tools/seallink_verifier.py#L18128-L18137) · [Go check](https://github.com/relux-works/seallink-spec/blob/21e0bb17810e81f057c44554df5f128ac4e06f13/audit-artifacts/draft23-cleanroom-go/go-runner/invocation.go#L713-L741)

In the second case, the presented inclusion checkpoint has sequence 1, the verifier-local trusted epoch anchor has sequence 2 and the head has sequence 4. An independent backwards walk from sequence 1 cannot encounter sequence 2. SPEC-05 requires a configured anchor encounter for checkpoint walks while also defining a head commitment to historical checkpoint state. The release needs an explicit rule for historical inclusion preceding the anchor and a paired conformance case. The missing host observations are independent of that rule. [Anchor walk and exact-sequence rules](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/spec/SPEC-05-contracts-and-credentials.md#L155-L158) · [Historical commitment](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/spec/SPEC-05-contracts-and-credentials.md#L185) · [Rust diagnostic](https://github.com/relux-works/seallink-spec/blob/b4a67f4f776040386783d83a08a49983c48abf04/audit-artifacts/draft23-cleanroom-rust/REPORT.md#L37-L53)

## Reproduction

Run the following in the Go module at the stated commit with Go 1.25.14. Each output file is newly generated.

```sh
./run.sh --out /tmp/d23-go-replay.ndjson
CGO_ENABLED=0 go run ./cmd/attest --digests
cmp /tmp/d23-go-replay.ndjson /tmp/full.ndjson
```

Run the following in the Rust crate at the stated commit with rustc 1.96.1. The first command completes and exits 1.

```sh
./run.sh --out /tmp/d23-rust-replay.ndjson
cargo run --quiet --release --locked --example attestation -- ../../.. v1.0.0-draft.23
diff -U0 /tmp/full.ndjson /tmp/d23-rust-replay.ndjson
```
