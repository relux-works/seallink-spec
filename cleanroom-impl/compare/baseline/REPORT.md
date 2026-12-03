# Draft 19 Go–Rust baseline differential

**D19-DEC-10C fails.** Of the 2,495 published security and refusal-matrix cases, Go and Rust returned comparable protocol verdicts on 2,080. They disagreed on 482. Both refused with different registered codes on 443. The other 39 differ in the verdict itself. Of the 1,598 exact verdict-and-code agreements, 169 miss the published expectation in both implementations.

Rust was frozen at `a19f3e96286994c7d11bd5d6e0ec7e0ccdb87b6b` before accessing Go. The independently rebuilt Go checkout was `d219b555a47cf21409fae096068132c18b7c9586`. The complete Go replay was byte-identical to the committed Go NDJSON. The Rust and Go raw outputs differ in all nine suites. They use different result formats and record order. The direct wire suite also groups assertions differently.

| Suite | Go rows | Rust rows | Aligned units | Matching decisions or assertion statuses | Different decisions or assertion statuses | Incomplete or harness failure |
|---|---:|---:|---:|---:|---:|---:|
| Wire | 106 | 119 | 106 | 106 | 0 | 0 |
| Ledger | 65 | 65 | 65 | 65 | 0 | 0 |
| Constraints | 42 | 42 | 42 | 42 | 0 | 0 |
| Refusal matrix | 90 | 90 | 90 | 57 | 29 | 4 |
| Security | 2,405 | 2,405 | 2,405 | 1,541 | 453 | 411 |
| Trace 01 | 1 | 1 | 1 | 1 | 0 | 0 |
| Trace 02 | 1 | 1 | 1 | 0 | 1 | 0 |
| Trace 03 | 1 | 1 | 1 | 1 | 0 | 0 |
| Trace 04 | 1 | 1 | 1 | 0 | 0 | 1 |

Trace 02 passes in Go. Rust reports a mismatch on the co-tenant contract seal and unresolved ward checks. Trace 04 passes in Go and remains unimplemented in Rust. Trace 01 and Trace 03 pass in both. Go exports nested trace evidence while Rust emits the scenario result. Equal trace status therefore establishes agreement only on the complete scenario assertion as reported by the two harnesses.

## Protocol decisions

The comparison uses the pair of actual verdict and registered refusal code. It checks both harnesses' case IDs, runner selection and expected outcomes against the two vector files. A refusal must name a code from the release registry. Go harness failures, Rust assertion diagnostics and unimplemented operations carry no protocol decision. Of 415 cases without a comparable pair, 383 have a Rust unimplemented result. Another 32 have at least one harness failure. Go and Rust each return a harness failure on three of these 32 cases.

| Go actual | Rust actual | Cases with different protocol results |
|---|---|---:|
| REFUSE | REFUSE, different refusal code | 443 |
| ADMIT_AUTONOMOUS | REFUSE | 16 |
| REFUSE | ADMIT | 10 |
| ADMIT | REFUSE | 9 |
| REFUSE | UNCERTAIN | 2 |
| REFUSE | ADMIT_WARD | 1 |
| REFUSE | ADMIT_AUTONOMOUS | 1 |

## Direct case identity and comparison limits

Every input row is retained once in the aligned report. Direct fixtures report an assertion status in Go. For these fixtures, identical canonical projections compare the reported pass/fail status. They provide no byte equality claim about unexposed intermediate values. This applies to the three direct suites and to the two passing traces.

| Go ID | Rust ID or IDs | Relationship |
|---|---|---|
| `c0` | `journal_commit_vectors/c0` | Initial journal commitment |
| `x25519-invalid-N` | `x25519_low_order_rejects/N` | Same index N, 0 through 8 |
| `retarget-H` | `namecoin-retarget-H` | Same three archival heights |
| `rfc9162_checkpoints_tree` | `empty_root`, `mth_3`, `mth_4`, `mth_5`, `peaks_3`, `inclusion_idx2_in_5` | One Go section result, six Rust assertions |
| `smt256_fixed_depth` | `smt256_fixed_depth/*` | One Go section result, six Rust assertions |
| `smt256_multi_leaf` | `smt256_multi_leaf/*` | One Go section result, four Rust assertions |

There are 2,696 exact-ID joins, 13 one-to-one aliases, three one-to-many section joins and zero unpaired units after mapping. The replay compares all retained Rust component rows for a section to the Go section assertion through their aggregate status.

## Evidence and reproduction

- `aligned.ndjson` contains 2,712 aligned units with the full original Go and Rust result objects, including evidence, errors and assertions where supplied.
- `divergences.ndjson` contains all 1,084 flagged units. Flags include genuine disagreements, unavailable verdicts, different reporting granularity and identical wrong results. A case can carry multiple flags.
- `summary.json` records physical row counts, full-output and per-suite SHA-256 values, fixture digests, hashes of canonical projections, and exact category counts. Five of nine suites match at the observable assertion-status level.

From the repository root, the following command regenerates the three files using only standard Python 3.9+ facilities.

```sh
out=cleanroom-impl/compare/baseline
python3 "$out/compare.py" \
  --go cleanroom-impl/compare/go/baseline.ndjson \
  --rust cleanroom-impl/rust/evidence/cases.ndjson \
  --registry registry/refusal-codes.json --vectors vectors \
  --go-commit d219b555a47cf21409fae096068132c18b7c9586 \
  --rust-commit a19f3e96286994c7d11bd5d6e0ec7e0ccdb87b6b \
  --out "$out"
```
