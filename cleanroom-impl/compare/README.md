# Draft.19 blind Go–Rust differential

**D19-DEC-10C failed.** Rust was frozen at `a19f3e96286994c7d11bd5d6e0ec7e0ccdb87b6b` before the Go branch was inspected. The Go branch pointed to `d219b555a47cf21409fae096068132c18b7c9586`. Its executable reproduced both published Go outputs byte for byte. Repeating the Rust run also reproduced its NDJSON byte for byte.

| Baseline measure | Result |
| --- | ---: |
| Published security and matrix cases compared | 2,495 |
| Cases with two comparable concrete protocol outcomes | 2,080 |
| Identical verdict and refusal code | 1,598 |
| Different registered refusal code with both engines refusing | 443 |
| Different protocol verdict | 39 |
| Incomplete Rust path | 383 |
| Other comparisons involving a harness failure | 32 |
| Suites with byte-identical Go and Rust NDJSON | 0/9 |

Of the 1,598 matching decisions, 169 also differ from the tagged expected result. One example is the rebind case whose bracket closes at 749800 while its tip is 749754. Both implementations return `CHAIN_OBSERVATION_VOID`. Go passes all four trace assertions. Rust passes traces 01 and 03.

- [Baseline differential](baseline/REPORT.md) documents the 2,712 aligned units and the grouping needed for the 2,725 Rust rows. The adjacent NDJSON files retain both original records, all mismatches and incomparable outcomes.
- [Go reproduction](go/README.md) gives the compiler, commands and output hashes.
- [Rust freeze report](../rust/SPEC-GAPS.md) gives the tagged source coordinates, all Rust runner measurements and remaining implementation gaps.
- [Mutation campaign](mutants/) contains the mutation manifest, replay program and case-level evidence. Verdict logic in both implementations stayed fixed.

The post-freeze campaign used 15 input mutations and six changes to expected assertions. Both implementations detected all 15 input changes at the targeted case or trace step. One expected-refusal mutation exposed a harness difference. Go rejected the corrupted matrix before emitting case rows, while Rust emitted all 90 rows and marked the changed expectation as a failure. Raw baseline and mutant records are retained alongside the mutation manifest.
