# Cross-implementation comparison (Rust vs Go)

These are the tools and raw results behind §5 of `../rust/SPEC-GAPS.md`.

## Tools

- **`mutate.py <spec-root> <out-root> <op>`:** builds a spec root, using symlinks to the normative inputs, in which every `security-conformance.json` case is replaced by one deterministic mutant. The operators are `sig`, `hplus`, `hminus`, `tplus`, `tminus` and `dropopt`. Expected outcomes are kept, but they are not ground truth: only the two implementations' actual outcomes are compared. The tool also writes `mutation-sites.json`.
- **`diff.py <a.jsonl> <b.jsonl> [--suite S] [--sites sites.json]`:** compares two per-case outcome dumps. Both CLIs write the same record shape, via `--json` (Rust) and `-json` (Go).
- **`classify.py <dumps-dir> <roots-dir> <out.json>`:** normalises harness expectation-failure labels and splits disagreements into verdict-level and code-only.

## Results (`results/`)

- **`base-*-agreement.txt`:** on the real vectors, the 90/90 matrix and 1399/1399 security outcomes are identical.
- **`mutation-disagreements.json`:** per-operator table plus all 223 classified disagreements.
- **`verdict-level-details.txt`:** both CLIs' diagnostics for the 28 verdict-level disagreements.
- **`divergence-clusters.md`:** clusters V1–V7 and C1–C7.
- **`gap-crossmap.md`:** a Go↔Rust gap-list cross-map, including the overlap table, Rust-only and Go-only items, and gaps found only by the differential.

## Revisions compared

| Implementation | Branch | Commit |
| --- | --- | --- |
| Rust | `audit/draft16-cleanroom-rust-claude2` | `a568cef`, the independent freeze |
| Go | `audit/draft16-cleanroom-go-claude` | `16b84d7` |
