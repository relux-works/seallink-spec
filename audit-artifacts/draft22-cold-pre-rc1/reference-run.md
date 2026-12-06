# Reference execution and trace provenance

Both runs started at 2026-12-06 00:02:35 UTC on macOS arm64, with a fresh venv built by Homebrew CPython 3.13.18. Pip's hash-enforcement mode installed attrs 24.2.0, jsonschema 4.23.0, jsonschema-specifications 2024.10.1, referencing 0.35.1 and rpds-py 0.20.1 from the pinned requirements. Both commands ran at the repository root. The NDJSON files went into a fresh temporary directory to preserve any files already occupying the two requested names in /tmp.

| Run | Hash seed | Runtime hash of `seallink-draft22-qualification` | End (UTC) | Wall time | Errors | Bytes | Rows |
|---|---:|---:|---|---:|---:|---:|---:|
| Full | 1 | 3917325627399322260 | 00:05:48 | 192.13 s | 0 | 468,946 | 3,148 |
| Vectors-only | 42 | 2363647830202949516 | 00:04:55 | 139.16 s | 0 | 468,946 | 3,148 |

`sys.flags.ignore_environment` was zero in each environment. The full run executed the reference and verifier self-tests and killed 10/10 embedded mutation checks. Portable mode skips those 10 internal checks. Both reported 11 normative docs, 123 rule IDs, 39 object types, 90/90 refusal codes, 15+2 schemas, nine suites, 412 primitive checks, 2,832 live-verifier checks and 18,320 schema checks. Each exited 0.

`cmp` found the full, portable and independently projected expected rows byte-identical. Each row was a unique (suite, id), canonical JSON with one terminating LF, a true `ok` and a refusal code consistent with its verdict. Independent expected-row projection also checked the order, verdict and code against the fixture contract across all nine suites. The eight `FAIL` rows are the expected negative Boolean predicate results under RUNNERS §7.1.

| Suite | Rows |
|---|---:|
| constraints-and-schemas | 68 |
| ledger-scripts-and-opreturn | 100 |
| refusal-coverage-matrix | 90 |
| security-conformance | 2,715 |
| trace-01 | 4 |
| trace-02 | 8 |
| trace-03 | 9 |
| trace-04 | 4 |
| wire-jcs-and-hashes | 150 |

Observed verdict counts were 588 ADMIT, 121 ADMIT_AUTONOMOUS, 77 ADMIT_WARD, 8 FAIL, 155 PASS, 2,197 REFUSE and 2 UNCERTAIN. The SHA-256 in all three cases was `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc`.

## Reproduce from the audit checkout

Use a CPython version supported by the hashed wheels. The final command independently decodes all 19 txids and their indexed OP_RETURN actions from the observation file and recomputes all 21 artifact hashes.

```sh
set -eu
a=audit-artifacts/draft22-cold-pre-rc1
work=$(mktemp -d)
python3.13 -m venv "$work/venv"
py="$work/venv/bin/python3"
"$py" -I -m pip install --require-hashes -r tools/requirements-ci.txt
PYTHONHASHSEED=1 "$py" -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson "$work/full.ndjson"
PYTHONHASHSEED=42 "$py" -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$work/vo.ndjson"
"$py" "$a/expected_rows.py" --output "$work/expected.ndjson"
cmp "$work/full.ndjson" "$work/vo.ndjson"
cmp "$work/expected.ndjson" "$work/full.ndjson"
"$py" -P -s conformance/traces-regtest/run_traces_regtest.py --self-check
(cd conformance/traces-regtest && shasum -a 256 -c SHA256SUMS)
(cd conformance/p2a-regtest && shasum -a 256 -c SHA256SUMS)
"$py" "$a/verify_evidence.py" "$work/full.ndjson" "$work/vo.ndjson" "$work/expected.ndjson"
```

## Trace observation

The published nine traces have 5, 10, 13, 3, 10, 9, 15, 21 and 24 live verdicts (110 total). Trace 08 records four offline supplementary checks. The producer counted 78 action occurrences, picked one confirmed raw transaction for each of 19 actions, and recorded final tip 1,374 and 1,447.85 s elapsed. Those quantities and the draft.22 version matched the README. All 21 observed artifact pins and both trace SHA256SUMS entries matched. The standalone P2A subtree is `2e513a722d7f0cd900a13aece0f31289349f2a5b` at draft.2, draft.21 and draft.22. All three P2A SHA256SUMS entries matched. This was an offline replay of the requested evidence. No fresh blocks were mined for this qualification.

## Controlled promotion experiment

Run `"$py" "$a/promotion_trace.py"` from the same checkout. This isolates just the 17 required schema-label changes. Sixteen are included in the trace artifact map. The producer, observation version, vectors and all other inputs stay at draft.22 to isolate the effect. Refreshing the raw pins separately for each schema set produced these observations.

| Schema labels | Observation SHA-256 | Offline self-check |
|---|---|---|
| RC1 | `0b634235e0cf751a42a2372af017c7ee64e1bfb10e08e057136480d8081d2a76` | PASS |
| Final, preserving RC evidence | Same RC digest | Exit 1, stale artifact_sha256, 16 schema paths differ |
| Final, refreshing evidence | `7c6c638a1f9434421f4c3301d727925638788eb56b0e0c86ae6d30a3d12a00ff` | PASS |

A full 41-file relabel also changes the raw pin for `registry/opreturn-actions.json`. The release workflow requires tag-bound schema IDs and invokes the trace self-check. The promotion verifier requires byte-identical `observed-traces.json`. The table isolates the conflict even before changing the producer or its embedded version. The separate signed promotion exercise in [gate.md](gate.md) passed with observations held fixed.
