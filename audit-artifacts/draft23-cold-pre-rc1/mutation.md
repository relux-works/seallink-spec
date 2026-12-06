# Mutation qualification

All counts refer to commit `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`. The full oracle includes Python self-tests. The portable oracle selects published fixtures, disables self-tests and Python-only meta-mutations, and excludes the RPC adapter. In strict semantic mode a kill requires a semantic mismatch. A runtime exception or timeout earns zero credit.

## Enumeration and floor validation

The unmodified CLI enumerated 5,220 AST/token sites across 11 target/operator pairs. The site totals match the exact pinned floor. Two normal CLI checks in disposable copies rejected an unrecognized top-level member. The speclint process reported one error and the mutation process stopped before running mutants. A separate top-level shape check exposed a discrepancy.

| Floor control | Strict speclint | Mutation CLI enumeration |
| --- | --- | --- |
| Baseline object | PASS | PASS, 5,220 sites |
| Baseline plus `audit_unknown_top` | Rejected, exit 1 | Rejected, exit 1 |
| JSON array at the top level | Accepted, exit 0 in vectors-only mode | Rejected, exit 1 |

`tools/speclint.py:3001` enters floor validation only for a dictionary. A valid JSON array therefore disables the standalone linter's floor checks. The mandatory mutation jobs independently reject the same array. Have both callers invoke the same schema validator, rejecting a non-object at the root. The checked-in floor has the expected object shape.

## Independent CI corroboration

The release run for the pinned tag completed its 11 full mutation jobs, five vectors-only jobs and aggregate floor check successfully. The 16 job summaries in this directory came from the job logs. I separately downloaded all four split portable verifier artifacts, checked their SHA-256 against GitHub's artifact records and recomputed every count from the per-site outcomes. Each strict-semantic `killed` flag equaled `outcome == "semantic_fail"`. [Release run 47698397703](https://github.com/relux-works/seallink-spec/actions/runs/47698397703)

| Target | Full semantic kills / sites | Portable semantic kills / sites | Portable exceptions | Portable timeouts |
| --- | ---: | ---: | ---: | ---: |
| Verifier | 3,781 / 3,781 | 3,149 / 3,781 (83.28%) | 0 | 0 |
| Reference core | 1,261 / 1,261 | 328 / 1,261 (26.01%) | 35 | 0 |
| RPC adapter | 178 / 178 | No portable suite | — | — |
| Full aggregate | 5,220 / 5,220 | | | |

The full runs had zero exceptions and zero timeouts. Of 933 portable reference sites without a semantic kill, 35 raised exceptions. The release workflow and checked-in floor require portable aggregate rates of 83.0% and 25.5% for the verifier and reference core respectively, plus operator-specific minima.

## Portable worker coverage

The optimized worker and the portable CLI exercise different subsets of the four trace documents. With unmodified sources, the same four inputs, schema validation enabled, and meta-mutations disabled, `execute_traces_and_matrix` returned 27 live checks and zero errors. `verify_all_vectors` returned 85 additional direct checks, the same 27 live checks, and zero errors. Counting function entries showed 42 signed-record and 25 unsigned-record checks in the second call and zero in the first. Both calls executed five in-trace checks each for R8.5 and R8.6. The second call added two explicit checks for each rule.

The baseline coverage map and mutation workers select `execute_traces_and_matrix` for trace units (`tools/mutation_audit.py:1388`, `:1615`). The separate direct fixture pass selects only the wire, ledger and constraints documents. Consequently the portable score measures the selected mutation oracle. It cannot establish that every reported survivor passes every trace-record comparison of the portable CLI. Register direct trace checks as worker units and baseline them alongside trace replay. There is no observed inflation of the published kill counts from this omission.

## Reproduction

Use CPython 3.12 with `python -m pip install --require-hashes -r tools/requirements-ci.txt`. The local run used 3.12.15 with seven workers per process. The 3.12 runtime has the line monitoring used by the runner's indexed oracle.

```sh
PYTHONHASHSEED=1 PYTHONDONTWRITEBYTECODE=1 python -P -s tools/mutation_audit.py \
  --target all --mode all --strict-semantic --workers 7 --json-out /tmp/seallink-full-mutations.json
PYTHONHASHSEED=1 PYTHONDONTWRITEBYTECODE=1 python -P -s tools/mutation_audit.py \
  --target all --mode all --strict-semantic --workers 7 --vectors-only --json-out /tmp/seallink-portable-mutations.json
```

| Input | SHA-256 |
| --- | --- |
| Mutation runner | `2558a81a58cddc2587b667588773058a95f00cc2658b08a7745c9708873c166c` |
| Floor | `1c560d6fe12cd69a80bccd6a5c03fe036eeeee2085d04e2e35a499d57c2a10a9` |
| Requirements lock | `36bcbcbc77776a7b9781dfdc6a755d59432390e17b3b83788c329a1751030209` |

## Local portable result

The combined seven-worker portable command exited 0 in 3,034 wall-clock seconds, including the CLI baseline. The runner timed 2,877.3 seconds after its initial baseline. The verifier returned **3,148/3,781 (83.26%)**, with one exception and zero timeouts. The reference core returned **328/1,261 (26.01%)**, with 35 exceptions and zero timeouts. All aggregate and operator floors passed. The full local JSON report had SHA-256 `e43ad69bf8ee44a366ec87ba45b3f0beb76cb6e2f3b1d3707a8621f9ea71b486`.

Matching every local verifier site to its GitHub artifact by target, operator, line and token columns found one classification difference in 3,781 comparisons. The release job recorded a semantic mismatch for that site. The combined local run observed a production assertion before a semantic mismatch and correctly gave it zero credit. Both have 632 verifier sites that completed with the oracle returning success. The local host used macOS, a combined operator run, and seven workers. The CI job used Ubuntu, separate operators, and four workers. The mutation runner retains a per-worker cache of previously effective cases and stops on the first observed failure, so its classification can depend on earlier cases in that worker's shard.

A local repeat of the release job layout for the affected operator (`python -I tools/mutation_audit.py --target verifier --mode refusal-return --strict-semantic --workers 4 --vectors-only`) passed. It produced 1,082/1,410 semantic kills, 328 successful survivors, zero exceptions and zero timeouts. All 1,410 outcomes matched their release artifact. This reproduces the release classification on the same Mac that produced the one differing combined-run classification. The other three operator totals and site outcomes already matched the combined local run. The split-operator result totals 3,149/3,781. Wall time for the repeat was 452 seconds and its JSON SHA-256 was `7c762f8413e3252f2fea198d6c54bac93b1d892270913f7112220f56318f9149`.

## Local full result

The combined strict-semantic command exited 0 after 4,720 seconds including its baseline (2026-12-06T22:07:40Z to 2026-12-06T23:26:20Z). It classified all **5,220/5,220** sites as semantic failures, with **zero exceptions, timeouts or survivors**. The three targets reproduced the release counts exactly. Independent aggregation of the 5,220 unique per-site records also verified every target/operator floor. The full result JSON SHA-256 was `c90652613baf8874682971e149aa41cd03abf5f7b4efab197583e53807b836ff`.

[Local target and operator counts](mutation-local.json) · [Floor and trace-worker controls](mutation-controls.log) · [Release job summaries](mutation-ci.log)
