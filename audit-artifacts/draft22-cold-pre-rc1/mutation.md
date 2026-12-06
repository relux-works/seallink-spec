# Mutation evidence for draft.22

The audit used commit `20750efe02d677e7ec7922bb781577bebe9f4c81`. A local invocation of `--target all --mode all --list-sites` enumerated 5,179 sites and matched all eleven per-target/operator denominators below. The GitHub results came from the individual job logs of the successful exact-commit CI run. They count semantic failures under `--strict-semantic`. Each job’s URL, timestamp, elapsed time, outcomes and denominator are in [mutation-ci.json](mutation-ci.json). [CI run 47562889093](https://github.com/relux-works/seallink-spec/actions/runs/47562889093)

| Target | Full refusal-return | Full wrong-code | Full boundary | Full logic | Full total | Portable total | Portable exceptions | Portable timeouts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Verifier | 1,396/1,396 | 890/890 | 419/419 | 1,040/1,040 | 3,745/3,745 | 3,120/3,745 (83.31%) | 0 | 0 |
| Reference | 500/500 | 186/186 | 322/322 | 249/249 | 1,257/1,257 | 321/1,257 (25.54%) | 34 | 0 |
| RPC adapter | 39/39 | — | 63/63 | 75/75 | 177/177 | — | — | — |

The full oracle recorded 5,179 semantic failures, zero exceptions, zero timeouts and zero survivors. The portable verifier exceeded its 83.0% aggregate floor and all four operator floors. It killed 1,070 refusal-return, 777 wrong-code, 382 boundary and 891 logic mutants. The portable reference exceeded its 25.0% aggregate floor. It killed 110/500 refusal-return, 40/186 wrong-code, 99/322 boundary and 72/249 logic mutants. Its 936 non-kills include 34 exceptions. The full and portable denominators differ by 177 because the adapter has no portable vector suite.

## Local reruns

The 8-worker full run reproduced 5,179/5,179. The 6-worker portable run reproduced 3,441/5,002. The two portable target rates and all sixteen CI job outcome totals matched. Both processes started at 00:01:46 UTC on December 6, 2026. The full JSON report was written at 00:54:04 UTC and the portable report at 00:37:40 UTC. The raw JSON digests, local counters by target and operator, interpreter, and actual flags are in [mutation-local.json](mutation-local.json).

The shell wrapper attempted to assign to zsh’s read-only `status` variable after each Python run wrote its complete JSON. It lost the Python exit statuses. A separate check recalculated every applicable per-target and per-operator site/kill floor from the 10,181 raw rows and returned zero. Both runner logs recorded their completion summaries and contained zero floor errors.

## Local controls

The venv used CPython 3.13.13. Installing with `pip install --require-hashes -r tools/requirements-ci.txt` selected jsonschema 4.23.0, jsonschema-specifications 2024.10.1, attrs 24.2.0, referencing 0.35.1 and rpds-py 0.20.1. The CI jobs used the repository's Python 3.12 workflow.

The fork guard at `tools/mutation_audit.py:1446` builds one list containing four traces, three constraint fixtures, 90 refusal-matrix cases and 2,715 security cases (2,812 total). It passes every unit to the real forked oracle for each selected reference/verifier target. For the reference target it also requests the non-executable goldens. The invocation precedes mutant worker dispatch at lines 2006–2016. The portable oracle omits the reference and verifier Python self-tests and the mutation-specific meta-tests. The full oracle additionally uses those tests. Mutation coverage refers to the runner's enumerated operators and eligible sites.

**LOW — floor document closure.** The mutation validator closes the two mutation configuration subtrees. An unknown top-level property passed both the mutation CLI and strict vectors-only speclint (exit 0). All ten malformed nested or missing-file controls returned exit 1. ADR-038 Decision 2 describes the entire document as closed. Reject unknown root properties or limit the Decision's closure statement to the validated sections. The published numeric floors in this revision still apply. [ADR-038 Decision 2](../../decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md#decision)

The local unmodified portable guard passed for reference and verifier. When only the expected verdict of security case 2,715 was changed in memory, the verifier guard stopped with that case’s ID. The control process exited 0. [Control output](mutation-controls.txt)

Run the controls from the checkout with the CPython venv's interpreter. They construct a disposable floor document and a private in-memory mismatch for the final security case. The full and portable matrix invocations record a JSON row per mutant.

```sh
python -I audit-artifacts/draft22-cold-pre-rc1/mutation_controls.py
python -I tools/mutation_audit.py --target all --mode all --list-sites
python -I tools/mutation_audit.py --target all --mode all --strict-semantic --workers 8 --min-kill-pct 100 --json-out /tmp/mut-full.json
python -I tools/mutation_audit.py --target all --mode all --strict-semantic --workers 6 --vectors-only --json-out /tmp/mut-portable.json
```
