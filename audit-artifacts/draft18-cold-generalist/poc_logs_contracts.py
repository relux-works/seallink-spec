#!/usr/bin/env python3
"""Read-only comparison of four published log and artifact verification contracts."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def lines(path):
    return (ROOT / path).read_text().splitlines()


def cited(path, phrase):
    matches = [(i, line.strip()) for i, line in enumerate(lines(path), start=1) if phrase in line]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one occurrence of {phrase!r} in {path}, found {len(matches)}")
    return matches[0]


def main():
    verifier_path = "tools/seallink_verifier.py"
    source = (ROOT / verifier_path).read_text()
    tree = ast.parse(source)
    verifier = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Tier1Verifier")
    methods = {n.name: n for n in verifier.body if isinstance(n, ast.FunctionDef)}
    write = methods["verify_log_checkpoint"]
    print("Same-state re-anchor. The reference's entire peak-selection branch:")
    choose = next(n for n in ast.walk(write) if isinstance(n, ast.If)
                  and ast.unparse(n.test) == 'computed_next_peaks is not None')
    print(ast.unparse(choose))
    print("Known peak count for a continuously tracked seq=4:", (4 - 1).bit_count())
    print("Same seq produces no next-peaks computation; three leaves are not a power of two.")

    fraud = methods["verify_log_fraud"]
    print("\nMode 4b sequence rule:")
    spec = "spec/SPEC-05-contracts-and-credentials.md"
    print(f"{spec}:{cited(spec, '**(4b)**')[0]} names sequence discontinuity as evidence.")
    line, comment = cited(verifier_path, 'removed unreachable pp_c["seq"]')
    print(f"{verifier_path}:{line} {comment}")
    chain_proven = [n for n in ast.walk(fraud) if isinstance(n, ast.If)
                    and 'chain_proven = True' in ast.unparse(n.body[0])
                    and 'pp_c' in ast.unparse(n.test)]
    print("Adjacent-pair test:", ast.unparse(min(chain_proven, key=lambda n: n.lineno).test))

    profile = "profiles/PROFILE-artifact-v1.md"
    both_line = cited(profile, "OR appearing simultaneously in BOTH")[0]
    require_line = cited(profile, "is **MANDATORY**")[0]
    print("\nHardened policy, present 0x04 act from a trusted notary with a pinned log:")
    print(f"companion absent proof    same-actor rule ({both_line})    mandatory proof rule ({require_line})")
    for companion in (False, True):
        print(f"{str(companion):25} {str(not companion):26} {companion}")
    print("Reference actor set used by duplicate check:",
          cited(verifier_path, "in absent_by_actor or")[1])

    print("\nCheckpoint runner postconditions:")
    runner_docs = (ROOT / "vectors/RUNNERS.md").read_text()
    schema = (ROOT / "schemas/runner-contract.schema.json").read_text()
    runners = [ROOT / "tools/build_security_suite.py", ROOT / "tools/build_refusal_matrix.py"]
    published = [json.loads((ROOT / f"vectors/{name}.json").read_text())["cases"]
                 for name in ("security-conformance", "refusal-coverage-matrix")]
    for field in ("expect_peaks_len", "expect_cumulative_entries_count"):
        print(field, "documented:", field in runner_docs, "in schema:", f'"{field}"' in schema,
              "runner source occurrences:", sum(p.read_text().count(field) for p in runners),
              "published uses:", sum(field in c.get("inputs", {}) for cases in published for c in cases))


if __name__ == "__main__":
    main()
