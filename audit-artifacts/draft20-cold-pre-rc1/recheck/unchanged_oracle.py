"""From the tagged repository root: verify the strict mutation worker accepts unchanged code.

Exit 0 only when all six controls report 'survived'. This does not mutate any
target or run the mutation matrix. The pinned draft is expected to exit 1.
"""
import json
from pathlib import Path
import sys


def main():
    root = Path.cwd()
    sys.path.insert(0, str(root / "tools"))
    import mutation_audit as audit

    docs = {p.name: json.loads(p.read_bytes()) for p in (root / "vectors").glob("*.json")}
    codes = audit._load_registered_refusal_codes()
    trace_names = sorted(name for name in docs if name.startswith("trace-"))
    assert len(trace_names) == 4, "run from the draft.20 checkout"
    cases = [
        ("verifier", name, {"hint_cases": [("trace", name)]})
        for name in trace_names
    ]
    first_case = docs["security-conformance.json"]["cases"][0]
    cases.append(("verifier", "security-case control", {"hint_cases": [("sec", first_case)]}))
    cases.append(("ref", "reference golden suites", {"run_extra_ref_golden": True}))

    # A worker called on unchanged sources and valid units should find no semantic difference.
    failures = 0
    for target, label, options in cases:
        verdict, detail = audit._run_forked_oracle(
            root, target, docs, codes, vectors_only=True, exact_units_only=True, **options
        )
        print(f"{target}: {label}: {verdict} {detail}".rstrip(), flush=True)
        failures += verdict != "survived"
    print(f"{failures}/{len(cases)} unchanged controls incorrectly classified")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
