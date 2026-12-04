#!/usr/bin/env python3
"""PoC LEDGER-05: the `tier2_name_history` vectors depend on an unstated `require_writer = false` default.

vectors/RUNNERS.md §2 (defaults table) states `require_writer` defaults to `true`; the `tier2_name_history` runner row
lists `require_writer` as an optional input without its own default; PROFILE-artifact-v1 §3 never states a default.
No `tier2_name_history` vector sets `require_writer`.  The reference runner (tools/build_security_suite.py
`execute_security_case`) silently uses `inp.get("require_writer", False)`.  This PoC replays every
`tier2_name_history` vector through the reference runner twice: as published, and with the RUNNERS §2 default
`require_writer = true` made explicit, and lists the vectors whose expected outcome flips.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("NOT REPRODUCED: repo root not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=None)
    args = ap.parse_args()
    repo = args.repo.resolve() if args.repo else find_repo(Path(__file__).resolve().parent)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_security_suite as bss  # noqa: E402

    runners = (repo / "vectors/RUNNERS.md").read_text().splitlines()
    dflt = [(i, ln) for i, ln in enumerate(runners, 1) if ln.startswith("| Name resolution writer check | `require_writer` |")]
    t2row = [(i, ln) for i, ln in enumerate(runners, 1) if ln.startswith("| `tier2_name_history` |")]
    print(f"vectors/RUNNERS.md:{dflt[0][0]}: {dflt[0][1]}")
    print(f"vectors/RUNNERS.md:{t2row[0][0]}: optional inputs include `require_writer`: {'`require_writer`' in t2row[0][1]}")
    src = (repo / "tools/build_security_suite.py").read_text().splitlines()
    ref = [(i, ln.strip()) for i, ln in enumerate(src, 1) if 'require_writer=inp.get("require_writer", False)' in ln]
    print(f"tools/build_security_suite.py:{ref[0][0]}: {ref[0][1]}")

    suite = json.load(open(repo / "vectors/security-conformance.json"))
    t2 = [c for c in suite["cases"] if c["runner"] == "tier2_name_history"]
    explicit = [c["id"] for c in t2 if "require_writer" in c["inputs"]]
    print(f"tier2_name_history vectors: {len(t2)}; vectors that set require_writer explicitly: {len(explicit)}")
    flips = []
    n_admit = 0
    for c in t2:
        got = bss.execute_security_case(copy.deepcopy(c))
        exp = (c["expected_verdict"], c["expected_refusal"])
        assert tuple(got) == exp, (c["id"], got, exp)
        if exp[0] == "ADMIT":
            n_admit += 1
        c2 = copy.deepcopy(c)
        c2["inputs"]["require_writer"] = True
        got2 = tuple(bss.execute_security_case(c2))
        if got2 != exp:
            flips.append((c["id"], exp, got2))
    print(f"as published: all {len(t2)} pass with the reference's hidden default require_writer=False ({n_admit} ADMIT)")
    print(f"with RUNNERS §2 default require_writer=true: {len(flips)} vectors change outcome:")
    for vid, exp, got in flips:
        print(f"  {vid}: expected {exp[0]}/{exp[1]} -> {got[0]}/{got[1]}")
    if flips and not explicit:
        print(f"CONFIRMED: {len(flips)} tier2_name_history vectors pass only under an unstated require_writer=false default that "
              "contradicts the RUNNERS §2 default (true); no Tier-2 vector pins either value")
        return 0
    print("NOT REPRODUCED: no outcome depends on the require_writer default")
    return 1


if __name__ == "__main__":
    sys.exit(main())
