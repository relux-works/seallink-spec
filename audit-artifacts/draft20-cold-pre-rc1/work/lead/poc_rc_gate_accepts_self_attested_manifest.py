#!/usr/bin/env python3
"""PoC: the cycle-free rc1 "Go + Rust independent conformance" gate verifies a self-declaration, not an execution.

The gate (`.github/workflows/release.yml:85-142`, mirrored in `.github/workflows/deploy-site.yml:145-188`) checks that
`conformance/independent-verification.json` names the tag, matches the tree/vector/live-trace digests, and that the
`go` and `rust` entries have `status == "pass"`, non-empty `repo_commit` / `toolchain`, and `canonical_ndjson_sha256` /
`total_cases` equal to the live PYTHON reference NDJSON. Nothing fetches, builds or runs a Go or Rust implementation,
checks that `repo_commit` exists, or verifies a signature from an independent runner.

This PoC executes the gate's own Python block (extracted verbatim from the audited `release.yml`) in a throw-away copy of
the tree with TAG=v1.0.0-rc1 and three manifests:
  M1 Go/Rust entries are placeholders ("repo_commit": "0"*40, toolchain "none — nothing was run") whose NDJSON digest is
     simply copied from the Python reference output                                    -> gate result recorded
  M2 same, Go digest differs from Python                                               -> must fail (fail-closed on mismatch)
  M3 no manifest                                                                        -> must fail
It also records that the canonical NDJSON contains no binding to the vector bytes or the version: the reference NDJSON of
the draft.20 tree and of a tree bumped to 1.0.0-rc1 are byte-identical (shown by `rc1_dryrun.py`; here: the digest
equals the one published for draft.20, `82ca338f…`).

Usage: python3 poc_rc_gate_accepts_self_attested_manifest.py [--repo PATH] [--ndjson FILE]
  --ndjson: reuse an existing `speclint.py --emit-ndjson` output of this tree (otherwise speclint is run, ~75 s).
Exit 0 + `CONFIRMED` when M1 passes while M2/M3 fail.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

PUBLISHED_D20_NDJSON_SHA = "82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87"


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


def extract_gate(release_yml: str) -> tuple[str, int]:
    m = re.search(r'python3 -I - "\$\{TAG\}" /tmp/sl-rel-py\.ndjson <<\'PY\'\n(.*?)\n\s*PY\n', release_yml, re.S)
    if not m:
        raise SystemExit("gate heredoc not found in release.yml")
    line = release_yml[: m.start(1)].count("\n") + 1
    return textwrap.dedent(m.group(1)), line


def tree_digest(d: Path) -> str:
    tracked = subprocess.check_output(["git", "ls-files", "-z", "spec/", "profiles/", "schemas/", "registry/", "conformance/schemas/",
                                       "conformance/traces-regtest/", "conformance/floor.json", "vectors/"], cwd=d).split(b"\x00")
    pairs = [f"{r}:{hashlib.sha256((d / r).read_bytes()).hexdigest()}\n" for r in sorted(x.decode() for x in tracked if x)
             if r != "conformance/independent-verification.json" and (d / r).is_file()]
    return hashlib.sha256("".join(pairs).encode()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--ndjson")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
    gate_src, gate_line = extract_gate((repo / ".github/workflows/release.yml").read_text())
    print(f"gate block extracted verbatim from .github/workflows/release.yml:{gate_line} ({len(gate_src.splitlines())} lines)")
    tmp = Path(tempfile.mkdtemp(prefix="rcgate-"))
    try:
        work = tmp / "tree"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(repo), str(work)], check=True)
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        subprocess.run(["git", "checkout", "-q", "--detach", head], cwd=work, check=True)
        nd = Path(a.ndjson).resolve() if a.ndjson else tmp / "py.ndjson"
        if not a.ndjson:
            subprocess.run([sys.executable, "-I", "tools/speclint.py", "--require-jsonschema", "--emit-ndjson", str(nd)], cwd=work, check=True,
                           capture_output=True)
        nd_b = nd.read_bytes()
        nd_sha, total = hashlib.sha256(nd_b).hexdigest(), len(nd_b.splitlines())
        print(f"live Python NDJSON of this tree: {total} rows, sha256={nd_sha} "
              f"({'== the value published for draft.20' if nd_sha == PUBLISHED_D20_NDJSON_SHA else 'differs from the draft.20 value'})")
        base = {
            "tag": "v1.0.0-rc1",
            "normative_tree_sha256": tree_digest(work),
            "vector_suite_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((work / "vectors").glob("*.json"))},
            "live_traces_sha256": hashlib.sha256((work / "conformance/traces-regtest/observed-traces.json").read_bytes()).hexdigest(),
            "implementations": [
                {"language": "go", "status": "pass", "repo_commit": "0" * 40, "toolchain": "none — nothing was run",
                 "total_cases": total, "canonical_ndjson_sha256": nd_sha},
                {"language": "rust", "status": "pass", "repo_commit": "0" * 40, "toolchain": "none — nothing was run",
                 "total_cases": total, "canonical_ndjson_sha256": nd_sha},
            ],
        }
        m2 = json.loads(json.dumps(base))
        m2["implementations"][0]["canonical_ndjson_sha256"] = "ab" * 32
        results = {}
        for name, man in (("M1 placeholder Go/Rust entries, digests copied from Python", base),
                          ("M2 Go digest != Python", m2), ("M3 no manifest", None)):
            mp = work / "conformance" / "independent-verification.json"
            if mp.exists():
                mp.unlink()
            if man is not None:
                mp.write_text(json.dumps(man, indent=2) + "\n")
            cp = subprocess.run([sys.executable, "-I", "-", "v1.0.0-rc1", str(nd)], input=gate_src, cwd=work, capture_output=True, text=True)
            out = (cp.stdout + cp.stderr).strip().splitlines()
            results[name] = cp.returncode
            print(f"  {name:62s} -> exit {cp.returncode}: {(out[-1] if out else '')[:190]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    r = list(results.values())
    if r[0] == 0 and r[1] != 0 and r[2] != 0:
        print("\nCONFIRMED: the rc1 Go+Rust gate fails closed on a digest mismatch or a missing manifest, but PASSES a manifest whose Go and "
              "Rust entries are placeholders that copy the Python reference digest — it proves the manifest is current, not that any "
              "independent implementation exists or ran")
        return 0
    print(f"\nNOT REPRODUCED: gate exits {results}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
