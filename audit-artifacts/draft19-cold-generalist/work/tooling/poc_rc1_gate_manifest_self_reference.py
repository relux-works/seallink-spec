#!/usr/bin/env python3
"""PoC (release tooling): the D19-DEC-10C "Go + Rust" RC/Final release gate in `.github/workflows/release.yml`
can never pass, because it requires a file inside the tagged commit to contain that commit's own hash.

Citations
  .github/workflows/release.yml:42-43   TAG_COMMIT = refs/tags/<TAG>^{commit}; `git checkout --detach TAG_COMMIT`
  .github/workflows/release.yml:69-88   for ^vX.Y.Z(-rcN)?$ tags: read `conformance/independent-verification.json`
                                        FROM THE CHECKED-OUT TAG TREE and require doc["commit"] == TAG_COMMIT (line 77)
  CHANGELOG.md:34                       "unified the v1.0.0-rc1 independent Go AND Rust dual-implementation gate in
                                        CONFORMANCE.md/OPEN-QUESTIONS.md/.github/workflows/release.yml"

A git commit id is a hash over (tree, parents, author, committer, message); the tree hashes the manifest blob. So the
manifest would have to contain a hash of (something that contains) itself. Any edit of the `commit` field changes the
blob -> tree -> commit id, so the equality on line 77 is unsatisfiable short of a SHA-1/SHA-256 fixed point.

The PoC extracts the gate's embedded Python verbatim from release.yml and runs it against a scratch git repository
in which the maintainer does everything "right" (passing go + rust entries, exact vector hashes), iterating the only
available strategy (write the current HEAD id into the manifest and re-commit). It also shows that every OTHER field
the gate reads is a self-declared string (no signature, no NDJSON digest, no implementation identity).
Exit 0 + CONFIRMED if the gate rejects every iteration with the tag/commit mismatch error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


def _extract_gate(repo: str) -> tuple[str, int]:
    lines = open(os.path.join(repo, ".github", "workflows", "release.yml"), encoding="utf-8").read().splitlines()
    for i, ln in enumerate(lines):
        if 'python3 - "${TAG}" "${TAG_COMMIT}" <<\'PY\'' in ln:
            body = []
            for j in range(i + 1, len(lines)):
                if lines[j].strip() == "PY":
                    return textwrap.dedent("\n".join(body)) + "\n", i + 1
                body.append(lines[j])
    raise SystemExit("gate heredoc not found in release.yml")


def _git(cwd: str, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "poc", "GIT_AUTHOR_EMAIL": "poc@example.invalid",
           "GIT_COMMITTER_NAME": "poc", "GIT_COMMITTER_EMAIL": "poc@example.invalid",
           "GIT_AUTHOR_DATE": "2026-12-03T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-03T00:00:00Z",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    ap.add_argument("--iterations", type=int, default=8)
    args = ap.parse_args()
    gate_src, gate_line = _extract_gate(args.repo)
    print(f"gate extracted verbatim from .github/workflows/release.yml (heredoc opens at line {gate_line}, {len(gate_src.splitlines())} lines)")
    read_keys = sorted(set(re.findall(r'\.get\("([a-z_0-9]+)"', gate_src)))
    print(f"fields the gate reads from the manifest: {read_keys}")
    evidence_words = [w for w in ("signature", "sig", "ndjson", "sha256(", "pubkey", "allowed_signers", "regtest", "trace") if w in gate_src.lower()]
    print(f"evidence-binding constructs present in the gate (signature / NDJSON digest / regtest trace): "
          f"{[w for w in evidence_words if w != 'sha256('] or 'NONE'}")

    tag = "v1.0.0-rc1"
    all_mismatch = True
    with tempfile.TemporaryDirectory(prefix="sl-rc1-gate-") as td:
        _git(td, "init", "-q", "-b", "main")
        os.makedirs(os.path.join(td, "vectors"))
        os.makedirs(os.path.join(td, "conformance"))
        with open(os.path.join(td, "vectors", "wire-jcs-and-hashes.json"), "w") as fh:
            fh.write('{"suite":"stand-in"}\n')
        _git(td, "add", "-A")
        _git(td, "commit", "-q", "-m", "spec content")
        suites = {n: hashlib.sha256(open(os.path.join(td, "vectors", n), "rb").read()).hexdigest()
                  for n in sorted(os.listdir(os.path.join(td, "vectors"))) if n.endswith(".json")}
        named = _git(td, "rev-parse", "HEAD")  # best a maintainer can do: name the commit that exists *before* the manifest
        seen: set[str] = set()
        for it in range(args.iterations):
            manifest = {"tag": tag, "commit": named,
                        "implementations": [{"language": "go", "status": "pass"}, {"language": "rust", "status": "pass"}],
                        "vector_suite_sha256": suites}
            with open(os.path.join(td, "conformance", "independent-verification.json"), "w") as fh:
                json.dump(manifest, fh, indent=1, sort_keys=True)
            _git(td, "add", "-A")
            _git(td, "commit", "-q", "--allow-empty", "-m", f"add independent-verification manifest (attempt {it})")
            tag_commit = _git(td, "rev-parse", "HEAD")  # == refs/tags/<TAG>^{commit} checked out by the workflow
            proc = subprocess.run([sys.executable, "-", tag, tag_commit], input=gate_src, cwd=td, capture_output=True, text=True)
            verdict = (proc.stdout + proc.stderr).strip().splitlines()[-1] if (proc.stdout + proc.stderr).strip() else ""
            print(f"  attempt {it}: manifest.commit={named[:12]}  tagged commit={tag_commit[:12]}  gate exit={proc.returncode}  -> {verdict[:110]}")
            if proc.returncode == 0 or "tag/commit mismatch" not in verdict:
                all_mismatch = False
            if tag_commit in seen:
                all_mismatch = False
            seen.add(tag_commit)
            named = tag_commit  # chase the fixed point: next manifest names the commit we just produced
    print()
    if all_mismatch:
        print("CONFIRMED: release.yml:77 demands manifest.commit == the commit that contains the manifest (hash self-reference) — "
              "the RC/Final gate rejects every correctly-filled manifest, so `v1.0.0-rc1` cannot be published by this workflow as written")
        return 0
    print("NOT REPRODUCED: the gate accepted a manifest or failed for another reason")
    return 1


if __name__ == "__main__":
    sys.exit(main())
