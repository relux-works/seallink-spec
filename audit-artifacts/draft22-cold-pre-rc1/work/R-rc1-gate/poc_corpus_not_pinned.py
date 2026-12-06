#!/usr/bin/env python3
"""PoC R-04: verify_rc1_gate never pins the 41-file normative corpus it claims to digest.

_collect_normative_files() (verify_rc1_gate.py:96-163) digests whatever `git ls-files spec/ schemas/ registry/ profiles/
conformance/schemas/ CONFORMANCE.md OPEN-QUESTIONS.md vectors/RUNNERS.md` returns, with no expected-set or count check.
The symlink rejection (:64-73) only runs on paths that were enumerated. On a v1.0.0-rc1-labelled throw-away clone:
  S) `git mv spec spec-real; ln -s spec-real spec; commit`: `git ls-files spec/` returns nothing, so all 8 SPEC files drop out
     of BOTH digests (33-file corpus), and readers still see spec/ through the symlink;
  O) `git rm OPEN-QUESTIONS.md` -> 40-file corpus;
  I) `git rm conformance/schemas/independent-verification.schema.json` -> 40-file corpus, and schema validation is
     silently skipped (:461-463), so a manifest with a schema-forbidden extra property passes.
For each, a manifest is built with the tool's own digest functions and fresh valid attestations, and the REAL gate CLI is run.
Mitigation check: build_bundle._assert_no_repo_symlinks() (publish job) rejects S. Nothing in the gate rejects O or I.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402


def main() -> int:
    work = L.DEFAULT_WORK / "poc" / "corpus"
    if work.exists():
        shutil.rmtree(work)
    clone = L.ensure_clone(work)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    tag = "v1.0.0-rc1"
    base, _ = L.make_tree(work, clone, tag, tag, G)
    K = work / "keys"
    L.gen_keys(K, ["go", "rust"])
    nd = L.canonical_ndjson(work)
    rt = L.stage_runner(work, clone)
    res = {}
    for sid in ("S", "O", "I"):
        d = work / f"tree-{sid}"
        L.run(["git", "clone", "--quiet", "--local", base, d])
        L.git(d, "checkout", "--quiet", "--detach", L.git(base, "rev-parse", "HEAD"))
        if sid == "S":
            L.git(d, "mv", "spec", "spec-real")
            os.symlink("spec-real", d / "spec")
            L.git(d, "add", "spec")
        elif sid == "O":
            L.git(d, "rm", "-q", "OPEN-QUESTIONS.md")
        else:
            L.git(d, "rm", "-q", "conformance/schemas/independent-verification.schema.json")
        L.git(d, "commit", "-qm", f"probe {sid}")
        rels = G._collect_normative_files(d)
        man = L.build_manifest(K, tag, L.digests(G, d, tag), L.CANON_SHA, L.CANON_ROWS)
        if sid == "I":
            man["note"] = "property forbidden by the closed schema"
        rc, out = L.gate_cli(rt, d, tag, nd, manifest=man, imp_signers=L.honest_signers(K))
        extra = ""
        if sid == "S":
            bb = L.load_gate(d / "tools" / "build_bundle.py", "bb_probe")
            try:
                bb._assert_no_repo_symlinks(d)
                extra = "build_bundle symlink guard: accepted"
            except Exception as exc:  # noqa: BLE001
                extra = f"build_bundle symlink guard: {exc}"
            n_spec = sum(1 for r in rels if r.startswith("spec/"))
            extra += f"; spec/ files in corpus: {n_spec}; spec/SPEC-00 readable via symlink: {(d / 'spec' / 'SPEC-00-architecture.md').is_file()}"
        res[sid] = (len(rels), rc, L.last_line(out))
        print(f"{sid}: corpus={len(rels):2d} gate exit={rc} :: {L.last_line(out)[:120]}")
        if extra:
            print(f"   {extra[:220]}")
    ok = all(res[s][1] == 0 for s in ("S", "O", "I")) and res["S"][0] == 33 and res["O"][0] == 40 and res["I"][0] == 40
    if ok:
        print("RESULT: CONFIRMED -- the gate PASSES with a 33-file corpus (committed spec/ dir symlink: SPEC files unpinned) "
              "and with 40-file corpora (OPEN-QUESTIONS.md / 17th schema removed; the latter also skips schema validation)")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- {res}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
