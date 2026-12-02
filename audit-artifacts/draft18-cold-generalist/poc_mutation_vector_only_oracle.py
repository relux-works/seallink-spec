#!/usr/bin/env python3
"""PoC: how much of the claimed "100.0% (3499/3499) strict-semantic mutation kill" is due to the
exported conformance VECTORS versus the reference files' own in-file `self_test()` unit tests?

`tools/mutation_audit.py::_run_forked_oracle` (verifier target) calls `sv.self_test()` FIRST, and
(ref target) calls `sl.self_test()` FIRST; any AssertionError raised there is classified
`semantic_fail` (= killed under --strict-semantic).  `self_test()` lives inside the very files being
mutated (tools/seallink_ref.py:4610-6532, tools/seallink_verifier.py:14151-17070) and is NOT part of
`vectors/` -- the only artifact an independent Rust/Go/TS implementation receives (CONFORMANCE.md §4,
vectors/RUNNERS.md line 8).

This PoC re-runs the unmodified mutation_audit.py machinery but installs an import hook (inherited by
the forked oracle children) that replaces `self_test` of `seallink_ref` / `seallink_verifier` with a
no-op, so a mutant is killed ONLY if a vector in `vectors/*.json` (or the verifier-exercising
constraint fixtures) detects it.  Every surviving mutant is a behaviour that the published conformance
suite does not pin down for clean-room implementations.

Usage:
    python3 poc_mutation_vector_only_oracle.py --repo <clean checkout of 4522c4b> \
        --target verifier --mode logic [--workers 12] [--json-out out.json]

The repo argument should be a clean `git worktree` (mutation_audit copies the whole repo per worker).
"""
from __future__ import annotations

import argparse
import importlib.abc
import importlib.util
import sys
from pathlib import Path

PATCH_MODULES = {"seallink_ref", "seallink_verifier"}


class _NoSelfTestLoader(importlib.abc.Loader):
    def __init__(self, inner: importlib.abc.Loader) -> None:
        self._inner = inner

    def create_module(self, spec):  # type: ignore[override]
        return self._inner.create_module(spec)

    def exec_module(self, module) -> None:  # type: ignore[override]
        self._inner.exec_module(module)
        if hasattr(module, "self_test"):
            module.self_test = lambda: None  # neutralise in-file unit tests; vectors remain the only oracle


class _NoSelfTestFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):  # type: ignore[override]
        if fullname not in PATCH_MODULES:
            return None
        for finder in sys.meta_path:
            if finder is self:
                continue
            spec = getattr(finder, "find_spec", lambda *a, **k: None)(fullname, path, target)
            if spec is not None and spec.loader is not None:
                spec.loader = _NoSelfTestLoader(spec.loader)
                return spec
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="clean checkout of the audited commit")
    ap.add_argument("--target", default="verifier", choices=["verifier", "ref"])
    ap.add_argument("--mode", default="logic", choices=["refusal-return", "wrong-code", "boundary", "logic", "all"])
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--json-out", default=None)
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    sys.path.insert(0, str(repo / "tools"))
    sys.meta_path.insert(0, _NoSelfTestFinder())
    spec = importlib.util.spec_from_file_location("mutation_audit", repo / "tools" / "mutation_audit.py")
    assert spec and spec.loader
    ma = importlib.util.module_from_spec(spec)
    sys.modules["mutation_audit"] = ma  # required so ProcessPoolExecutor can pickle _worker_run by name
    spec.loader.exec_module(ma)
    # The baseline must still be green (it runs speclint in a subprocess, unaffected by the hook).
    argv = ["mutation_audit.py", "--target", a.target, "--mode", a.mode, "--strict-semantic",
            "--min-kill-pct", "100", "--workers", str(a.workers)]
    if a.json_out:
        argv += ["--json-out", a.json_out]
    sys.argv = argv
    rc = ma.main()
    print(f"[poc] vector-only oracle run finished with mutation_audit exit code {rc} "
          f"(non-zero => survivors exist that only the in-file self_test() kills)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
