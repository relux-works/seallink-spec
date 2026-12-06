#!/usr/bin/env python3
"""Probe: does tools/mutation_audit.py fail closed when conformance/floor.json loses or corrupts ANY required
mutation sub-key (D21-FIX-28 claim: "strict closed conformance/floor.json schema validation", "missing sub-key fails closed")?

For each single-key deletion, type corruption, or unknown-key injection under `mutation_min_sites` / `mutation_min_kill_pct`,
the probe copies the four tool files plus floor.json and the registries into a temp tree. It then runs
`mutation_audit.py --list-sites --target all --mode all` and its `--vectors-only` variant, and expects exit != 0
with a floor.json error message. The baseline (unmodified floor) must exit 0.
Also probes speclint's min_* floor keys by deletion (speclint is too slow to run fully per variant, so this is done by
static inspection of how speclint reads floor.json; reported separately).
Usage: probe_floor_json.py <repo_root>    Prints RESULT line.
draft.23 adaptation (lead, session cc2b6a85): adds the D23-FIX-14 closed TOP-LEVEL variants (unknown top-level key,
each of the 15 required top-level keys deleted, description corruptions), adjusts the site-floor "raise above actual"
variants to the draft.23 counts, and keeps every draft.22 nested variant. Exit 1 (NOT-CONFIRMED) means every variant
failed closed, i.e. the claim holds.
"""
import copy
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
PY = sys.executable
import os
FLOOR = json.loads((ROOT / "conformance/floor.json").read_text(encoding="utf-8"))


def make_tree(floor_doc) -> Path:
    t = Path(tempfile.mkdtemp(prefix="floorprobe-"))
    (t / "tools").mkdir()
    for f in ("mutation_audit.py", "seallink_verifier.py", "seallink_ref.py", "nc_rpc_adapter.py"):
        shutil.copy(ROOT / "tools" / f, t / "tools" / f)
    (t / "conformance").mkdir()
    (t / "conformance/floor.json").write_text(json.dumps(floor_doc, indent=2), encoding="utf-8")
    shutil.copytree(ROOT / "registry", t / "registry")
    return t


def run(floor_doc, vectors_only=False):
    t = make_tree(floor_doc)
    try:
        cmd = [PY, "-I", "tools/mutation_audit.py", "--list-sites", "--target", "all", "--mode", "all"]
        if vectors_only:
            cmd.append("--vectors-only")
        p = subprocess.run(cmd, cwd=t, capture_output=True, text=True, timeout=600)
        tail = (p.stdout + p.stderr).strip().splitlines()
        return p.returncode, (tail[-1] if tail else "")
    finally:
        shutil.rmtree(t, ignore_errors=True)


variants = []


def add(name, fn):
    d = copy.deepcopy(FLOOR)
    fn(d)
    variants.append((name, d))


# single sub-key deletions
for tk, ops in FLOOR["mutation_min_sites"].items():
    add(f"del mutation_min_sites.{tk}", lambda d, tk=tk: d["mutation_min_sites"].pop(tk))
    for op in ops:
        add(f"del mutation_min_sites.{tk}.{op}", lambda d, tk=tk, op=op: d["mutation_min_sites"][tk].pop(op))
for tk in FLOOR["mutation_min_kill_pct"]["full"]:
    add(f"del mutation_min_kill_pct.full.{tk}", lambda d, tk=tk: d["mutation_min_kill_pct"]["full"].pop(tk))
for tk, modes in FLOOR["mutation_min_kill_pct"]["vectors_only"].items():
    add(f"del mutation_min_kill_pct.vectors_only.{tk}", lambda d, tk=tk: d["mutation_min_kill_pct"]["vectors_only"].pop(tk))
    for m in modes:
        add(f"del mutation_min_kill_pct.vectors_only.{tk}.{m}", lambda d, tk=tk, m=m: d["mutation_min_kill_pct"]["vectors_only"][tk].pop(m))
add("del mutation_min_kill_pct.full", lambda d: d["mutation_min_kill_pct"].pop("full"))
add("del mutation_min_kill_pct.vectors_only", lambda d: d["mutation_min_kill_pct"].pop("vectors_only"))
add("del mutation_min_kill_pct", lambda d: d.pop("mutation_min_kill_pct"))
add("del mutation_min_sites", lambda d: d.pop("mutation_min_sites"))
# corruptions / unknown keys
add("mutation_min_sites.verifier.logic = true (bool)", lambda d: d["mutation_min_sites"]["verifier"].__setitem__("logic", True))
add("mutation_min_sites.ref.boundary = -1", lambda d: d["mutation_min_sites"]["ref"].__setitem__("boundary", -1))
add("mutation_min_sites.ref.boundary = 1.5 (float)", lambda d: d["mutation_min_sites"]["ref"].__setitem__("boundary", 1.5))
add("mutation_min_kill_pct.full.verifier = 101", lambda d: d["mutation_min_kill_pct"]["full"].__setitem__("verifier", 101))
add("mutation_min_kill_pct.full.verifier = \"100\" (string)", lambda d: d["mutation_min_kill_pct"]["full"].__setitem__("verifier", "100"))
add("mutation_min_kill_pct.vectors_only.verifier = 82.5 (scalar, not per-mode object)", lambda d: d["mutation_min_kill_pct"]["vectors_only"].__setitem__("verifier", 82.5))
add("unknown mutation_min_sites target 'adaptor'", lambda d: d["mutation_min_sites"].__setitem__("adaptor", {"logic": 1}))
add("unknown op mutation_min_sites.adapter.wrong-code", lambda d: d["mutation_min_sites"]["adapter"].__setitem__("wrong-code", 0))
add("unknown bucket mutation_min_kill_pct.partial", lambda d: d["mutation_min_kill_pct"].__setitem__("partial", {}))
add("unknown vectors_only target adapter", lambda d: d["mutation_min_kill_pct"]["vectors_only"].__setitem__("adapter", {"all": 0, "boundary": 0, "logic": 0, "wrong-code": 0, "refusal-return": 0}))
add("raise min_sites.verifier.logic above actual", lambda d: d["mutation_min_sites"]["verifier"].__setitem__("logic", FLOOR["mutation_min_sites"]["verifier"]["logic"] + 1))
add("raise min_sites.ref.refusal-return above actual", lambda d: d["mutation_min_sites"]["ref"].__setitem__("refusal-return", FLOOR["mutation_min_sites"]["ref"]["refusal-return"] + 1))
add("raise min_sites.adapter.logic above actual", lambda d: d["mutation_min_sites"]["adapter"].__setitem__("logic", FLOOR["mutation_min_sites"]["adapter"]["logic"] + 1))
add("mutation_min_kill_pct.vectors_only.ref.all = -0.1", lambda d: d["mutation_min_kill_pct"]["vectors_only"]["ref"].__setitem__("all", -0.1))
add("mutation_min_kill_pct.vectors_only.verifier.logic = null", lambda d: d["mutation_min_kill_pct"]["vectors_only"]["verifier"].__setitem__("logic", None))
add("unknown vectors_only.verifier mode 'partial'", lambda d: d["mutation_min_kill_pct"]["vectors_only"]["verifier"].__setitem__("partial", 1.0))
add("mutation_min_sites = [] (array)", lambda d: d.__setitem__("mutation_min_sites", []))
add("mutation_min_kill_pct.full = 100 (scalar)", lambda d: d["mutation_min_kill_pct"].__setitem__("full", 100))

# --- draft.23 D23-FIX-14: closed top-level schema ---
add("unknown top-level key 'min_foo'", lambda d: d.__setitem__("min_foo", 1))
add("unknown top-level key 'mutation_min_kill_pct_override'", lambda d: d.__setitem__("mutation_min_kill_pct_override", {"full": {"verifier": 0}}))
add("unknown top-level key '$schema'", lambda d: d.__setitem__("$schema", "x"))
for k in list(FLOOR.keys()):
    add(f"del top-level {k}", lambda d, k=k: d.pop(k))
add("description = ''", lambda d: d.__setitem__("description", ""))
add("description = 5", lambda d: d.__setitem__("description", 5))
add("top-level = {} (empty object)", lambda d: d.clear())

rc0, msg0 = run(FLOOR)
rc0v, msg0v = run(FLOOR, vectors_only=True)
print(f"baseline (unmodified floor.json): full exit={rc0} :: {msg0[:100]} | vectors-only exit={rc0v} :: {msg0v[:100]}")
failures = []
for name, d in variants:
    rc, msg = run(d)
    rcv, msgv = run(d, vectors_only=True)
    closed = rc != 0 and rcv != 0
    # A vectors-only-only key may legitimately not affect the full-mode listing and vice versa; require at least
    # the mode it governs to fail closed, and report both.
    governs_vo = ".vectors_only" in name or "vectors_only target" in name
    # adapter has no portable vectors: --vectors-only --target all legitimately excludes it (mutation_audit.py:1909-1912)
    governs_full_only = ".full" in name or "adapter" in name
    ok = (rcv != 0) if governs_vo else ((rc != 0) if governs_full_only else closed)
    print(f"[{'OK ' if ok else 'BAD'}] {name:78s} full={rc} vo={rcv} :: {(msg if rc else msgv)[:110]}")
    if not ok:
        failures.append(name)
held = rc0 == 0 and rc0v == 0 and not failures
print(f"RESULT: {'NOT-CONFIRMED' if held else 'CONFIRMED'} (fail-open floor.json variants: {failures or 'none'}; {len(variants)} variants probed)")
sys.exit(1 if held else 0)
