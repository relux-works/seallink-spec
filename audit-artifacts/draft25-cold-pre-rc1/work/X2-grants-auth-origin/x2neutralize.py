"""Neutralization harness: copy <checkout>/tools into a temp root (all other top-level entries symlinked), apply source
patches that disable one draft.25 fix, run a selection of security cases through the patched reference in a fresh
subprocess, and report every case whose (verdict, refusal) differs from its expected_verdict/expected_refusal.

Library use: flips(ck, patches, runners=None, id_filter=None) -> (n_run, [(id, expected, got)], patch_applied_counts)
CLI worker:  python x2neutralize.py --worker <root> <json-selector>   (prints one JSON object)
"""
from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

PY = sys.executable


def make_root(ck: str, patches: list[tuple[str, str, str]]) -> tuple[str, list[int]]:
    root = tempfile.mkdtemp(prefix="x2neut-")
    for e in os.listdir(ck):
        if e == "tools":
            continue
        os.symlink(os.path.join(ck, e), os.path.join(root, e))
    shutil.copytree(os.path.join(ck, "tools"), os.path.join(root, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
    counts = []
    for pt in patches:
        fn, old, new = pt[:3]
        want = pt[3] if len(pt) > 3 else 1
        p = os.path.join(root, "tools", fn)
        src = open(p, encoding="utf-8").read()
        n = src.count(old)
        counts.append(n)
        if n != want:
            raise SystemExit(f"patch anchor count {n} != {want} in {fn}: {old[:80]!r}")
        open(p, "w", encoding="utf-8").write(src.replace(old, new))
    return root, counts


def flips(ck: str, patches, runners=None, id_filter=None, ids=None, timeout=3000):
    root, counts = make_root(ck, patches)
    try:
        sel = json.dumps({"runners": runners, "id_filter": id_filter, "ids": ids})
        out = subprocess.run([PY, "-P", "-s", os.path.abspath(__file__), "--worker", root, sel], capture_output=True, text=True, timeout=timeout)
        if out.returncode != 0:
            raise RuntimeError(out.stderr[-3000:])
        res = json.loads(out.stdout.strip().splitlines()[-1])
        return res["n"], res["flips"], counts
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _worker(root: str, sel: dict):
    sys.path.insert(0, os.path.join(root, "tools"))
    os.chdir(root)
    import build_security_suite as bss  # noqa
    n = 0
    fl = []
    for f in sorted(glob.glob(os.path.join(root, "vectors", "security-conformance-0*.json"))):
        with open(f, "rb") as fh:
            d = json.load(fh)
        for c in d["cases"]:
            if sel.get("ids") is not None and c["id"] not in sel["ids"]:
                continue
            if sel.get("runners") and c["runner"] not in sel["runners"]:
                continue
            if sel.get("id_filter") and not any(s in c["id"] or s in c.get("note", "") for s in sel["id_filter"]):
                continue
            n += 1
            try:
                got = list(bss.execute_security_case(c))
            except Exception as e:  # noqa
                got = ["EXC", f"{type(e).__name__}: {e}"[:160]]
            exp = [c["expected_verdict"], c.get("expected_refusal")]
            if got != exp:
                fl.append([c["id"], exp, got])
    print(json.dumps({"n": n, "flips": fl}))


if __name__ == "__main__" and len(sys.argv) > 3 and sys.argv[1] == "--worker":
    _worker(sys.argv[2], json.loads(sys.argv[3]))


def d24_r85_revert_patch(ck: str):
    """Patch tuple replacing the draft.25 check_whole_parent_budget_r85 with the verbatim draft.24 function
    (`git show v1.0.0-draft.24:tools/seallink_ref.py`), i.e. reverting exactly D25-FIX-08 / H01."""
    def fn(src, name):
        i = src.index(f"def {name}(")
        j = src.index("\ndef ", i + 10)
        return src[i:j]
    d24 = subprocess.run(["git", "-C", ck, "show", "v1.0.0-draft.24:tools/seallink_ref.py"], capture_output=True, text=True, check=True).stdout
    d25 = open(os.path.join(ck, "tools", "seallink_ref.py"), encoding="utf-8").read()
    return ("seallink_ref.py", fn(d25, "check_whole_parent_budget_r85"), fn(d24, "check_whole_parent_budget_r85"))
