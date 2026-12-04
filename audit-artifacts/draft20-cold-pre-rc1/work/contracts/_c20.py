"""Shared helpers for the `contracts` slice PoCs (cold pre-rc1 review of SealLink v1.0.0-draft.20).

Read-only with respect to the repo: mutants are built in a private temp copy of tools/ and run with
SEALLINK_ROOT pointing at the (unmodified) repo, so vectors/, schemas/, registry/ are the tag's own files.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def repo_root() -> str:
    if "--repo" in sys.argv:
        return os.path.abspath(sys.argv[sys.argv.index("--repo") + 1])
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np_ = os.path.dirname(p)
        if np_ == p:
            raise SystemExit("repo root not found (use --repo PATH)")
        p = np_
    return p


REPO = repo_root()


def import_tools(tools_dir: str | None = None):
    """Import seallink_ref / seallink_verifier / build_refusal_matrix / build_security_suite from tools_dir (default: repo)."""
    td = tools_dir or os.path.join(REPO, "tools")
    os.environ.setdefault("SEALLINK_ROOT", REPO)
    if td not in sys.path:
        sys.path.insert(0, td)
    import seallink_ref as sl  # noqa: E402
    import seallink_verifier as sv  # noqa: E402
    import build_refusal_matrix as rm  # noqa: E402
    import build_security_suite as bss  # noqa: E402
    return sl, sv, rm, bss


def line_of(relpath: str, needle: str) -> tuple[int, str]:
    """Return (1-based line, line text) of the first line containing needle; (0, '') if absent."""
    with open(os.path.join(REPO, relpath), encoding="utf-8") as fh:
        for i, ln in enumerate(fh, 1):
            if needle in ln:
                return i, ln.rstrip("\n")
    return 0, ""


def quote(relpath: str, needle: str, width: int = 160) -> str:
    n, ln = line_of(relpath, needle)
    if not n:
        return f"{relpath}: <NOT FOUND: {needle!r}>"
    k = ln.find(needle)
    s = max(0, k - width // 3)
    return f"{relpath}:{n}: ...{ln[s:s + width + len(needle)]}..."


def make_mutant(patches: list[tuple[str, str, str]], tag: str) -> str:
    """Copy REPO/tools into a temp dir and apply (file, old, new) textual patches (each anchor must match exactly once)."""
    # Temp location: $C20_TMPDIR if set, else the system temp dir. tools/*.py resolve registry/ etc. relative to
    # Path(__file__).parent.parent, so every other top-level entry of the repo is symlinked next to the copied tools/.
    base = tempfile.mkdtemp(prefix=f"c20-{tag}-", dir=os.environ.get("C20_TMPDIR") or None)
    td = os.path.join(base, "tools")
    shutil.copytree(os.path.join(REPO, "tools"), td, ignore=shutil.ignore_patterns("__pycache__"))
    for entry in os.listdir(REPO):
        if entry in ("tools", ".git", "audit-artifacts"):
            continue
        os.symlink(os.path.join(REPO, entry), os.path.join(base, entry))
    for fn, old, new in patches:
        p = os.path.join(td, fn)
        with open(p, encoding="utf-8") as fh:
            s = fh.read()
        cnt = s.count(old)
        if cnt != 1:
            raise SystemExit(f"patch anchor for {tag} matched {cnt} times in {fn}: {old[:90]!r}")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(s.replace(old, new))
    return td


def child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["SEALLINK_ROOT"] = REPO
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def start_speclint(tools_dir: str) -> subprocess.Popen:
    """Start `speclint.py --vectors-only --require-jsonschema` from tools_dir against the repo's vectors (all 9 suites)."""
    return subprocess.Popen(
        ["nice", "-n", "10", sys.executable, "-B", os.path.join(tools_dir, "speclint.py"), "--vectors-only", "--require-jsonschema"],
        env=child_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def finish_speclint(p: subprocess.Popen) -> tuple[bool, str]:
    out, _ = p.communicate()
    tail = "\n".join(out.strip().splitlines()[-3:])
    ok = p.returncode == 0 and "PASS: 0 errors" in out
    return ok, tail


_SEC_CACHE: list | None = None


def security_cases() -> list:
    global _SEC_CACHE
    if _SEC_CACHE is None:
        with open(os.path.join(REPO, "vectors", "security-conformance.json"), encoding="utf-8") as fh:
            _SEC_CACHE = json.load(fh)["cases"]
    return _SEC_CACHE


def run_cases_in(tools_dir: str, cases: list[dict]) -> list[tuple[str, str | None]]:
    """Run security cases through build_security_suite.execute_security_case of tools_dir in a fresh interpreter."""
    code = (
        "import sys, json; sys.dont_write_bytecode=True; sys.path.insert(0, sys.argv[1]);"
        "import build_security_suite as b; cs=json.load(sys.stdin);"
        "print(json.dumps([list(b.execute_security_case(c)) for c in cs]))"
    )
    r = subprocess.run([sys.executable, "-B", "-c", code, tools_dir], input=json.dumps(cases), env=child_env(),
                       capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise SystemExit(f"case runner failed in {tools_dir}:\n{r.stderr[-2000:]}")
    return [tuple(x) for x in json.loads(r.stdout.strip().splitlines()[-1])]
