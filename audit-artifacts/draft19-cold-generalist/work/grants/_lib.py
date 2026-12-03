"""Shared helpers for grants-slice PoCs (not a PoC itself)."""
import copy, json, os, sys

def find_repo(start=None):
    p = os.path.abspath(start or os.path.dirname(__file__))
    while True:
        if os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
            return p
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np

def setup(argv=None):
    argv = sys.argv if argv is None else argv
    repo = None
    if "--repo" in argv:
        repo = argv[argv.index("--repo") + 1]
    repo = repo or find_repo()
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.join(repo, "tools"))
    return repo

_CASES = None
def cases(repo):
    global _CASES
    if _CASES is None:
        with open(os.path.join(repo, "vectors", "security-conformance.json")) as f:
            _CASES = json.load(f)["cases"]
    return _CASES

def case_by_id(repo, cid):
    for c in cases(repo):
        if c["id"] == cid:
            return copy.deepcopy(c)
    raise KeyError(cid)
