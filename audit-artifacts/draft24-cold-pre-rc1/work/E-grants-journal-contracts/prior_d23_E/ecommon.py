"""Shared helpers for slice-E PoCs (SealLink v1.0.0-draft.23 cold pre-rc1 audit, tag v1.0.0-draft.23 = 945e99c).

CLEAN-ROOM: reads only the normative corpus (spec/, schemas/, registry/, profiles/PROFILE-*-v1.md, vectors/RUNNERS.md,
CONFORMANCE.md, OPEN-QUESTIONS.md, conformance/schemas/) plus the data in vectors/*.json. Never imports or reads tools/*.py.

Run every PoC from the repository root:
    <venv-python> -P -s audit-artifacts/draft23-cold-pre-rc1/work/E-grants-sessions-journal/poc_<slug>.py
Each PoC prints exactly one final line 'RESULT: CONFIRMED ...' or 'RESULT: NOT-CONFIRMED ...' and exits 0 / 1 (2 on error).
"""
import json, os, sys, traceback

ROOT = os.getcwd()
if not os.path.isfile(os.path.join(ROOT, 'vectors', 'RUNNERS.md')):
    print('RESULT: NOT-CONFIRMED (error) run from the repository root'); sys.exit(2)

S6 = 'spec/SPEC-06-grants-and-delegation.md'
S7 = 'spec/SPEC-07-services-and-portability.md'
S3 = 'spec/SPEC-03-identity-and-custody.md'
S1 = 'spec/SPEC-01-wire-and-crypto.md'
R = 'vectors/RUNNERS.md'
CL = 'CHANGELOG.md'   # informative; quoted only for published claims
PIN = ('main', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770')  # RUNNERS §2 default verifier pins

_SEC = None
_MAT = None


def security_cases():
    """Parse vectors/security-conformance.json exactly once per process; returns {id: case} (insertion = file order)."""
    global _SEC
    if _SEC is None:
        with open(os.path.join(ROOT, 'vectors', 'security-conformance.json'), encoding='utf-8') as f:
            doc = json.load(f)
        _SEC = {c['id']: c for c in doc['cases']}
    return _SEC


def matrix_cases():
    global _MAT
    if _MAT is None:
        with open(os.path.join(ROOT, 'vectors', 'refusal-coverage-matrix.json'), encoding='utf-8') as f:
            _MAT = json.load(f)['cases']
    return _MAT


def load_json(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as f:
        return json.load(f)


_LINES = {}


def lines(path):
    if path not in _LINES:
        with open(os.path.join(ROOT, path), encoding='utf-8') as f:
            _LINES[path] = f.read().split('\n')
    return _LINES[path]


def line(path, n):
    return lines(path)[n - 1]


def find(path, needle, nth=1):
    """1-based line number of the nth line in path containing needle (AssertionError if absent)."""
    k = 0
    for i, l in enumerate(lines(path), 1):
        if needle in l:
            k += 1
            if k == nth:
                return i
    raise AssertionError(f'quote not found in {path}: {needle!r}')


def has(path, needle):
    return any(needle in l for l in lines(path))


def quote(path, needle, n=None):
    """Print and assert a verbatim normative quote; returns its line number. If n is given, assert it is on line n."""
    if n is None:
        n = find(path, needle)
    elif needle not in line(path, n):
        raise AssertionError(f'quote not found at {path}:{n}: {needle!r}')
    print(f'  [{path}:{n}] "...{needle}..."')
    return n


def absent(paths, needle):
    """True iff needle occurs in none of the given files."""
    for p in paths:
        with open(os.path.join(ROOT, p), encoding='utf-8') as f:
            if needle in f.read():
                return False
    return True


def corpus_files():
    """The 41-file normative corpus (CONFORMANCE.md §4.1 item 1)."""
    import glob
    fs = sorted(glob.glob('spec/SPEC-0[0-7]-*.md')) + sorted(glob.glob('schemas/*.schema.json')) + \
        sorted(glob.glob('registry/*.json')) + ['profiles/PROFILE-agent-v1.md', 'profiles/PROFILE-artifact-v1.md',
                                                'profiles/PROFILE-mail-v1.md'] + \
        ['conformance/schemas/chainview.schema.json', 'conformance/schemas/independent-verification.schema.json',
         'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'vectors/RUNNERS.md']
    assert len(fs) == 41, len(fs)
    return fs


def steps(c):
    i = c['inputs']
    for k in ('steps', 'pre_restart_steps', 'post_restart_steps'):
        for s in i.get(k) or []:
            if isinstance(s, dict):
                yield s


def finish(confirmed, reason):
    print(('RESULT: CONFIRMED ' if confirmed else 'RESULT: NOT-CONFIRMED ') + reason)
    sys.exit(0 if confirmed else 1)


def run(main):
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED (error) exception during PoC')
        sys.exit(2)
