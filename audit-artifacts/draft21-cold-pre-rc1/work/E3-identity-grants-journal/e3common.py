"""Shared helpers for E3 PoCs (clean-room: reads only spec/, schemas/, registry/, vectors/, RUNNERS.md).
Run every PoC from the repository root:  <venv-python> audit-artifacts/draft21-cold-pre-rc1/work/E3-identity-grants-journal/poc_*.py
"""
import json, os, sys, traceback

ROOT = os.getcwd()
if not os.path.isfile(os.path.join(ROOT, 'vectors', 'RUNNERS.md')):
    print('RESULT: NOT-CONFIRMED (error) run from the repository root'); sys.exit(2)

_SEC = None


def security_cases():
    """Parse vectors/security-conformance.json exactly once per process."""
    global _SEC
    if _SEC is None:
        doc = json.load(open(os.path.join(ROOT, 'vectors', 'security-conformance.json'), encoding='utf-8'))
        _SEC = {c['id']: c for c in doc['cases']}
    return _SEC


def matrix_cases():
    doc = json.load(open(os.path.join(ROOT, 'vectors', 'refusal-coverage-matrix.json'), encoding='utf-8'))
    return doc['cases']


def line(path, n):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        for i, l in enumerate(f, 1):
            if i == n:
                return l
    raise ValueError(f'{path}:{n} missing')


def quote(path, n, needle):
    """Print and assert a verbatim normative quote at path:line."""
    l = line(path, n)
    if needle not in l:
        raise AssertionError(f'quote not found at {path}:{n}: {needle!r}')
    print(f'  [{path}:{n}] "...{needle}..."')
    return True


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
