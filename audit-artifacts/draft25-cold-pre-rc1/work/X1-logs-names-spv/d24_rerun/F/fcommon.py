"""Shared helpers for slice-F PoCs (run from repo root with venv python -P -s).
Loads the slice-relevant case extract (cases_F.json.gz, produced by extract_cases.py from
vectors/security-conformance.json) and drives the reference via build_security_suite.execute_security_case."""
import copy, gzip, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get('X1_REPO') or '/home/agent/seallink-spec-d25-cold-1fd89b-x1'  # X1 rerun
sys.path.insert(0, os.path.join(REPO, 'tools'))
os.chdir(REPO)
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import seallink_ref as sl  # noqa: E402

_CASES = None


def cases():
    global _CASES
    if _CASES is None:
        p = os.path.join(HERE, 'cases_F_d25.json.gz')
        if not os.path.exists(p):
            # fall back: parse the full suite once
            _CASES = []  # X1 rerun: 3 shards
            for _sh in ('security-conformance-01-wire-identity-origin.json', 'security-conformance-02-logs-contracts-spv.json', 'security-conformance-03-grants-sessions-modules.json'):
                _CASES.extend(json.load(open(os.path.join(REPO, 'vectors', _sh)))['cases'])
        else:
            _CASES = json.load(gzip.open(p, 'rt'))
    return _CASES


def case(cid):
    for c in cases():
        if c['id'] == cid:
            return copy.deepcopy(c)
    raise KeyError(cid)


def run(c):
    if c.get('module') == 'core' and 'enabled_modules' not in c.get('inputs', {}):  # X1 rerun: as speclint does
        c = {**c, 'inputs': {**c['inputs'], 'enabled_modules': ['core']}}
    try:
        return bss.execute_security_case(c)
    except Exception as e:  # noqa: BLE001
        return ('EXC', f'{type(e).__name__}: {e}')


def expected(c):
    return (c.get('expected_verdict'), c.get('expected_refusal'))


def finish(confirmed, reason):
    print(('RESULT: CONFIRMED' if confirmed else 'RESULT: NOT-CONFIRMED') + ' ' + reason)
    sys.exit(0 if confirmed else 1)
