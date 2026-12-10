"""F-07 PoC: the Tier-2 historical stop-at-h_seg MUST (PROFILE-artifact-v1:71, SPEC-02:153) cannot be expressed by the
closed `tier2_name_history` runner ABI, so no portable vector exercises it; the reference harness nevertheless reads
an undeclared `inputs.at_height`.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

try:
    prof = open('profiles/PROFILE-artifact-v1.md', encoding='utf-8').read().split('\n')
    spec02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().split('\n')
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read().split('\n')
    t71 = 'Historical stop-at-`h_seg` (`D24-FIX-10` / `F-14`):** When resolving historical state at an explicit `at_height < h_seg`' in prof[70]
    t153 = 'both Tier-1 `resolve_name` and Tier-2 `verify_tier2_name_history_page`' in spec02[152]
    r248 = runners[247]
    r248_has = '`at_height`' in r248
    print('PROFILE-artifact-v1:71 Tier-2 historical stop-at-h_seg MUST:', t71)
    print('SPEC-02:153 applies stop-at-h_seg to Tier-2 verify_tier2_name_history_page:', t153)
    print('RUNNERS.md:248 tier2_name_history inputs mention at_height:', r248_has)

    # 1. closed runner-contract ABI rejects inputs.at_height on a tier2 case
    tier2 = [c for c in F.cases() if c['runner'] == 'tier2_name_history']
    with_at = [c['id'] for c in tier2 if 'at_height' in c['inputs']]
    print('tier2_name_history cases:', len(tier2), '| cases carrying at_height:', len(with_at))
    case0 = copy.deepcopy(tier2[0])
    err_plain = F.sv.validate_against_schema('schemas/runner-contract.schema.json#/$defs/SecurityCase', case0, require_jsonschema=True)
    case_at = copy.deepcopy(case0)
    case_at['inputs']['at_height'] = 1
    err_at = F.sv.validate_against_schema('schemas/runner-contract.schema.json#/$defs/SecurityCase', case_at, require_jsonschema=True)
    print('runner-contract SecurityCase validation, published case:', 'OK' if err_plain is None else err_plain)
    print('runner-contract SecurityCase validation, + inputs.at_height:', 'OK' if err_at is None else 'REJECTED (%s)' % str(err_at)[:80])

    # 2. the reference harness forwards the undeclared field to verify_tier2_name_history_page(at_height=...)
    src = open('tools/build_security_suite.py', encoding='utf-8').read()
    i = src.find('runner == "tier2_name_history"')
    harness_reads = 'at_height=inp.get("at_height")' in src[i:i + 3000]
    print('tools/build_security_suite.py tier2 runner forwards inputs.at_height:', harness_reads)
    confirmed = t71 and t153 and not r248_has and not with_at and err_plain is None and err_at is not None and harness_reads
    F.finish(confirmed, 'Tier-2 historical stop-at-h_seg is normative but unexpressible in the closed tier2_name_history '
             'ABI (0/%d vectors); the reference harness accepts an input the ABI forbids' % len(tier2)
             if confirmed else 'ABI covers at_height')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)
