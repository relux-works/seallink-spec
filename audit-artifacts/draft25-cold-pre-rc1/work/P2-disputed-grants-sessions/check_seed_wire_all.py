#!/usr/bin/env python3
"""Verified-clean check: wire-validate (SPEC-01 §7 incl. Step 7b, under RUNNERS §2.1 module selection) every journal seed entry
of every shard row; list rows whose seeds would fail replay (SPEC-06:216 -> JOURNAL_LOST).
Usage: python -P -s check_seed_wire_all.py [<checkout>]"""
import sys, json, os, re, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
spec = importlib.util.spec_from_file_location('p2poc', os.path.join(HERE, 'poc_core_tag_session_seed.py'))
argv0 = sys.argv; sys.argv = ['x', C]
poc = importlib.util.module_from_spec(spec); spec.loader.exec_module(poc); sys.argv = argv0
sv, sl = poc.sv, poc.sl
n = 0; div = []
for tag, f in poc.FILES:
    lines = {}
    p = os.path.join(C, 'vectors', f)
    for i, ln in enumerate(open(p), 1):
        mm = re.search(r'"id":\s*"([^"]+)"', ln)
        if mm and mm.group(1) not in lines: lines[mm.group(1)] = i
    for c in json.load(open(p))['cases']:
        h, ents = poc.seed_lists(c['inputs'])
        if not ents: continue
        n += 1
        fulls, _ = poc.full_entries(h, ents)
        v = sv.Tier1Verifier(enabled_modules=poc.eff_mods(c))
        bad = [(fe['pos'], fe['kind'], code) for fe in fulls for ok, code in [v.verify_wire_bytes(sl.jcs_encode(fe), max_bytes_override=65536)] if not ok]
        if bad: div.append((f'{tag}:{lines.get(c["id"])}', c['id'], c['runner'], c['module'], (c['expected_verdict'], c['expected_refusal']), bad))
print('rows with journal seed entries:', n, '| rows with a seed entry failing SPEC-01 §7 wire validation under the case modules:', len(div))
for d in div: print(' ', d)
module_only = [d for d in div if all(x[2] == 'ACTION_UNSUPPORTED' for x in d[5])]
print(f'RESULT: CONFIRMED {len(module_only)} rows fail seed wire validation only through the module gate; the rest expect JOURNAL_LOST' if module_only else 'RESULT: NOT-CONFIRMED no module-gated seed failures')
sys.exit(0 if module_only else 1)
