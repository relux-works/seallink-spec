"""Verified-clean checks for slice F (run from repo root with the venv python, -P -s). Prints one line per check."""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

sl = F.sl
ok_all = True


def chk(name, cond, detail):
    global ok_all
    ok_all &= bool(cond)
    print('%-4s %s :: %s' % ('OK' if cond else 'FAIL', name, detail))


def work_from_header(hhex):
    nb = int.from_bytes(bytes.fromhex(hhex)[72:76], 'little')
    return (1 << 256) // (sl.bits_to_target(nb) + 1)


spec02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().split('\n')
spec04 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().split('\n')
prof = open('profiles/PROFILE-artifact-v1.md', encoding='utf-8').read().split('\n')

# 1. CHANGED row d9-m5: text mandates INCOMPLETE on omitted cancel_block_time when majority is opened
c = F.case('d9-m5-0x10-missing-block-time-locked-out-promotes')
t = 'failing closed **`ORIGIN_STATUS_INCOMPLETE`** if omitted (`D24-FIX-08`)' in spec04[216]
c_lt = copy.deepcopy(c)
for u in c_lt['inputs']['chain']['names']['id/child-leo']['updates']:
    if u['confirmed_height'] == 749510:
        u['block_time'] = 1795219400
chk('CHANGED d9-m5 (vec:613 / ndjson:918)', t and F.run(c) == F.expected(c) == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
    and F.run(c_lt) == ('ADMIT_WARD', None),
    'SPEC-04:217 text present=%s; published=%s; block_time<T control=%s' % (t, F.run(c), F.run(c_lt)))

# 2. chainwork rows: PROFILE:57 headers[1:] accounting
t57 = 'accumulated strictly over **newly connected headers `headers[1:]`**' in prof[56]
for cid in ('d16-b09-tier2-mainnet-height0-insufficient-work-refuse', 'd17-mut-t2-min-chainwork-plus1-refuse'):
    c = F.case(cid)
    hs = c['inputs']['page']['headers']
    ws = [work_from_header(h['header_hex']) for h in hs]
    mcw = c['inputs']['minimum_chainwork']
    chk('chainwork %s' % cid, t57 and sum(ws[1:]) < mcw <= sum(ws) and F.run(c) == F.expected(c),
        'headers=%d work(all)=%d work(headers[1:])=%d minimum=%d -> text(new)=REFUSE, text(draft.23 all-headers)=ADMIT; ref=%s'
        % (len(hs), sum(ws), sum(ws[1:]), mcw, F.run(c)))

# 3. 17th rebind inert (SPEC-04:247 (vi))
c = F.case('d24-fix08-f18-17th-rebind-past-cap16-inert-admit')
ups = c['inputs']['chain']['names']['id/alice-v1']['updates']
n13 = sum(1 for u in ups if (u.get('opreturn_hex') or '').startswith('6a05534c4e4b13'))
n10 = sum(1 for u in ups if (u.get('opreturn_hex') or '').startswith('6a05534c4e4b10'))
t247 = 'allows at most **`16`** cancelled, intercepted, or aborted' in spec04[246]
chk('16-cap row (vec:2848)', t247 and n13 == 17 and n10 == 16 and F.run(c) == F.expected(c),
    '0x13 frames=%d, 0x10 cancels=%d, text=%s, ref=%s' % (n13, n10, t247, F.run(c)))

# 4. Tier-2 header binding & witness-strip guard rows
for cid, frag, line in (('d24-fix10-b05-tier2-forged-block-header-hex-refuse', '**`updates[i].block_header_hex` MUST equal `headers[updates[i].block_height].header_hex`**', 68),
                        ('d24-fix10-f19-tier2-legacy-fu-witness-strip-refuse', '**MUST refuse `TICKET_PROOF_INVALID` if `prev_output.trailing_script_pubkey` is a native SegWit v0', 74)):
    c = F.case(cid)
    chk('Tier-2 %s' % cid, frag in prof[line] and F.run(c) == F.expected(c), 'PROFILE:%d text present; ref=%s' % (line + 1, F.run(c)))

# 5. prior d23 F-01 rows now stated by SPEC-04:62
t62 = 'OR leaving the active bound registration\'s latest confirmed update at `eval_h` non-owner-authored' in spec04[61]
for cid in ('d21-fix28-orig-auto-conflicting-link-origin-refuse', 'd21-fix28-orig-auto-non-owner-last-upd-refuse'):
    c = F.case(cid)
    chk('prior F-01 %s' % cid, t62 and F.run(c) == F.expected(c) == ('REFUSE', 'ORIGIN_BINDING_INVALID'), 'SPEC-04:62=%s ref=%s' % (t62, F.run(c)))

# 6. M-8 rows (prior F-06) discriminate via expect_active_name
m8 = [x for x in F.cases() if x['id'].startswith('d24-fix08-m8-')]
chk('M-8 vectors', len(m8) == 6 and all(x['inputs'].get('expect_active_name') == 'id/alice-v1' and F.run(copy.deepcopy(x)) == F.expected(x) for x in m8),
    '%d rows, all assert expect_active_name=id/alice-v1 and reproduce' % len(m8))

# 7. either_of_2 isolation (M-2) and multisig bound
k = sorted(['02c3324f6c1254468e5a9c11d39cdfd4dc35eb601c6278f2a43b9595c39d548db5', '02e8d9e697236dddf59b7d607dcdf1b75873f9fc014636b023bd4636982f33e80e',
            '03ec96d3cc79aa4e3b9681be0b7a69fd93134f73178489a8d559678d86a9c5c126', '0313f3cb9d9836da4e7aae766efeaf1067f09731de2c6c6889c5fc02a06b229abe'])


def comp(p):
    try:
        return sl.compile_script_policy(p)[0].hex()
    except ValueError as e:
        return str(e)


e2 = comp({'kind': 'branch', 'template': 'either_of_2', 'keys': {'a': {'m': 2, 'pks': k[:2]}, 'b': {'m': 2, 'pks': k[2:]}}})
chk('either_of_2 a=2-of-2 forbidden (SPEC-02:97)', e2 == 'CHAIN_SCRIPT_UNSUPPORTED', e2)

# 8. trace-02/04 assents satisfy the draft.24 window/TTL invariants (SPEC-04:130)
import json  # noqa: E402


def assents(o, acc):
    if isinstance(o, dict):
        p = o.get('payload')
        if isinstance(p, dict) and p.get('type') == 'seallink-assent/1':
            acc.append((p['issued_at'], p['expires_at']))
        for v in o.values():
            assents(v, acc)
    elif isinstance(o, list):
        for v in o:
            assents(v, acc)


acc = []
for f in ('vectors/trace-02-guardian-succession-assent.json', 'vectors/trace-04-agent-guardian-intake.json'):
    assents(json.load(open(f)), acc)
chk('trace-02/04 assent windows', acc and all(e > i and e - i <= 259200 for i, e in acc), '%d assents, 0 inverted, 0 > 72h' % len(acc))
print('RESULT: %s slice-F verified-clean checks' % ('CONFIRMED' if ok_all else 'NOT-CONFIRMED'))
sys.exit(0 if ok_all else 1)
