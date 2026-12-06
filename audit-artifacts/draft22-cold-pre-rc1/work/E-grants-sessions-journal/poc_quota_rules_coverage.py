"""E-NEW (Task 5, MEDIUM, missing vectors): four SPEC-06 §2.2 quota MUSTs have no discriminating vector in any suite.

  (1) seallink/duration binding "max_duration_sec -> max_wall_sec, failing closed if absent": no grant in any vector carries a
      seallink/duration quota.
  (2) bucket_id grammar for windowed quotas: "blk:" || decimal(anchor_h + floor((tip_height - anchor_h)/N)*N) with
      anchor_h = parent.not_before_height for `row` accounts, and "sec:" || decimal(floor(now/S)*S): 174 blocks:/seconds: quotas
      exist, but every bucket_id that any vector seeds or asserts is "term" (no rollover, no row-anchor, no string pin).
  (3) delegating root invoked directly at depth 1: "caps direct own usage at max(0, root_cap - pool_max)": the only direct
      invocation of a delegating root refuses earlier at R8.5 (GRANT_CHILD_WIDER); the cap formula is never exercised.
  (4) seallink/count -> 0 for agent/session checkpoint/halt ONLY when unit == "starts", else 1: only `checkpoint` with unit
      "starts" is exercised (no `halt`, no checkpoint under another unit).
Scans security-conformance.json (all runners incl. step arrays), refusal-coverage-matrix.json and trace-0{1,3,4}.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, matrix_cases, quote, finish, run, load_json

S6 = 'spec/SPEC-06-grants-and-delegation.md'


def walk(o, fn):
    if isinstance(o, dict):
        fn(o)
        for v in o.values():
            walk(v, fn)
    elif isinstance(o, list):
        for v in o:
            walk(v, fn)


def grants(b):
    g = (b or {}).get('grants') or []
    return list(g.values()) if isinstance(g, dict) else g


def main():
    print('Normative text:')
    quote(S6, '`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent')
    quote(S6, '`bucket_id = "blk:" || decimal(anchor_h + floor((tip_height - anchor_h) / N) * N)`')
    quote(S6, '**`anchor_h = parent.not_before_height`** for `row` accounts')
    quote(S6, 'caps direct `own` usage at `max(0, root_cap - pool_max)`')
    quote(S6, '`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == "starts"`, else `1`')
    docs = [c['inputs'] for c in security_cases().values()] + [m['inputs'] for m in matrix_cases()] + \
        [load_json(f'vectors/{t}') for t in ('trace-01-mail-offline-revoke.json', 'trace-03-delegation-pool-single-use.json', 'trace-04-agent-guardian-intake.json')]
    kinds, windows, buckets = {}, {}, {}
    def q(o):
        if isinstance(o.get('kind'), str) and o['kind'].startswith('seallink/') and 'window' in o and 'unit' in o:
            kinds[o['kind']] = kinds.get(o['kind'], 0) + 1
            w = re.sub(r'\d+', 'N', o['window']); windows[w] = windows.get(w, 0) + 1
        if 'bucket_id' in o:
            b = re.sub(r'\d+', 'N', str(o['bucket_id'])); buckets[b] = buckets.get(b, 0) + 1
    for d in docs:
        walk(d, q)
    print(f'  quota kinds in all vectors: {kinds}')
    print(f'  quota windows: {windows}; bucket_id values seeded/asserted anywhere: {buckets}')
    direct, agsess = [], {}
    for cid, c in security_cases().items():
        i = c['inputs']
        cands = [(i.get('invocation'), i.get('bundle'), (c['expected_verdict'], c['expected_refusal']))]
        cands += [(s.get('invocation'), s.get('bundle') or i.get('bundle'), (s.get('want_verdict'), s.get('want_refusal')))
                  for s in (i.get('steps') or []) if isinstance(s, dict)]
        for inv, b, want in cands:
            if not isinstance(inv, dict) or 'payload' not in inv:
                continue
            p = inv['payload']
            if len(p.get('proof_path') or []) == 1 and any('delegate' in g['payload'] for g in grants(b)):
                direct.append((cid, want))
            if p.get('action') == 'agent/session':
                units = sorted({qq['unit'] for g in grants(b) for cap in g['payload'].get('capabilities', []) if cap.get('action') == 'agent/session'
                                for qq in cap.get('quotas', [])})
                op = (p.get('arguments') or {}).get('op')
                agsess[(op, tuple(units))] = agsess.get((op, tuple(units)), 0) + 1
    print(f'  direct (depth-1) invocations of a delegating root: {direct}')
    print(f'  agent/session invocations by (arguments.op, quota units): {agsess}')
    gaps = []
    if 'seallink/duration' not in kinds:
        gaps.append('(1) no seallink/duration quota')
    if set(buckets) <= {'term'}:
        gaps.append('(2) no blk:/sec: bucket_id seeded or asserted')
    if all(w[1][0] == 'REFUSE' and w[1][1] == 'GRANT_CHILD_WIDER' for w in direct):
        gaps.append(f'(3) {len(direct)} direct delegating-root invocation(s), all refused at R8.5')
    if not any(op == 'halt' for op, _ in agsess) or not any(op == 'checkpoint' and units != ('starts',) for op, units in agsess):
        gaps.append('(4) no agent/session halt, no checkpoint under a non-"starts" unit')
    finish(bool(gaps), '; '.join(gaps))


run(main)
