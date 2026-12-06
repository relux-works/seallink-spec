"""Re-check of draft.21 MEDIUM E3-04 (four draft.21 rules without a discriminating vector) on draft.22.
  (a) migration watermark 4-tuple: source_name is now discriminated (poc_r21_migration_watermark.py); this PoC checks the
      LABEL component: the two D20-DEC-9 label vectors never reach proof (d) (one runs mode="stage", the other lacks the
      fencing statement / holder assent / dest accept and is refused at (a) with the same code).
  (c) framework-assent T_ref fallback (SPEC-05 §2.2): the single D21-FIX-25 vector ADMITs under the fallback rule AND under the
      plain live-unanchored rule, so it does not pin the fallback.
  (d) '#' ban on closed HttpsUri/RelayUri (SPEC-01 §7): the single vector refuses Step-8 WIRE_MEMBER on unrelated unknown members,
      with or without the '#'; no other vector puts '#' into an HttpsUri/RelayUri field.
CONFIRMED = at least one of (a)/(c)/(d) is still undiscriminated.
"""
import copy, glob, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, ROOT
import slschema

S1 = 'spec/SPEC-01-wire-and-crypto.md'; S5 = 'spec/SPEC-05-contracts-and-credentials.md'; S7 = 'spec/SPEC-07-services-and-portability.md'
SLACK, MAXL = 7200, 259200


def main():
    cs = security_cases()
    res = {}
    print('(a) migration watermark label component')
    quote(S7, 'keyed per 4-tuple **`(holder_name, service_type, label, source_name)`**')
    for cid in ('d20-dec9-migration-distinct-label-pos-1-admit', 'd20-dec9-migration-same-label-stale-pos-refuse'):
        i = cs[cid]['inputs']; eb = i.get('export_bundle') or {}
        reaches = i.get('mode', 'activate') == 'activate' and 'fencing_statement' in eb and 'holder_assent' in i and 'dest_accept_stmt' in i
        print(f'  {cid}: mode={i.get("mode", "activate")} fencing_statement={"fencing_statement" in eb} holder_assent={"holder_assent" in i} '
              f'dest_accept_stmt={"dest_accept_stmt" in i} -> reaches proof (d): {reaches}; expected {cs[cid]["expected_verdict"]}/{cs[cid]["expected_refusal"]}')
        res.setdefault('a', []).append(reaches)
    print('(c) framework-assent T_ref fallback')
    quote(S5, "for a framework contract, using `framework_anchor_txid` when `0x07`-anchored, else falling back to the bound child contract's `contract_anchor_txid`")
    quote(S5, 'For live **unanchored** contracts (`anchor_height == None`')
    c = cs['d21-fix25-child-contract-0x07-framework-tref-fallback-admit']
    b = c['inputs']['bundle']; ch = c['inputs']['chain']
    t_ref = ch['txs'][b['contract_anchor_txid']]['block_time']; now = ch['now']
    rows = []
    for a in b['framework_assents']:
        p = a['payload']
        anch = p['issued_at'] <= t_ref + SLACK and t_ref < p['expires_at'] and p['expires_at'] - p['issued_at'] <= MAXL and t_ref - p['issued_at'] <= MAXL
        live = p['issued_at'] <= now < p['expires_at'] and p['expires_at'] - p['issued_at'] <= MAXL and now - p['issued_at'] <= MAXL
        rows.append((p['party_id'], anch, live))
    print(f'  T_ref(child 0x07 block_time)={t_ref} decision_now={now} framework_anchor_txid present={"framework_anchor_txid" in b}')
    print('  (party_id, passes with fallback T_ref, passes as live-unanchored):', rows, '-> vector', c['expected_verdict'])
    res['c'] = not all(x[1] and x[2] for x in rows)
    print("(d) '#' ban on HttpsUri/RelayUri")
    quote(S1, '`#` fragments (alongside userinfo `@`, whitespace, control characters, and `\\`) on closed `HttpsUri` and `RelayUri` fields are rejected at **Step 8 (`WIRE_MEMBER`)**')
    f = cs['d21-fix31-wire-uri-fragment-wire-member']
    obj = f['inputs']['object']
    typ = obj.get('type') or obj.get('payload', {}).get('type')
    e1 = slschema.errors(typ, obj)
    o2 = copy.deepcopy(obj)
    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items()}
        if isinstance(o, list):
            return [strip(v) for v in o]
        if isinstance(o, str) and re.match(r'^(https|wss)://', o) and '#' in o:
            return o.split('#')[0]
        return o
    o2 = strip(o2)
    e2 = slschema.errors(typ, o2)
    print(f'  d21-fix31-wire-uri-fragment-wire-member ({typ}) schema errors WITH "#": {e1}')
    print(f'  same object with the fragment removed                     : {e2}')
    hits = []
    for fp in sorted(glob.glob(os.path.join(ROOT, 'vectors', '*.json'))):
        with open(fp, encoding='utf-8') as fh:
            t = fh.read()
        hits += [(os.path.basename(fp), m.group(0)[:70]) for m in re.finditer(r'"(?:https|wss)://[^"]*#[^"]*"', t)]
    print('  https/wss strings containing "#" across vectors/*.json:', hits)
    res['d'] = not (e1 and e2 and len(hits) <= 1)
    undiscriminated = [k for k, v in (('a', not any(res['a'])), ('c', not res['c']), ('d', not res['d'])) if v]
    finish(bool(undiscriminated), f'still undiscriminated on draft.22: {undiscriminated} (a = migration watermark label component, c = framework T_ref fallback, d = HttpsUri/RelayUri "#" ban)')


run(main)
