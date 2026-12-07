#!/usr/bin/env python3
"""poc_l2_d24_vectors_not_discriminating.py  (slice A / fork L2, clean-room; vectors + normative text only)

Claim: four draft.24 "closure" vectors in the names/origin/Gatekeeper area do not exercise the rule they cite,
so the rule they were added for (prior M-8, F-14, M-21/F-11, M-23) still has no discriminating vector:
 (a) d24-fix08-m8-b-0x0c-target-nonminimal-push-admit: the 0x0c target FIRSTUPDATE has a non-minimal push AND a
     value `{}` without `link.origin` (the m8-a defect) -> aborted_rec_invalid follows from SPEC-04:209 alone;
     no other corpus vector has a 0x0c target whose only defect is a non-minimal push.
 (b) d24-fix10-f14-at-height-before-hseg-survives-spam-admit: entries with confirmed_height <= at_height are 2
     <= max_history_steps 5, so the draft.23 non-retroactive count (SPEC-02:38, unchanged) already ADMITs; the new
     "Historical stop-at-h_seg" MUST (SPEC-02:153) is never needed.
 (c) d24-fix07-f11-two-custody-breaks-earliest-hseg-admit: log_root_height 749000 is below both breaks, so the
     "earliest break" reading (CHANGELOG D24-FIX-10, vector note) and the normative streaming per-segment
     current_h_seg (SPEC-02:153, PROFILE-artifact:68) give the same ADMIT; the two rules are never discriminated
     (and the CHANGELOG/note describe the reading the text does not adopt).
 (d) d24-fix11-m23-gatekeeper-custody-broken-issuer-refuse: the issuer's only defect is a same-policy
     non-SIGHASH_ALL update, which per SPEC-02:150/:153 suspends writer_verified but does NOT break custody; the
     row is reached via NAME_WRITER_UNVERIFIED -> ARTIFACT_POLICY_DENIED. No artifact_ticket vector has a trusted
     issuer/notary with a genuine custody break (non-SIGHASH_ALL ownership transfer).
Run from repo root with the venv python (-P -s).  Exit 0 = confirmed, 1 = not, 2 = error.
"""
import json, subprocess, sys


def pushes(b, start):
    i, items, ops = start, [], []
    while i < len(b):
        op = b[i]; i += 1
        if 1 <= op <= 0x4b: ln = op; nonmin = (ln == 1 and (1 <= b[i] <= 16 or b[i] == 0x81))
        elif op == 0x4c: ln = b[i]; i += 1; nonmin = ln <= 0x4b
        elif op == 0x4d: ln = int.from_bytes(b[i:i + 2], 'little'); i += 2; nonmin = ln <= 0xff
        elif op == 0x00: items.append((b'', False)); continue
        else: ops.append(op); break
        items.append((b[i:i + ln], nonmin)); i += ln
    return items


def fu_value(script_hex):
    b = bytes.fromhex(script_hex)
    items = pushes(b, 1)
    idx = 2 if b[0] == 0x52 else 1
    return items[idx][0].decode('utf-8', 'replace'), any(nm for _, nm in items[:idx + 1])


def slnk(h):
    if not h: return None
    b = bytes.fromhex(h)
    if b[0] != 0x6a: return None
    it = pushes(b, 1)
    if not it or it[0][0][:4] != b'SLNK': return None
    return it[0][0][4], (it[1][0] if len(it) > 1 else b'')


def main():
    sec = json.load(open('vectors/security-conformance.json'))
    cases = sec['cases']; by = {c['id']: c for c in cases}
    ok = {}
    # (a) m8-b
    c = by['d24-fix08-m8-b-0x0c-target-nonminimal-push-admit']; ch = c['inputs']['chain']
    origin_id_ok = None
    tgt = None
    for t in ch['txs'].values():
        for o in t.get('outputs', {}).values():
            f = slnk(o.get('script_pubkey_hex', ''))
            if f and f[0] == 0x0c and t.get('confirmed_height', 0) > 749100:
                tgt = f[1][33:65].hex()
    u = next(u for v in ch['names'].values() for u in v['updates'] if u['txid'] == tgt)
    val, nonmin = fu_value(u['output_script_hex'])
    print(f"[a] m8-b target {tgt[:12]}..: non-minimal push={nonmin}; value={val!r} (link.origin present: {'origin' in val})")
    iso = []
    for x in cases:
        if x['runner'] != 'origin_status': continue
        xch = x['inputs'].get('chain') or {}
        for t in (xch.get('txs') or {}).values():
            for o in (t.get('outputs') or {}).values():
                f = slnk(o.get('script_pubkey_hex', ''))
                if f and f[0] == 0x0c and len(f[1]) == 70:
                    tt = f[1][33:65].hex()
                    for v in (xch.get('names') or {}).values():
                        for uu in v.get('updates') or []:
                            if uu['txid'] == tt and uu['op'] == 'NAME_FIRSTUPDATE':
                                vv, nm = fu_value(uu['output_script_hex'])
                                if nm and '"origin"' in vv: iso.append(x['id'])
    print(f"    corpus 0x0c targets whose only push defect is non-minimality (value carries link.origin): {sorted(set(iso))}")
    ok['a'] = nonmin and 'origin' not in val and not iso
    # (b) f14 at_height
    c = by['d24-fix10-f14-at-height-before-hseg-survives-spam-admit']; inp = c['inputs']
    ups = inp['chain']['names'][inp['name']]['updates']
    upto = [u for u in ups if u['confirmed_height'] <= inp['at_height']]
    breaks = [u['confirmed_height'] for p, u in zip(ups, ups[1:]) if (u.get('prev_input') or {}).get('sighash_bytes') != [1] and u['owner_policy'] != p['owner_policy']]
    d23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-02-ledger-and-names.md'], capture_output=True, text=True, check=True).stdout
    nonretro_d23 = 'counted **non-retroactively** over strictly confirmed entries of the target registration with `confirmed_height <= at_height`' in d23
    stop_d23 = 'stop-at-`h_seg`' in d23
    print(f"[b] 3155: at_height={inp['at_height']} max_history_steps={inp['max_history_steps']} entries<=at_height={len(upto)} total={len(ups)} "
          f"custody breaks at {breaks}; draft.23 non-retroactive count clause present={nonretro_d23}; draft.23 stop-at-h_seg rule present={stop_d23}")
    ok['b'] = len(upto) <= inp['max_history_steps'] < len(ups) and nonretro_d23 and not stop_d23 and c['expected_verdict'] == 'ADMIT'
    # (c) two custody breaks
    c = by['d24-fix07-f11-two-custody-breaks-earliest-hseg-admit']; ch = c['inputs']['chain']
    iss = c['inputs']['checkpoint']['payload']['issuer']['name']
    ups = ch['names'][iss]['updates']
    breaks = [u['confirmed_height'] for p, u in zip(ups, ups[1:]) if (u.get('prev_input') or {}).get('sighash_bytes') != [1] and u['owner_policy'] != p['owner_policy']]
    ob = [(u['confirmed_height'], int.from_bytes(slnk(u['opreturn_hex'])[1][33:41], 'little')) for u in ups if slnk(u.get('opreturn_hex')) and slnk(u['opreturn_hex'])[0] == 0x0b]
    h0b = ob[0][0]
    earliest = breaks[0]; streaming = max(b for b in breaks if b <= h0b)
    roots = sorted(t['confirmed_height'] for t in ch['txs'].values() for o in t.get('outputs', {}).values()
                   if (slnk(o.get('script_pubkey_hex', '')) or (None,))[0] == 0x14)
    lrh = roots[0]
    cl = open('CHANGELOG.md', encoding='utf-8').read()
    s02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read()
    print(f"[c] 3147: breaks={breaks} 0x0b(update,h_c)={ob} log_root_height={lrh}: earliest-reading h_seg={earliest} -> frozen={lrh >= earliest}; "
          f"streaming h_seg={streaming} -> frozen={lrh >= streaming}; CHANGELOG 'locked `h_seg` to the earliest custody break'="
          f"{'locked `h_seg` to the earliest custody break' in cl}; SPEC-02 streaming 'update `current_h_seg = u_i.confirmed_height`'="
          f"{'update `current_h_seg = u_i.confirmed_height`' in s02}")
    ok['c'] = (lrh >= earliest) == (lrh >= streaming) and earliest != streaming
    # (d) Gatekeeper custody vs writer suspension
    c = by['d24-fix11-m23-gatekeeper-custody-broken-issuer-refuse']; ch = c['inputs']['chain']
    pin = c['inputs']['policy']['trusted_release_issuers'][0]['issuer_pin']['name']
    ups = ch['names'][pin]['updates']
    tr = [(u['confirmed_height'], (u.get('prev_input') or {}).get('sighash_bytes'), u['owner_policy'] == p['owner_policy']) for p, u in zip(ups, ups[1:])]
    print(f"[d] 3172 issuer {pin} updates (height, sighash, same owner_policy): {tr} -> custody break per SPEC-02:153: "
          f"{any(s != [1] and not same for _, s, same in tr)}; writer suspension per SPEC-02:150: {any(s != [1] and same for _, s, same in tr)}")
    genuine = []
    for x in cases:
        if x['runner'] != 'artifact_ticket': continue
        pol = x['inputs'].get('policy') if isinstance(x['inputs'].get('policy'), dict) else {}
        pins = {e.get('issuer_pin', {}).get('name') for e in pol.get('trusted_release_issuers') or [] if isinstance(e, dict)} | \
               {e.get('notary_pin', {}).get('name') for e in pol.get('trusted_notaries') or [] if isinstance(e, dict)}
        for n in pins:
            uu = ((x['inputs'].get('chain') or {}).get('names') or {}).get(n, {}).get('updates') or []
            if any((u.get('prev_input') or {}).get('sighash_bytes') not in ([1], None) and u.get('owner_policy') != p.get('owner_policy') for p, u in zip(uu, uu[1:])):
                genuine.append((x['id'], n))
    print(f"    artifact_ticket vectors with a trusted issuer/notary carrying a genuine non-SIGHASH_ALL ownership transfer: {genuine}")
    ok['d'] = not any(s != [1] and not same for _, s, same in tr) and any(s != [1] and same for _, s, same in tr) and not genuine
    if all(ok.values()):
        print('RESULT: CONFIRMED - (a) m8-b, (b) 3155, (c) 3147 and (d) 3172 each pass/refuse without exercising the rule they cite '
              '(non-minimal 0x0c target push, stop-at-h_seg, multi-break h_seg, Gatekeeper custody_broken)')
        return 0
    print('RESULT: NOT-CONFIRMED - ' + json.dumps(ok))
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f'RESULT: NOT-CONFIRMED - error {type(e).__name__}: {e}')
        sys.exit(2)
