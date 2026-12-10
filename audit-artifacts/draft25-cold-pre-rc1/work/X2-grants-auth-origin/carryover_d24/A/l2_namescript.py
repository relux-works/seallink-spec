"""l2 helper: parse Namecoin name prefix scripts (NAME_NEW 0x51, FIRSTUPDATE 0x52, UPDATE 0x53) noting push minimality."""
def parse(h):
    b = bytes.fromhex(h); i = 0
    if not b: return None
    op = b[0]; i = 1
    kind = {0x51: 'NAME_NEW', 0x52: 'NAME_FIRSTUPDATE', 0x53: 'NAME_UPDATE'}.get(op)
    if not kind: return {'kind': 'none'}
    items = []
    nonmin = []
    while i < len(b):
        o = b[i]; i += 1
        if 1 <= o <= 0x4b:
            data = b[i:i+o]; i += o
            items.append(data)
            if o == 1 and (1 <= data[0] <= 16 or data[0] == 0x81): nonmin.append(len(items)-1)
        elif o == 0x4c:
            ln = b[i]; i += 1; data = b[i:i+ln]; i += ln; items.append(data)
            if ln <= 0x4b: nonmin.append(len(items)-1)
        elif o == 0x4d:
            ln = int.from_bytes(b[i:i+2], 'little'); i += 2; data = b[i:i+ln]; i += ln; items.append(data)
            if ln <= 0xff: nonmin.append(len(items)-1)
        elif o == 0x00:
            items.append(b'')
        elif o in (0x6d, 0x75, 0x61):  # 2DROP, DROP, NOP
            items.append(('op', o))
            # stop when drop sequence ends? continue scanning drops
            # trailing spk starts after the drop/nop sequence
            j = i
            while j < len(b) and b[j] in (0x6d, 0x75, 0x61):
                items.append(('op', b[j])); j += 1
            return {'kind': kind, 'items': items, 'nonminimal_push_idx': nonmin, 'trailing_spk': b[j:].hex()}
        else:
            items.append(('op', o))
    return {'kind': kind, 'items': items, 'nonminimal_push_idx': nonmin, 'trailing_spk': ''}
def summary(h):
    p = parse(h)
    if not p or p.get('kind') == 'none': return p
    out = {'kind': p['kind'], 'nonmin': p['nonminimal_push_idx'], 'trailing_spk': p['trailing_spk']}
    data = [x for x in p['items'] if isinstance(x, (bytes, bytearray))]
    try:
        out['name'] = data[0].decode('utf-8')
    except Exception:
        out['name_hex'] = data[0].hex()
    if p['kind'] == 'NAME_FIRSTUPDATE' and len(data) >= 3:
        out['rand'] = data[1].hex(); val = data[2]
    elif p['kind'] == 'NAME_UPDATE' and len(data) >= 2:
        val = data[1]
    else:
        val = b''
    try: out['value'] = val.decode('utf-8')
    except Exception: out['value_hex'] = val.hex()
    out['drops'] = [x[1] for x in p['items'] if isinstance(x, tuple)]
    return out
