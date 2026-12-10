"""Clean-room helpers for slice A / fork L1 (written from SPEC-01/02/05 text only)."""
import json, hashlib, struct

def sha(b): return hashlib.sha256(b).digest()
def shah(b): return hashlib.sha256(b).hexdigest()
def htag(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()
def jcs(o):
    # Restricted JCS for SealLink objects (integers/strings/bools/null only; ASCII keys)
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
def object_id(payload): return shah(jcs(payload))
def content_addr(env): return shah(jcs(env))
def signing_digest(payload): return htag(payload['type'], jcs(payload))

# ---- SPEC-05 §6 checkpoint tree (RFC 9162 with SealLink tags)
def ckpt_leaf(i, sid_hex): return htag('seallink-log-ckpt-leaf/1', i.to_bytes(8, 'big') + bytes.fromhex(sid_hex))
def node(l, r): return htag('seallink-log-ckpt-node/1', l + r)
EMPTY = htag('seallink-log-ckpt-empty/1', b'')
def mth(leaves):
    n = len(leaves)
    if n == 0: return EMPTY
    if n == 1: return leaves[0]
    k = 1
    while k * 2 < n: k *= 2
    return node(mth(leaves[:k]), mth(leaves[k:]))
def verify_inclusion(leaf, index, size, hashes, root):
    # RFC 9162 §2.1.3.2
    if index >= size: return False
    fn, sn, r = index, size - 1, leaf
    for p in hashes:
        if sn == 0: return False
        if (fn & 1) or fn == sn:
            r = node(p, r)
            if not (fn & 1):
                while True:
                    fn >>= 1; sn >>= 1
                    if (fn & 1) or fn == 0: break
        else:
            r = node(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root
def verify_consistency(m, n, proof, first_root, second_root):
    # SPEC-05 §6 (i)-(v)
    if m == 0 or m > n: return False
    if len(proof) > 64: return False
    if m == n: return proof == [] and first_root == second_root
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1; sn >>= 1
    pr = list(proof)
    if (m & (m - 1)) == 0:
        pr = [first_root] + pr
    if not pr: return False
    fr = sr = pr[0]
    for c in pr[1:]:
        if sn == 0: return False
        if (fn & 1) or fn == sn:
            fr = node(c, fr); sr = node(c, sr)
            if not (fn & 1):
                while True:
                    fn >>= 1; sn >>= 1
                    if (fn & 1) or fn == 0: break
        else:
            sr = node(sr, c)
        fn >>= 1; sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root

def checkpoint_state_id(payload):
    p = {k: v for k, v in payload.items() if k != 'prev_log_outpoint'}
    return shah(jcs(p))
def compute_log_id(network, genesis, role, issuer_name, issuer_registration, genesis_seal_outpoint, predecessor_log_id=None, predecessor_terminal_denials_root=None):
    o = {'genesis': genesis, 'genesis_seal_outpoint': {'txid': genesis_seal_outpoint['txid'], 'vout': genesis_seal_outpoint['vout']},
         'issuer_name': issuer_name, 'issuer_registration': {'txid': issuer_registration['txid'], 'vout': issuer_registration['vout']},
         'network': network, 'role': role}
    if predecessor_log_id is not None:
        o['predecessor_log_id'] = predecessor_log_id
        o['predecessor_terminal_denials_root'] = predecessor_terminal_denials_root
    return htag('seallink-log-id/1', jcs(o)).hex()
def log_id_of(cp_payload):
    p = cp_payload
    return compute_log_id(p['network'], p['genesis'], p['role'], p['issuer']['name'], p['issuer']['registration'], p['genesis_seal_outpoint'],
                          p.get('predecessor_log_id'), p.get('predecessor_terminal_denials_root') if p.get('predecessor_log_id') else None)

# ---- SPEC-02 §5.2 SLNK frames
def decode_slnk(spk_hex):
    b = bytes.fromhex(spk_hex)
    if len(b) < 9 or b[0] != 0x6a or b[1] != 0x05 or b[2:6] != b'SLNK': return None
    action = b[6]; n = b[7]; pl = b[8:]
    if n != len(pl): return {'action': action, 'malformed': True}
    out = {'action': action, 'version': pl[0]}
    if action == 0x0b:
        out.update(typed_digest=pl[1:33].hex(), h_c=struct.unpack('<Q', pl[33:41])[0], loc_type=pl[41])
    elif action == 0x0c:
        out.update(binding_id=pl[1:33].hex(), target_reg_txid=pl[33:65].hex(), target_reg_vout=struct.unpack('<I', pl[65:69])[0], loc_type=pl[69])
    elif action == 0x13:
        out.update(cand_id=pl[1:33].hex(), b2_reg_txid=pl[33:65].hex(), b2_reg_vout=struct.unpack('<I', pl[65:69])[0], delay_blocks=struct.unpack('<I', pl[69:73])[0], loc_type=pl[73])
    else:
        out.update(commitment=pl[1:33].hex(), loc_type=pl[33], pointer=pl[34:].hex() or None)
    return out
def tx_slnk(tx):
    res = []
    for o in (tx.get('opreturns') or []):
        h = o.get('script_pubkey_hex') or o.get('hex') if isinstance(o, dict) else o
        if isinstance(h, str):
            d = decode_slnk(h)
            if d: res.append(d)
    if not res:
        for v, o in (tx.get('outputs') or {}).items():
            d = decode_slnk(o.get('script_pubkey_hex', ''))
            if d: d['vout'] = v; res.append(d)
    return res

# ---- BIP-340
P = 2**256 - 2**32 - 977; N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and p1[1] != p2[1]: return None
    if p1 == p2: lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P) % P
    else: lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)
def _mul(p, n):
    r = None
    while n:
        if n & 1: r = _add(r, p)
        p = _add(p, p); n >>= 1
    return r
def lift_x(x):
    if x >= P: return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if pow(y, 2, P) != y2: return None
    return (x, y if y % 2 == 0 else P - y)
def bip340_verify(pk_hex, msg32, sig_hex):
    pk = bytes.fromhex(pk_hex); sig = bytes.fromhex(sig_hex)
    if len(pk) != 32 or len(sig) != 64: return False
    Pt = lift_x(int.from_bytes(pk, 'big'))
    if Pt is None: return False
    r = int.from_bytes(sig[:32], 'big'); s = int.from_bytes(sig[32:], 'big')
    if r >= P or s >= N: return False
    e = int.from_bytes(htag('BIP0340/challenge', sig[:32] + pk + msg32), 'big') % N
    R = _add(_mul(G, s), _mul(Pt, N - e))
    if R is None or R[1] % 2 != 0 or R[0] != r: return False
    return True
def verify_sigset(env):
    """Verify an envelope's BIP-340 SignatureSet against its own policy: returns (ok_count, m, all_entries_valid)."""
    pol = env['signatures']['policy']; d = signing_digest(env['payload'])
    ok = 0; allv = True
    for s in env['signatures']['sigs']:
        v = bip340_verify(s['pk'], d, s['sig']); ok += v; allv &= v
    return ok, pol.get('m'), allv

# ---- SPEC-05 §4.1 0x0b CredentialBreak reconstruction
def break_digest(genesis, issuer_name, issuer_reg, role, name_input, h_c, log_id=None, compromised_policy=None):
    o = {'type': 'seallink-credential-break/1', 'genesis': genesis,
         'issuer': {'name': issuer_name, 'registration': {'txid': issuer_reg['txid'], 'vout': issuer_reg['vout']}},
         'role': role, 'name_input': {'txid': name_input['txid'], 'vout': name_input['vout']}, 'h_c': h_c}
    if log_id is not None: o['log_id'] = log_id
    if compromised_policy is not None: o['compromised_policy'] = compromised_policy
    return htag('seallink-credential-break/1', jcs(o)).hex()
def name_updates_0x0b(chain, name):
    """Yield (update, frame) for name updates carrying a 0x0b frame (from update.opreturn_hex or the tx's outputs)."""
    rec = chain.get('names', {}).get(name, {})
    for u in rec.get('updates', []):
        frames = []
        if u.get('opreturn_hex'):
            f = decode_slnk(u['opreturn_hex'])
            if f: frames.append(f)
        t = chain.get('txs', {}).get(u.get('txid'))
        if t and not frames:
            frames = tx_slnk(t)
        for f in frames:
            if f.get('action') == 0x0b:
                yield u, f
def classify_log_seal_break(chain, name, registration, genesis, log_ids):
    out = []
    for u, f in name_updates_0x0b(chain, name):
        ni = u.get('prev_input') or {}
        ni = {'txid': ni.get('txid'), 'vout': ni.get('vout')}
        cands = {'*': break_digest(genesis, name, registration, 'log_seal', ni, f['h_c'])}
        for lid in log_ids:
            cands[lid] = break_digest(genesis, name, registration, 'log_seal', ni, f['h_c'], log_id=lid)
        match = [k for k, v in cands.items() if v == f['typed_digest']]
        out.append({'update_h': u.get('confirmed_height'), 'txid': u.get('txid'), 'h_c': f['h_c'], 'sighash': (u.get('prev_input') or {}).get('sighash_bytes'), 'match': match})
    return out

# ---- SPEC-06 §6 / RUNNERS §2.2 journal commitment chain
def journal_check(seed, network='main', genesis='000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'):
    jid = seed['journal_id']
    if seed.get('chain_scope'):
        network, genesis = seed['chain_scope']
    network = seed.get('network', network); genesis = seed.get('genesis', genesis)
    c = htag('seallink-journal-init/1', jcs({'genesis': genesis, 'journal_id': jid, 'network': network}))
    problems = []
    for n, e in enumerate(seed.get('initial_entries') or [], 1):
        if not isinstance(e, dict) or 'prev_commitment' not in e:
            problems.append((n, 'shorthand-or-nonfull')); continue
        if e.get('pos') != n: problems.append((n, 'pos', e.get('pos')))
        if e.get('journal_id') != jid: problems.append((n, 'journal_id'))
        if e['prev_commitment'] != c.hex(): problems.append((n, 'prev_commitment'))
        c = htag('seallink-journal-step/1', c + jcs(e))
    return c.hex(), problems
