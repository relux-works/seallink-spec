"""Clean-room check_chain_observation (slice F, draft.23).
Written ONLY from SPEC-02 §2.1/§2.2 (lines 47-69) and §4 (lines 175-195), RUNNERS.md §2 (defaults table: LAG=1, S=600,
require_observation_bracket=true, risk_class) and RUNNERS §3.3 order "VOID -> MISMATCH -> UNHEALTHY -> DISAGREEMENT -> CLOCK -> TIP_STALE".
Returns (first_code_or_None, all_failures[list of (code, why)], tip_age)."""
import re
HEX64 = re.compile(r'^[0-9a-f]{64}$')
MAIN_GENESIS = '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'
LAG, S = 1, 600
CLASS_BOUND = {1: 3600, 2: 5400}
REGISTERED = {'main': False, 'regtest': True}   # network -> is_regtest (SPEC-02 §2.1)

def _is_uint53(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 2**53 - 1

def tip_age(chain):
    now, ht, fs = chain.get('now'), chain.get('tip_header_time'), chain.get('tip_first_sight')
    if not all(_is_uint53(v) for v in (now, ht, fs)):
        return None
    return max(now - ht, now - fs)

def check_chain_observation(chain, risk_class=1, pinned_network='main', pinned_genesis=MAIN_GENESIS,
                            require_observation_bracket=True):
    fails = []
    if not isinstance(chain, dict):
        return 'CHAIN_UNHEALTHY', [('CHAIN_UNHEALTHY', 'chain not an object')], None
    th, tht = chain.get('tip_hash'), chain.get('tip_height')
    # (1) bracket first (SPEC-02:66, :179)
    ob = chain.get('observation_bracket')
    rb = chain.get('rebracket_tip')
    if require_observation_bracket or rb is not None:
        if not isinstance(ob, dict):
            if require_observation_bracket:
                fails.append(('CHAIN_OBSERVATION_VOID', 'bracket missing'))
        else:
            st, en = ob.get('start'), ob.get('end')
            if ob.get('consistent') is not True:
                fails.append(('CHAIN_OBSERVATION_VOID', 'consistent != true'))
            elif st != en:
                fails.append(('CHAIN_OBSERVATION_VOID', 'start != end'))
            elif not isinstance(st, dict) or st.get('hash') != th or st.get('height') != tht:
                fails.append(('CHAIN_OBSERVATION_VOID', 'start != (tip_hash, tip_height)'))
        if isinstance(rb, dict) and (rb.get('hash', th) != th or rb.get('height', tht) != tht):
            fails.append(('CHAIN_OBSERVATION_VOID', 'rebracket_tip != tip'))
    # (2) network / genesis (SPEC-02:60, :38)
    net, gen = chain.get('network'), chain.get('genesis')
    if net is not None and net != pinned_network:
        fails.append(('CHAIN_MISMATCH', f'network {net} != pinned {pinned_network}'))
    if gen is not None and gen != pinned_genesis:
        fails.append(('CHAIN_MISMATCH', 'genesis != pinned'))
    if pinned_network not in REGISTERED:
        fails.append(('CHAIN_MISMATCH', 'unregistered pinned network'))
    is_regtest = REGISTERED.get(pinned_network, False)
    # (3) health (SPEC-02:63, :180)
    for k, typ in (('best_header_height', 'u'), ('in_ibd', 'b'), ('txindex', 'b'), ('node_reachable', 'b')):
        v = chain.get(k)
        if v is None or (typ == 'u' and not _is_uint53(v)) or (typ == 'b' and not isinstance(v, bool)):
            fails.append(('CHAIN_UNHEALTHY', f'{k} missing/non-conforming'))
    if chain.get('node_reachable') is False: fails.append(('CHAIN_UNHEALTHY', 'node_reachable false'))
    if chain.get('in_ibd') is True: fails.append(('CHAIN_UNHEALTHY', 'in_ibd'))
    if chain.get('txindex') is False: fails.append(('CHAIN_UNHEALTHY', 'txindex false'))
    if _is_uint53(chain.get('best_header_height')) and _is_uint53(tht) and chain['best_header_height'] - tht > LAG:
        fails.append(('CHAIN_UNHEALTHY', 'best_header - tip > LAG'))
    peers = chain.get('comparison_peers')
    if not isinstance(peers, list) or not peers:
        fails.append(('CHAIN_UNHEALTHY', 'comparison_peers missing/empty'))
    else:
        healthy = [p for p in peers if isinstance(p, dict) and p.get('healthy') is True
                   and _is_uint53(p.get('height')) and isinstance(p.get('hash_at_tip'), str) and HEX64.match(p['hash_at_tip'])]
        if not healthy:
            fails.append(('CHAIN_UNHEALTHY', 'no healthy peer'))
        for p in healthy:
            if p['height'] > (tht if _is_uint53(tht) else -1) or p['hash_at_tip'] != th:
                fails.append(('CHAIN_NODE_DISAGREEMENT', f"peer {p.get('id')} disagrees"))
    # (4) clock (SPEC-02:64, :181)
    now, cw, fs, ht = chain.get('now'), chain.get('clock_watermark'), chain.get('tip_first_sight'), chain.get('tip_header_time')
    if now is None or fs is None or cw is None:
        fails.append(('CHAIN_CLOCK_ERROR', 'now/tip_first_sight/clock_watermark omitted'))
    else:
        if now < cw: fails.append(('CHAIN_CLOCK_ERROR', 'now < clock_watermark'))
        if ht is not None and ht - now > S: fails.append(('CHAIN_CLOCK_ERROR', 'header_time - now > S'))
    if not is_regtest and chain.get('clock_source') == 'regtest_deterministic':
        fails.append(('CHAIN_CLOCK_ERROR', 'regtest_deterministic clock on non-regtest'))
    ta = tip_age(chain)
    if ta is not None and ta > CLASS_BOUND[risk_class]:
        fails.append(('CHAIN_TIP_STALE', f'tip_age {ta} > {CLASS_BOUND[risk_class]}'))
    order = ['CHAIN_OBSERVATION_VOID', 'CHAIN_MISMATCH', 'CHAIN_UNHEALTHY', 'CHAIN_NODE_DISAGREEMENT', 'CHAIN_CLOCK_ERROR', 'CHAIN_TIP_STALE']
    first = None
    for code in order:
        if any(c == code for c, _ in fails):
            first = code; break
    return first, fails, ta
