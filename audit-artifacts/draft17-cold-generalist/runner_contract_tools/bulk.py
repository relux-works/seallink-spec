"""Bulk mutation runner: apply a named mutation to every case of the given runners; report baseline-vs-mutated flips.
Usage: python3 -I -B bulk.py <repo_root> <by_runner_dir> <mutation> <runner,runner,...|ALL> [--show N]
"""
import sys, json, copy, os, glob, multiprocessing as mp
root, bydir, mname, runners = sys.argv[1:5]
show = int(sys.argv[sys.argv.index('--show') + 1]) if '--show' in sys.argv else 10
sys.path.insert(0, f'{root}/tools')

def walk_cfgs(obj, fn):
    """apply fn to every executor_cfg-like dict found under keys executor_cfg / station_*_config at any depth"""
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if k == 'executor_cfg' and isinstance(v, dict): fn(v)
            else: walk_cfgs(v, fn)
    elif isinstance(obj, list):
        for x in obj: walk_cfgs(x, fn)

def walk_key(obj, key, fn):
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if k == key: fn(obj)
            else: walk_key(v, key, fn)
    elif isinstance(obj, list):
        for x in obj: walk_key(x, key, fn)

def m_pin_to_executor_pin(c):
    def f(cfg):
        if 'pin' in cfg: cfg['executor_pin'] = cfg.pop('pin')
    walk_cfgs(c['inputs'], f); return c
def m_drop_name_key(c):
    def f(cfg):
        cfg.pop('name', None); cfg.pop('key', None)
    walk_cfgs(c['inputs'], f); return c
def m_drop_cfg_undoc(c):
    def f(cfg):
        for k in ('expected_rp_id', 'allowed_fido2_origins', 'self_hosted', 'runtime_config_sha256'): cfg.pop(k, None)
    walk_cfgs(c['inputs'], f); return c
def m_drop_recipient_manifest(c):
    def f(b):
        b.pop('recipient_manifest', None)
    walk_key(c['inputs'], 'bundle', lambda parent: isinstance(parent.get('bundle'), dict) and f(parent['bundle']))
    return c
def m_bundle_doc_names(c):
    # rename undocumented bundle keys to their RUNNERS.md §2.2 names
    def f(b):
        if 'contract_assents' in b: b['assents'] = b.pop('contract_assents')
        if 'member_proofs' in b: b['member_proof'] = b.pop('member_proofs')
        if 'notary_act' in b: b['notary_acts'] = [b.pop('notary_act')]
        b.pop('notary_anchor_txid', None); b.pop('contract_anchor_txid', None)
    walk_key(c['inputs'], 'bundle', lambda parent: isinstance(parent.get('bundle'), dict) and f(parent['bundle']))
    return c
MUT = {}

def run_one(args):
    runner, case = args
    import build_refusal_matrix as rm, build_security_suite as bs
    def ex(c):
        try:
            if runner == '_matrix': return rm.execute_matrix_case(c)
            return tuple(bs.execute_security_case(c))
        except Exception as e:
            return f'EXC {type(e).__name__}: {str(e)[:80]}'
    exp = case['expected_refusal'] if runner == '_matrix' else (case['expected_verdict'], case['expected_refusal'])
    base = ex(copy.deepcopy(case))
    cc = copy.deepcopy(case); cc.setdefault('runner', runner)
    mc = MUT[mname](cc)
    changed = json.dumps(mc, sort_keys=True) != json.dumps(case, sort_keys=True)
    got = ex(mc) if changed else base
    return runner, case.get('id') or case.get('code'), exp, base, got, changed


def _cfg_and_bundle_pairs(obj, fn):
    # find dicts holding both executor_cfg and bundle (case inputs or steps); session_lifecycle steps carry bundle but cfg at top
    if isinstance(obj, dict):
        fn(obj)
        for v in obj.values(): _cfg_and_bundle_pairs(v, fn)
    elif isinstance(obj, list):
        for x in obj: _cfg_and_bundle_pairs(x, fn)
def m_move_rtcfg_to_bundle(c):
    top_cfg = c['inputs'].get('executor_cfg') if isinstance(c['inputs'].get('executor_cfg'), dict) else None
    rt_top = top_cfg.pop('runtime_config_sha256', None) if top_cfg else None
    def f(d):
        cfg = d.get('executor_cfg') if isinstance(d.get('executor_cfg'), dict) else None
        rt = cfg.pop('runtime_config_sha256', None) if cfg else None
        rt = rt or rt_top
        if rt is not None and isinstance(d.get('bundle'), dict): d['bundle']['runtime_config_sha256'] = rt
    _cfg_and_bundle_pairs(c['inputs'], f); return c
def m_drop_cfg_fido(c):
    def f(cfg):
        cfg.pop('expected_rp_id', None); cfg.pop('allowed_fido2_origins', None)
    walk_cfgs(c['inputs'], f); return c
def m_drop_cfg_self_hosted(c):
    walk_cfgs(c['inputs'], lambda cfg: cfg.pop('self_hosted', None)); return c
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def _bundle_mut(fn):
    def m(c):
        walk_key(c['inputs'], 'bundle', lambda parent: isinstance(parent.get('bundle'), dict) and fn(parent['bundle']))
        return c
    return m
def _ren(b, a, z):
    if a in b: b[z] = b.pop(a)
m_b_assents = _bundle_mut(lambda b: _ren(b, 'contract_assents', 'assents'))
m_b_member = _bundle_mut(lambda b: _ren(b, 'member_proofs', 'member_proof'))
def _notary(b):
    if 'notary_act' in b:
        b['notary_acts'] = [b.pop('notary_act')]; b.pop('notary_anchor_txid', None)
m_b_notary = _bundle_mut(_notary)
m_b_cat = _bundle_mut(lambda b: b.pop('contract_anchor_txid', None))
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def _journal_mut(fn):
    def m(c):
        def g(parent):
            if isinstance(parent.get('journal'), dict): fn(parent['journal'])
        walk_key(c['inputs'], 'journal', g)
        return c
    return m
m_j_migrations = _journal_mut(lambda j: _ren(j, 'migrations_applied', 'migrations'))
m_j_manifest_heads = _journal_mut(lambda j: j.pop('manifest_heads', None))
m_j_quotas = _journal_mut(lambda j: (j.pop('quotas_used', None), j.pop('quota_watermarks', None)))
m_j_closures_nosubj = _journal_mut(lambda j: isinstance(j.get('closures'), dict) and [j['closures'].pop(k) for k in [k for k, v in j['closures'].items() if not (isinstance(v, dict) and isinstance(v.get('subject'), dict))]])
m_j_auth_nonces = _journal_mut(lambda j: j.pop('auth_nonces', None))
m_j_sessions = _journal_mut(lambda j: j.pop('sessions', None))
m_j_log_heads = _journal_mut(lambda j: j.pop('log_heads', None))
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def m_is_head_false(c):
    c['inputs']['is_head'] = False; return c
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def m_ew_doc_names(c):
    ew = c['inputs'].get('external_witness')
    if isinstance(ew, dict):
        if 'pos' in ew: ew['witness_pos'] = ew.pop('pos')
        if 'commitment' in ew: ew['witness_commitment'] = ew.pop('commitment')
    return c
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def _top_drop(c):
    i = c['inputs']; r = c.get('runner')
    if r == 'init_verifier': i.pop('binding_profile', None)
    if r == 'issuer_role': i.pop('require_custody_chain', None)
    if r == 'log_checkpoint':
        for k in ('expected_log_id', 'reorg_prev_checkpoint', 'reorg_prev_checkpoint_txid', 'reorg_prev_checkpoints_proof'): i.pop(k, None)
    if r == 'origin_status': i.pop('expect_slot_states', None)
    if r == 'statement':
        i.pop('expected_rp_id', None); i.pop('allowed_fido2_origins', None)
    if r == 'journal_cas_fence': i.pop('mode', None)
    if r == 'opreturn_decode' and 'script_pubkey_hex' in i: i['script_hex'] = i.pop('script_pubkey_hex')
    if r == 'multi_step_journal':
        i['steps'] = [st for st in i['steps'] if st.get('kind') not in ('log_checkpoint', 'migration')] or i['steps'][:0]
    return c
def _seed_drop(j):
    for k in ('witness_readable', 'witness_journal_id', 'witness_pos', 'pos', 'nonces', 'migrations_applied'): j.pop(k, None)
def m_cleanroom_no_namekey(c):
    c = _top_drop(c)
    m_move_rtcfg_to_bundle(c); m_pin_to_executor_pin(c); m_drop_cfg_fido(c); m_drop_cfg_self_hosted(c)
    m_b_assents(c); m_b_member(c); m_b_notary(c); m_b_cat(c); m_ew_doc_names(c)
    _journal_mut(_seed_drop)(c)
    return c
def m_cleanroom_all(c):
    c = m_cleanroom_no_namekey(c); m_drop_name_key(c); return c
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})


def m_logctx_sri(c):
    def f(parent):
        lc = parent.get('log_ctx')
        if isinstance(lc, dict): lc.pop('state_record_inclusion', None)
    walk_key(c['inputs'], 'log_ctx', f); return c
MUT.update({k[2:]: v for k, v in globals().items() if k.startswith('m_')})

if __name__ == '__main__':
    rs = [os.path.basename(p)[:-5] for p in glob.glob(f'{bydir}/*.json')] if runners == 'ALL' else runners.split(',')
    work = []
    for r in rs:
        for c in json.load(open(f'{bydir}/{r}.json')): work.append((r, c))
    with mp.Pool(10) as pool:
        out = pool.map(run_one, work, chunksize=4)
    touched = [o for o in out if o[5]]
    flips = [o for o in touched if (o[3] == o[2]) and (o[4] != o[2])]
    base_bad = [o for o in out if o[3] != o[2]]
    print(f'mutation={mname}: cases={len(out)} touched={len(touched)} baseline_mismatch={len(base_bad)} FLIPS(baseline pass -> mutated fail)={len(flips)}')
    by = {}
    for o in flips: by.setdefault(o[0], []).append(o)
    for r, lst in sorted(by.items()):
        print(f'  {r}: {len(lst)} flips (of {sum(1 for o in touched if o[0]==r)} touched)')
        for o in lst[:show]: print(f'     {o[1]}: expected={o[2]} mutated_got={o[4]}')
    for o in base_bad[:5]: print('  BASELINE MISMATCH', o[:4])
