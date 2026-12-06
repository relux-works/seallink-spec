#!/usr/bin/env python3
"""Slice C (draft.23): inventory every vector that configures a TrustedEpochAnchor (top-level, executor_cfg, or
GatekeeperPolicy/policy) together with a LogCtx-like proof context (log_ctx, notary_log_ctx, ticket entries), and
classify the INCLUSION checkpoint (`checkpoint`) and the HEAD (`head_checkpoint`) relative to the anchor:
same log as anchor? seq vs anchor.seq? Data only (vector JSON); no implementation code."""
import json, sys
SUB = '/tmp/claude-1001/s/276296953222/scratchpad/c-slice/log_cases.json'
d = json.load(open(SUB))
def teas(inp):
    out = []
    if isinstance(inp.get('trusted_epoch_anchor'), dict): out.append(('top', inp['trusted_epoch_anchor']))
    ec = inp.get('executor_cfg') or {}
    if isinstance(ec.get('trusted_epoch_anchor'), dict): out.append(('executor_cfg', ec['trusted_epoch_anchor']))
    pol = inp.get('policy') or {}
    if isinstance(pol, dict):
        for k, v in pol.items():
            if k == 'trusted_epoch_anchor' and isinstance(v, dict): out.append(('policy', v))
        for tn in pol.get('trusted_notaries') or []:
            if isinstance(tn, dict) and isinstance(tn.get('trusted_epoch_anchor'), dict): out.append(('policy.trusted_notaries', tn['trusted_epoch_anchor']))
    return out
def ctxs(inp):
    out = []
    for k in ('log_ctx', 'post_fraud_log_ctx'):
        if isinstance(inp.get(k), dict): out.append((k, inp[k]))
    b = inp.get('bundle') or {}
    for k, v in (b.items() if isinstance(b, dict) else []):
        if k.endswith('log_ctx') and isinstance(v, dict): out.append(('bundle.' + k, v))
    t = inp.get('ticket') or {}
    if isinstance(t, dict):
        for i, e in enumerate(t.get('notarizations') or []):
            if isinstance(e, dict): out.append(('ticket.notarizations[%d]' % i, e))
        for i, e in enumerate(t.get('absent_notary_proofs') or []):
            if isinstance(e, dict): out.append(('ticket.absent_notary_proofs[%d]' % i, e))
        if 'release_checkpoint' in t or 'release_head_checkpoint' in t:
            out.append(('ticket.release_*', {'checkpoint': t.get('release_checkpoint'), 'head_checkpoint': t.get('release_head_checkpoint')}))
    return out
def pl(x):
    return (x or {}).get('payload') if isinstance(x, dict) else None
rows = 0
for c in d['selected']:
    inp = c['inputs']
    tl = teas(inp)
    if not tl: continue
    for src, tea in tl:
        cl = ctxs(inp)
        if not cl:
            print('%-70s %-6s %-22s TEA@%s(%s seq=%s term=%s) no-logctx' % (c['id'][:70], c['expected_verdict'], c.get('expected_refusal') or '', src, tea.get('log_id','')[:8], tea.get('seq'), tea.get('terminal')))
            continue
        for name, ctx in cl:
            inc, hd = pl(ctx.get('checkpoint')), pl(ctx.get('head_checkpoint'))
            def rel(p):
                if not p: return '-'
                same = p.get('log_id') == tea.get('log_id')
                return '%s:seq%s%s' % ('SAME' if same else 'other:' + p.get('log_id','')[:6], p.get('seq'), ('<=A' if same and p.get('seq', 0) <= tea.get('seq', 0) else '>A' if same else ''))
            rows += 1
            print('%-70s %-6s %-22s TEA@%s(%s seq=%s term=%s) %s inc=%s head=%s' % (c['id'][:70], c['expected_verdict'], c.get('expected_refusal') or '', src, tea.get('log_id','')[:8], tea.get('seq'), tea.get('terminal'), name, rel(inc), rel(hd)))
print('rows', rows)
