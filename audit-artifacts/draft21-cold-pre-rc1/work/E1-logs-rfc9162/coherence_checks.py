#!/usr/bin/env python3
"""Task 3: mechanical cross-document coherence checks for the 0x14 surface (SPEC-05 §6, PROFILE-artifact-v1,
log.schema.json, profile-artifact.schema.json, runner-contract.schema.json LogCtx/LogHeadSeed, RUNNERS §2/§4.5/§5.1).
Prints PASS/DIFF per check. Run from repo root."""
import json, re, sys

def J(p): return json.load(open(p, encoding='utf-8'))
def T(p): return open(p, encoding='utf-8').read()

log = J('schemas/log.schema.json')['$defs']
art = J('schemas/profile-artifact.schema.json')['$defs']
rc = J('schemas/runner-contract.schema.json')['$defs']
spec = T('spec/SPEC-05-contracts-and-credentials.md'); specl = spec.splitlines()
prof = T('profiles/PROFILE-artifact-v1.md')
runners = T('vectors/RUNNERS.md')
res = []

def chk(name, ok, detail=''):
    res.append((name, ok, detail))
    print('%-6s %s%s' % ('PASS' if ok else 'DIFF', name, (' :: ' + detail) if detail else ''))

CATCH = ['head_inclusion_proof', 'head_consistency_proof', 'reorg_prev_checkpoint', 'reorg_prev_checkpoint_txid',
         'reorg_prev_checkpoints_proof', 'reorg_prev_consistency_proof']
sites = {'LogCtx(runner-contract)': rc['LogCtx'], 'PredecessorTerminalCheckpoint': log['PredecessorTerminalCheckpoint'],
         'NotarizationTicketEntry': art['NotarizationTicketEntry'], 'AbsentNotaryProof': art['AbsentNotaryProof']}
for n, s in sites.items():
    missing = [f for f in CATCH if f not in s['properties']]
    chk('5-site catch-up fields present at %s' % n, not missing, 'missing=%s' % missing if missing else '')
    dr = s.get('dependentRequired', {})
    one_way = (dr.get('reorg_prev_consistency_proof') == ['reorg_prev_checkpoint', 'reorg_prev_checkpoint_txid', 'reorg_prev_checkpoints_proof']
               and 'reorg_prev_consistency_proof' not in dr.get('reorg_prev_checkpoint', []))
    chk('one-way dependentRequired (reorg_prev_consistency_proof -> reorg_prev_*) at %s' % n, one_way)
tk = art['ArtifactTicket']['properties']
missing = [f for f in CATCH if 'release_' + f not in tk]
chk('5-site catch-up fields present at ArtifactTicket.release_*', not missing, 'missing=%s' % missing if missing else '')

# predecessor_chain caps
caps = {'NotarizationTicketEntry': art['NotarizationTicketEntry']['properties']['predecessor_chain'].get('maxItems'),
        'AbsentNotaryProof': art['AbsentNotaryProof']['properties']['predecessor_chain'].get('maxItems'),
        'ArtifactTicket.release_predecessor_chain': tk['release_predecessor_chain'].get('maxItems'),
        'LogFraudProof[0]': log['LogFraudProof']['oneOf'][0]['properties']['predecessor_chain'].get('maxItems'),
        'LogFraudProof[1]': log['LogFraudProof']['oneOf'][1]['properties']['predecessor_chain'].get('maxItems'),
        'LogFraudProof[2]': log['LogFraudProof']['oneOf'][2]['properties']['predecessor_chain'].get('maxItems'),
        'LogCtx.predecessor_chain (runner-contract)': rc['LogCtx']['properties']['predecessor_chain'].get('maxItems')}
chk('predecessor_chain maxItems == 64 at every schema site', all(v == 64 for v in caps.values()), json.dumps(caps))
chk('LogCtx.predecessor_chain items typed as PredecessorTerminalCheckpoint',
    rc['LogCtx']['properties']['predecessor_chain'].get('items', {}).get('$ref', '').endswith('PredecessorTerminalCheckpoint'),
    'items=%s' % rc['LogCtx']['properties']['predecessor_chain'].get('items'))
bare = [k for k, v in rc['LogCtx']['properties'].items() if v == {'type': 'object'} or v.get('items') == {'type': 'object'}]
chk('LogCtx has no bare {"type":"object"} members', not bare, 'bare=%s' % bare)

# seq cap / TEA
seqd = log['LogCheckpoint']['properties']['payload']['properties']['seq']
chk('LogCheckpoint.seq schema = PositiveUint53 (cap 4096 semantic, per SPEC-05:154)', seqd.get('$ref', '').endswith('PositiveUint53') and '4096' in seqd.get('description', ''))
tea = log['TrustedEpochAnchor']
chk('TEA.seq 1..4096 and seq==4096 => terminal', tea['properties']['seq'].get('maximum') == 4096 and any(
    a.get('if', {}).get('properties', {}).get('seq', {}).get('const') == 4096 for a in tea.get('allOf', [])))
tea_fields_spec = re.search(r'`\{log_id, root_log_id, seq \[1\.\.4096\], terminal, issuer_name, issuer_registration, genesis_seal_outpoint, checkpoint_state_id, checkpoint_txid, denials_root, predecessor_log_id\?, predecessor_terminal_denials_root\?, next_log_vout\?, next_log_policy\?, handover_next_vout\?, handover_next_policy\?\}`', spec)
spec_set = {'log_id', 'root_log_id', 'seq', 'terminal', 'issuer_name', 'issuer_registration', 'genesis_seal_outpoint', 'checkpoint_state_id',
            'checkpoint_txid', 'denials_root', 'predecessor_log_id', 'predecessor_terminal_denials_root', 'next_log_vout', 'next_log_policy',
            'handover_next_vout', 'handover_next_policy'}
chk('TEA field set SPEC-05:155 == schema', bool(tea_fields_spec) and set(tea['properties']) == spec_set,
    'schema-only=%s spec-only=%s' % (set(tea['properties']) - spec_set, spec_set - set(tea['properties'])))
chk('max_total_0x14_steps = 16384 in SPEC-05 and RUNNERS §2', '`max_total_0x14_steps = 16384`' in spec and '`max_total_0x14_steps` | `16384`' in runners)

# consistency proof shape / description
cpd = log['Rfc9162ConsistencyProof']
chk('Rfc9162ConsistencyProof domain matches SPEC (strict prefix => first < second)',
    'first <= second' not in cpd.get('description', ''), 'schema description: %r' % cpd.get('description', '')[:140])
chk('RUNNERS §5.1 rfc9162_consistency_proofs refusal code matches SPEC-05 (non-closing CHAIN_FRAME_INVALID)',
    'rfc9162_consistency_proofs[]` (`#<item.id>`, `PASS` or `REFUSE / LOG_COMPROMISED`' not in runners)

# names used in PROFILE prose that should exist as schema $defs
for nm in ('TrustedNotaryPin',):
    chk('PROFILE-artifact-v1 type name %s exists in schemas' % nm, nm in art or nm in log, 'referenced in PROFILE §2.4 but no $defs entry')

# LogHeadSeed vs SPEC-05:189 mandatory log-head fields
mand = ['checkpoint_id', 'checkpoint_object_id', 'checkpoint_state_id', 'checkpoints_peaks', 'cumulative_entries_count']
req = rc['LogHeadSeed']['required']
chk('LogHeadSeed.required covers SPEC-05:189 mandatory log-head fields', all(m in req for m in mand), 'not required: %s' % [m for m in mand if m not in req])

# heartbeat exemption wording SPEC-05 §5 step 2 vs §6 frozen head
l141 = next(l for l in specl if 'exempt ONLY for permanent EOL' in l)
chk('SPEC-05 §5.3 step 2 heartbeat exemption also lists 0x0b(log_seal) frozen head (as §6:110/176 and PROFILE §2.4 do)',
    'log_seal' in l141.split('exempt ONLY')[1][:200], 'text: %s' % l141.split('heartbeat freshness')[1][:160])

# CONFORMANCE site count vs SPEC: the artifact-module row says "4-site"; a seallink-ticket/1 carries exactly the
# 4 non-LogCtx sites (NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket.release_*, nested
# PredecessorTerminalCheckpoint), so "4-site" is consistent with SPEC-05:195 "ALL 5" (LogCtx is outside tickets).
conf = T('CONFORMANCE.md')
ticket_sites = [s for s in ('NotarizationTicketEntry', 'AbsentNotaryProof') if 'head_consistency_proof' in art[s]['properties']]
ticket_sites += ['ArtifactTicket.release_*'] if 'release_head_consistency_proof' in tk else []
ticket_sites += ['PredecessorTerminalCheckpoint'] if art['NotarizationTicketEntry']['properties']['predecessor_chain']['items']['$ref'].endswith('PredecessorTerminalCheckpoint') else []
chk('CONFORMANCE artifact row "4-site stateful catch-up" == catch-up sites reachable inside seallink-ticket/1',
    '4-site stateful catch-up' in conf and len(ticket_sites) == 4, 'ticket sites=%s' % ticket_sites)

ndiff = sum(1 for r in res if not r[1])
print('SUMMARY: %d checks, %d PASS, %d DIFF' % (len(res), len(res) - ndiff, ndiff))
