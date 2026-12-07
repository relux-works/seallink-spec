"""Read-only contract diagnostic, not conformance evidence. No verifier outputs used for expected bytes."""
import json,hashlib
from pathlib import Path
w=Path('vectors')
floor=json.load(open('conformance/floor.json'))
expected=[]; counts={}
for suite in sorted(floor['required_vector_suites']):
 d=json.load(open(w/suite)); rows=[]
 def row(key,verdict='PASS',code=''):
  rows.append(dict(id=key,ok=True,refusal_code=code,suite=suite,verdict=verdict))
 def array(section,a):
  for j,o in enumerate(a):
   id=f"{section}#{o['id']}";ref=o.get('expected_refusal')
   if ref: row(id,'REFUSE',ref)
   elif section=='predicate_matches' and not o['expected']:row(id,'FAIL')
   elif section=='predicate_narrowing' and not o['expected']:row(id,'REFUSE','GRANT_CHILD_WIDER')
   elif o.get('expected_valid') is False:row(id,'REFUSE','WIRE_SIGNATURE')
   else:row(id)
 if 'cases' in d:
  for c in d['cases']:
   row(c.get('code') or c['id'],c.get('expected_verdict','REFUSE'),c.get('expected_refusal') or '')
 elif suite.startswith('trace'):
  prefix=suite[:8]
  def step(verdict,ref=''):row(f'{prefix}#step-{len(rows)+1}',verdict,ref)
  if prefix in ['trace-01','trace-04']:
   for x in d['steps']:step(x.get('expected_verdict','REFUSE'),x.get('expected_refusal') or x.get('expected_seal_refusal') or '')
  if prefix=='trace-02':
   for x in d['assent_verdicts']:step(x['expected_verdict'],x.get('expected_refusal') or '')
   step(d['co_tenant_same_role_contract']['expected_verdict'])
   # Ward under the same origin and guardian policy in branches A and B; no capacity transition.
   t=d['name_recovery_positive_traces']
   step('ADMIT_WARD');step('REFUSE',t['branch_a_timely_0x10_cancel_restores_b1']['expected_cancelled_b2_refusal']);step('ADMIT_WARD');step('REFUSE',t['branch_b_post_delay_recovery_promotes_b3']['expected_superseded_b1_refusal'])
  if prefix=='trace-03':
   x=d['child_1_trace']['step_a_mempool_unconfirmed'];step(x['expected_verdict'],x['expected_refusal'])
   for v,c in [('UNCERTAIN',''),('ADMIT',''),('REFUSE','WIRE_SIGNATURE'),('ADMIT',''),('REFUSE','INVOKE_REPLAY'),('REFUSE','QUOTA_EXCEEDED'),('REFUSE','SEAL_SPENT'),('REFUSE','GRANT_CLOSED')]:step(v,c)
 else:
  for k,o in d.items():
   if k in ['description','version','suite','cpfp_anchor']:continue
   if isinstance(o,list):array(k,o)
   elif k=='merkle_batch_0x02':
    row(k+'#root')
    for j in range(len(o['proofs'])):row(k+f'#proof-{j}')
    row(k+'#negative_tampered_proof','REFUSE','CHAIN_FRAME_INVALID')
   elif k=='namecoin_consensus_retargets':
    for x in o['mainnet_archival']:row(k+f"#{x['height']}")
   elif k=='namecoin_prefix_scripts':
    for sub in ['positive','negative','consensus_raw_positive']:array(k+'.'+sub,o[sub])
   elif k=='journal_commit_vectors':
    row(k+'#init');array(k,o['steps'])
   elif k=='device_signature_algorithms':
    for key in sorted(o):
     if isinstance(o[key],dict):row(k+'#'+key)
   elif k=='three_hashes_and_signatureset':
    row(k+'#2of3_ab');row(k+'#2of3_ac');array('negative_signaturesets',o['negative_signaturesets'])
   elif k=='artifact_and_log_primitives':
    for sub,v in o.items():
     sec=k+'.'+sub
     if sub=='rules':continue
     if sub=='log_entry_digests':
      for key in sorted(k for k in v if k.startswith('entry_')):row(sec+'#'+key)
     elif sub=='x25519_low_order_rejects':
      for j in range(len(v)): row(sec+f'#{j}','REFUSE','WIRE_KEY')
     elif isinstance(v,list):array(sec,v)
     elif sub in ['auxpow_parent_is_auxpow_reject','ed25519_mixed_order_R_reject']:row(sec+'#0','REFUSE',{'auxpow_parent_is_auxpow_reject':'TICKET_PROOF_INVALID','ed25519_mixed_order_R_reject':'WIRE_SIGNATURE'}[sub])
     else:row(sec+'#0')
   elif k in ['claim_obj_golden','clause_commitment']:row(k+'#0')
   else:raise ValueError(k)
  rows.sort(key=lambda r:r['id'].split('#')[0])
 expected+=rows;counts[suite]=len(rows)
data=b''.join((json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode() for x in expected)
assert all(x['id'].isascii() and x['verdict'].isascii() for x in expected)
print(counts, len(expected),hashlib.sha256(data).hexdigest())
