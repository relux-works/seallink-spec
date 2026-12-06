"""Bounded in-memory controls for the audit instrumentation; no repo files are changed."""
from audit_physical import audit,defects,outputid
import copy
H=lambda c: c*64
tip=H('a'); nnew=H('1');first=H('2');other=H('3');fund=H('4')
spk='0014'+'55'*20;s2='0014'+'66'*20
newscript='5114'+'00'*20+'6d'+spk;fst='520161010101016d6d'+spk
def out(s):return {'script_pubkey_hex':s,'value_sat':0}
cv={'tip_height':10,'tip_hash':tip,'observation_bracket':{'start':{'height':10,'hash':tip},'end':{'height':10,'hash':tip}},'blocks':{tip:10},'txs':{nnew:{'confirmed_height':1,'outputs':{'0':{**out(newscript),'spent_by_txid':first}}},first:{'confirmed_height':2,'inputs':[{'prev_txid':nnew,'prev_vout':0}],'outputs':{'1':out(fst),'0':out('6a00')}},fund:{'confirmed_height':2,'block_time':90,'outputs':{'0':out(spk)}}},'names':{'id/x':{'updates':[{'op':'NAME_FIRSTUPDATE','txid':first,'vout':1,'confirmed_height':2,'output_script_hex':fst,'firstupdate_self_funded':True,'prev_input':{'txid':nnew,'vout':0}}]}}}
contract={'type':'seallink-contract/1','seal':{'txid':fund,'vout':0}};assent={'type':'seallink-assent/1','target_type':contract['type'],'target_id':outputid(contract),'issued_at':100}
def run(cv,claim):
 before=defects.copy();audit('control','control','in-memory',cv,{'contract':contract,'assent':assent},'control');dif=defects-before
 assert ('control:'+claim in dif if claim else not dif), (claim,dif)
 print(claim or 'valid fixture',dict(dif))
run(cv,None)
def check(k,edit):
 v=copy.deepcopy(cv);edit(v);run(v,k)
check('competing_spends',lambda v:v['txs'].update({other:{'confirmed_height':3,'inputs':[{'prev_txid':nnew,'prev_vout':0}]}}))
check('spender_inputs',lambda v:v['txs'][first].update(inputs=[]))
check('vout_collision',lambda v:v['names']['id/x']['updates'][0].update(vout=0))
check('height_inversion',lambda v:v['txs'][nnew].update(confirmed_height=7))
check('block_above_tip',lambda v:v['blocks'].update({H('b'):11}))
check('funding_spk',lambda v:v['txs'][nnew]['outputs']['0'].update(script_pubkey_hex=newscript.replace(spk,s2)))
check('bare_opreturn',lambda v:v['txs'][fund].update(opreturn_hex='6a01'))
check('seal_funded_after_assent',lambda v:v['txs'][fund].update(block_time=101))
check('bracket',lambda v:v['observation_bracket']['end'].update(height=9))
