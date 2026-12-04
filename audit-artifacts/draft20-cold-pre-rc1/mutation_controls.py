from pathlib import Path
import contextlib,concurrent.futures as cf,io,sys
from unittest.mock import patch
sys.path.insert(0,str(Path.cwd()/"tools"))
import mutation_audit as m
def enum(t,mode):return m.enumerate_sites(m.ROOT/m.TARGET_FILES[t],mode=mode,target_key=t)
for t,mode,lines in [('adapter','logic',{2321}),('verifier','wrong-code',{3048}),('verifier','refusal-return',{4003})]:
 hits=[(i['line'],i['code']) for i in enum(t,mode) if i['line'] in lines]
 print(t,mode,hits);assert len(hits)==(2 if mode=='wrong-code' else 1)
# Isolate the exit-policy decision from elapsed worker time; workers here supply labeled unit-test results.
class LocalPool:
 def __init__(self,**kw): pass
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def submit(self,f,args):
  fut=cf.Future();fut.set_result(f(args));return fut
sample=dict(target='ref',op='boundary',line=1,code='unit',text='unit',function='unit')
for name,outcomes,site_min,rc,reason in [
 ('green',['semantic_fail'],1,0,'100.0%'),('valid-site-floor',['semantic_fail'],2,1,'site floor violated'),
 ('portable-kill-floor',['survived'],1,1,'mutation_min_kill_pct violated'),
 ('recovered-timeout',['timeout','semantic_fail'],1,0,'timeout=0'),
 ('persistent-timeout',['timeout','timeout'],1,1,'persisted after serial retry')]:
 events=[]
 def worker(args):
  outcome=outcomes[len(events)];events.append((args[0],args[-1],outcome))
  return [dict(sample,outcome=outcome,killed=outcome=='semantic_fail',tail='unit')]
 with contextlib.ExitStack() as st:
  for obj,attr,val in [(sys,'argv',['mutation_audit.py','--target','ref','--mode','boundary','--vectors-only','--strict-semantic','--workers','1']),
    (m,'enumerate_sites',lambda *a,**kw:[sample]), (m,'_load_min_sites_floor',lambda:{'ref':{'boundary':site_min}}),
    (m,'_run_baseline',lambda *a,**kw:(True,'',1.0)),(m.multiprocessing,'get_all_start_methods',lambda:[]),
    (m.concurrent.futures,'ProcessPoolExecutor',LocalPool),(m,'_worker_run',worker)]:
   st.enter_context(patch.object(obj,attr,val))
  both=io.StringIO()
  with contextlib.redirect_stdout(both),contextlib.redirect_stderr(both):actual=m.main()
  msg=both.getvalue()
  assert actual==rc and reason in msg,(actual,msg)
  print(name,"exit",actual,"workers",events,"terminal",msg.strip().splitlines()[-1])
