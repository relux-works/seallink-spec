from pathlib import Path
from collections import Counter
import sys
sys.path.insert(0,str(Path.cwd()/"tools"))
import speclint, seallink_ref, seallink_verifier,nc_rpc_adapter,build_security_suite
fns=[seallink_ref.self_test,seallink_verifier.self_test,nc_rpc_adapter.self_test,build_security_suite.run_verifier_mutation_tests]
hits=Counter()
def begin(code,offset):hits[code.co_name]+=1
tid=sys.monitoring.PROFILER_ID
sys.monitoring.use_tool_id(tid,'audit')
sys.monitoring.register_callback(tid,sys.monitoring.events.PY_START,begin)
for f in fns:sys.monitoring.set_local_events(tid,f.__code__,sys.monitoring.events.PY_START)
rc=speclint.main();print("observed self_test/meta-test entry calls:",dict(hits));assert rc==0
assert (dict(hits)=={} if '--vectors-only' in sys.argv else dict(hits)=={'self_test':3,'run_verifier_mutation_tests':1})
