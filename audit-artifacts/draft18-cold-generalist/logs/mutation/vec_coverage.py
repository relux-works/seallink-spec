"""Line coverage of the published-artifact oracle (verify_all_vectors + verify_jsonschema) over the three reference files."""
import json, sys
from pathlib import Path
repo = Path(sys.argv[1]).resolve(); out = Path(sys.argv[2])
sys.path.insert(0, str(repo / "tools")); sys.dont_write_bytecode = True
import os; os.chdir(repo)
targets = {str((repo / "tools" / f).resolve()): f for f in ("seallink_ref.py", "seallink_verifier.py", "nc_rpc_adapter.py")}
hits = {f: set() for f in targets.values()}
mon = sys.monitoring; tid = mon.PROFILER_ID
mon.use_tool_id(tid, "vec-cov")
def on_line(code, ln):
    f = targets.get(code.co_filename)
    if f is None:
        return mon.DISABLE
    hits[f].add(ln)
mon.register_callback(tid, mon.events.LINE, on_line)
mon.set_events(tid, mon.events.LINE)
import speclint as sp
vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((repo / "vectors").glob("*.json"))}
codes = {c["code"] for c in json.loads((repo / "registry/refusal-codes.json").read_text())["codes"]}
errs = []
sp.verify_all_vectors(vecs, codes, True, errs, fail_fast=False)
schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((repo / "schemas").glob("*.schema.json"))}
sp.verify_jsonschema(schemas, vecs, True, errs, [])
mon.set_events(tid, 0); mon.free_tool_id(tid)
out.write_text(json.dumps({f: sorted(v) for f, v in hits.items()}))
print("errors:", len(errs), {f: len(v) for f, v in hits.items()})
