"""Check 5: RUNNERS.md <-> runner-contract schema <-> vectors <-> execute_security_case, 4-way diff.
Read-only checker; prints per-runner differences."""
import sys, os, re, json, ast, collections
sys.path.insert(0, os.path.dirname(__file__))
from _common import *

# ---- RUNNERS.md tables
doc = {}
for i, ln in lines('vectors/RUNNERS.md'):
    m = re.match(r'^\| `([a-z0-9_]+)` \| (Matrix|Security|Both) \| (.*?) \| (.*?) \| (.*) \|$', ln)
    if m:
        name, suites, req, opt, pipe = m.groups()
        doc[name] = dict(line=i, suites=suites, req=set(re.findall(r'`([a-z0-9_]+)`', req)),
                         opt=set(re.findall(r'`([a-z0-9_]+)`', opt)), req_raw=req)
print("RUNNERS.md runners:", len(doc))

# ---- schema
rc = load('schemas/runner-contract.schema.json')['$defs']
def schema_inputs(defname):
    out = {}
    for br in rc[defname]['allOf']:
        r = br['if']['properties']['runner']['const']
        inp = br['then']['properties']['inputs']
        out[r] = dict(req=set(inp.get('required', [])), props=set(inp.get('properties', {}).keys()),
                      closed=inp.get('additionalProperties') is False, raw=inp)
    return out
sch_sec = schema_inputs('SecurityCase'); sch_mat = schema_inputs('MatrixCase')
print("schema runners: security", len(sch_sec), "matrix", len(sch_mat), "union", len(set(sch_sec) | set(sch_mat)))

# ---- vectors
sec = load('vectors/security-conformance.json')['cases']; mat = load('vectors/refusal-coverage-matrix.json')['cases']
used_sec = collections.defaultdict(collections.Counter); used_mat = collections.defaultdict(collections.Counter)
n_sec = collections.Counter(); n_mat = collections.Counter()
for c in sec:
    n_sec[c['runner']] += 1
    for k in c['inputs']: used_sec[c['runner']][k] += 1
for c in mat:
    n_mat[c['runner']] += 1
    for k in c['inputs']: used_mat[c['runner']][k] += 1

# ---- executor static analysis
src = open(ROOT / 'tools' / 'build_security_suite.py', encoding='utf-8').read()
tree = ast.parse(src)
fn = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'execute_security_case'][0]
def keys_in(nodes, var='inp'):
    ks = set()
    for node in nodes:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and sub.value.id == var and isinstance(sub.slice, ast.Constant) and isinstance(sub.slice.value, str):
                ks.add(sub.slice.value)
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == 'get' and isinstance(sub.func.value, ast.Name) and sub.func.value.id == var and sub.args and isinstance(sub.args[0], ast.Constant):
                ks.add(sub.args[0].value)
            if isinstance(sub, ast.Compare) and len(sub.ops) == 1 and isinstance(sub.ops[0], (ast.In, ast.NotIn)) and isinstance(sub.left, ast.Constant) and isinstance(sub.left.value, str) and isinstance(sub.comparators[0], ast.Name) and sub.comparators[0].id == var:
                ks.add(sub.left.value)
    return ks
exec_keys = {}; global_nodes = []
for st in fn.body:
    if isinstance(st, ast.If) and isinstance(st.test, ast.Compare) and isinstance(st.test.left, ast.Name) and st.test.left.id == 'runner':
        r = st.test.comparators[0].value
        exec_keys[r] = keys_in(st.body)
    else:
        global_nodes.append(st)
exec_global = keys_in(global_nodes)
print("executor runners:", len(exec_keys), "global verifier-config keys:", sorted(exec_global))

# ---- sets of runner names
S_doc_sec = {r for r, d in doc.items() if d['suites'] in ('Security', 'Both')}
S_doc_mat = {r for r, d in doc.items() if d['suites'] in ('Matrix', 'Both')}
print("\n== runner-name sets ==")
print("doc total", len(doc), "| doc security", len(S_doc_sec), "| doc matrix", len(S_doc_mat))
print("schema security", len(sch_sec), "| used security", len(n_sec), "| executor", len(exec_keys))
print("schema matrix", len(sch_mat), "| used matrix", len(n_mat))
for a, b, la, lb in ((S_doc_sec, set(sch_sec), 'doc-sec', 'schema-sec'), (set(sch_sec), set(n_sec), 'schema-sec', 'used-sec'),
                     (set(sch_sec), set(exec_keys), 'schema-sec', 'executor'), (S_doc_mat, set(sch_mat), 'doc-mat', 'schema-mat'),
                     (set(sch_mat), set(n_mat), 'schema-mat', 'used-mat')):
    if a != b: print(f"  {la} vs {lb}: only-{la} {sorted(a-b)} only-{lb} {sorted(b-a)}")
for i, ln in lines('vectors/RUNNERS.md'):
    for m in re.finditer(r'`?(\d+)`? runners', ln): print(f"  RUNNERS.md:{i} claims '{m.group(0)}' ::", ln[:110].replace('|', '/'))
    m = re.search(r'All (\d+) Runners', ln)
    if m: print(f"  RUNNERS.md:{i} claims '{m.group(0)}'")

print("\n== per-runner input diffs (security suite) ==")
tot = collections.Counter()
for r in sorted(set(sch_sec) | S_doc_sec):
    d = doc.get(r, dict(req=set(), opt=set(), line=None)); s = sch_sec.get(r, dict(req=set(), props=set(), closed=None))
    u = set(used_sec.get(r, {})); e = exec_keys.get(r, set()) | exec_global
    e_local = exec_keys.get(r, set())
    doc_all = d['req'] | d['opt']
    msgs = []
    if not s.get('closed'): msgs.append("schema inputs NOT closed")
    x = s['props'] - doc_all
    if x: msgs.append(f"in schema, not documented in RUNNERS.md: {sorted(x)}")
    x = doc_all - s['props']
    if x: msgs.append(f"documented in RUNNERS.md, not in schema: {sorted(x)}")
    x = u - doc_all
    if x: msgs.append(f"USED in vectors, not documented: {sorted(x)}")
    x = (s['props'] - e)
    if x: msgs.append(f"schema-accepted but NEVER read by executor: {sorted(x)} (used in vectors: {sorted(x & u)})")
    x = e_local - s['props']
    if x: msgs.append(f"read by executor but schema forbids: {sorted(x)}")
    x = e_local - doc_all
    if x: msgs.append(f"read by executor, not documented: {sorted(x)}")
    if d['req'] != s['req'] and r in doc:
        # doc 'required' may contain "(one of)" alternatives
        msgs.append(f"required differs: doc {sorted(d['req'])} schema {sorted(s['req'])}")
    miss_req = [k for k in d['req'] if used_sec.get(r, {}).get(k, 0) < n_sec.get(r, 0)]
    if miss_req and r in n_sec: msgs.append(f"doc-required but absent in some cases: { {k: (used_sec[r].get(k,0), n_sec[r]) for k in miss_req} }")
    if msgs:
        print(f"[{r}] (RUNNERS.md:{d.get('line')}, cases={n_sec.get(r,0)})")
        for m_ in msgs: print("    -", m_); tot[m_.split(':')[0]] += 1
print("\n== per-runner input diffs (matrix suite) ==")
for r in sorted(set(sch_mat) | S_doc_mat):
    d = doc.get(r, dict(req=set(), opt=set(), line=None)); s = sch_mat.get(r, dict(req=set(), props=set(), closed=None)); u = set(used_mat.get(r, {}))
    doc_all = d['req'] | d['opt']; msgs = []
    if not s.get('closed'): msgs.append("schema inputs NOT closed")
    x = s['props'] - doc_all
    if x: msgs.append(f"in matrix schema, not documented: {sorted(x)}")
    x = u - doc_all
    if x: msgs.append(f"USED in matrix vectors, not documented: {sorted(x)}")
    if msgs:
        print(f"[{r}] (cases={n_mat.get(r,0)})")
        for m_ in msgs: print("    -", m_)
print("\nsummary:", dict(tot))
