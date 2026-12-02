"""Independent Draft 2020-12 validation of every runner-dispatched case and every chain snapshot.
Read-only. Prints counts; exit 0 always (this is a checker, not a PoC)."""
import sys, json, time, collections
sys.path.insert(0, __import__('os').path.dirname(__file__))
from _common import *
from jsonschema import Draft202012Validator

reg, by_id = make_validator_registry()
rc = schemas()['schemas/runner-contract.schema.json']
cv = schemas()['conformance/schemas/chainview.schema.json']
# metaschema check of all schemas
for p, d in schemas().items():
    Draft202012Validator.check_schema(d)
print("metaschema: all", len(schemas()), "schemas valid Draft 2020-12")

def V(ref):
    return Draft202012Validator({"$ref": ref}, registry=reg)

t = time.time()
sec = load('vectors/security-conformance.json')
mat = load('vectors/refusal-coverage-matrix.json')
vdoc_s = V(rc['$id'] + '#/$defs/SecurityCase')
vdoc_m = V(rc['$id'] + '#/$defs/MatrixCase')
bad = 0
for c in sec['cases']:
    errs = list(vdoc_s.iter_errors(c))
    if errs:
        bad += 1
        print("SEC FAIL", c['id'], errs[0].message[:200], list(errs[0].absolute_path)[:6])
print("security cases:", len(sec['cases']), "invalid:", bad, "t=%.1fs" % (time.time() - t))
bad = 0
for c in mat['cases']:
    errs = list(vdoc_m.iter_errors(c))
    if errs:
        bad += 1
        print("MAT FAIL", c['code'], errs[0].message[:200])
print("matrix cases:", len(mat['cases']), "invalid:", bad)
# envelope-level
for name, doc, ref in (("security", sec, '#/$defs/SecurityConformanceDocument'), ("matrix", mat, '#/$defs/RefusalMatrixDocument')):
    shell = dict(doc); shell['cases'] = doc['cases'][:1]
    print(name, "document envelope errors:", [e.message[:120] for e in V(rc['$id'] + ref).iter_errors(shell)])

# chain snapshots
vchain = V(cv['$id'])
def find_chains(node, path, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ('chain', 'chain_state', 'initial_chain_state', 'ledger_state') and isinstance(v, dict):
                out.append((path + '/' + k, v))
            find_chains(v, path + '/' + k, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            find_chains(v, path + '/' + str(i), out)
tot = 0; badc = collections.Counter(); examples = {}
for label, cases, key in (("sec", sec['cases'], 'id'), ("mat", mat['cases'], 'code')):
    for c in cases:
        out = []
        find_chains(c['inputs'], '', out)
        for p, ch in out:
            tot += 1
            errs = list(vchain.iter_errors(ch))
            if errs:
                badc[label] += 1
                examples.setdefault(label, []).append((c[key], p, errs[0].message[:160], list(errs[0].absolute_path)[:5]))
print("chain snapshots found:", tot, "invalid:", dict(badc))
for label, ex in examples.items():
    for e in ex[:15]:
        print("  ", label, e)
print("total t=%.1fs" % (time.time() - t))
