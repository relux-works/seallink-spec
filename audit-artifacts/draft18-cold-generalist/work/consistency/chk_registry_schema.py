"""Check 1: registry <-> schema, both directions. Read-only checker (prints diffs)."""
import sys, os, re, json, itertools, unicodedata
sys.path.insert(0, os.path.dirname(__file__))
from _common import *
R = registries(); S = schemas()
problems = []
def P(msg):
    problems.append(msg); print("DIFF:", msg)

# --- object types: registry vs schema `type` consts, and schema links
def collect_type_consts(node, out):
    if isinstance(node, dict):
        t = node.get('properties', {}).get('type') if isinstance(node.get('properties'), dict) else None
        if isinstance(t, dict) and isinstance(t.get('const'), str) and t['const'].startswith('seallink-'):
            out.add(t['const'])
        for v in node.values(): collect_type_consts(v, out)
    elif isinstance(node, list):
        for v in node: collect_type_consts(v, out)
schema_types = set()
for p, d in S.items():
    if 'runner-contract' in p or 'chainview' in p: continue
    collect_type_consts(d, schema_types)
reg_types = {t['type']: t for t in R['object-types.json']['types']}
print("object types: registry", len(reg_types), "schema consts", len(schema_types))
for t in sorted(set(reg_types) - schema_types): P(f"registry type {t} has no schema const")
for t in sorted(schema_types - set(reg_types)): P(f"schema type const {t} not in registry")
def deref(doc, node, depth=0):
    while isinstance(node, dict) and '$ref' in node and node['$ref'].startswith('#') and depth < 10:
        node = resolve_pointer(doc, node['$ref']); depth += 1
    return node
for t, row in reg_types.items():
    path, _, ptr = row['schema'].partition('#')
    if path not in S: P(f"{t}: schema file {path} missing"); continue
    try: node = resolve_pointer(S[path], ptr)
    except Exception as e: P(f"{t}: pointer {ptr} unresolved in {path}: {e}"); continue
    found = set(); collect_type_consts(node, found)
    # follow one level of local refs (payload: {$ref})
    def follow(n, seen):
        if isinstance(n, dict):
            if '$ref' in n and n['$ref'].startswith('#') and n['$ref'] not in seen:
                seen.add(n['$ref']); tgt = resolve_pointer(S[path], n['$ref']); collect_type_consts(tgt, found); follow(tgt, seen)
            for v in n.values(): follow(v, seen)
        elif isinstance(n, list):
            for v in n: follow(v, seen)
    follow(node, set())
    if t not in found: P(f"{t}: linked schema {row['schema']} does not const-pin type (found {sorted(found)})")
    # signed <-> has payload+sigs envelope
    props = set()
    def envprops(n, seen):
        if isinstance(n, dict):
            if isinstance(n.get('properties'), dict): props.update(n['properties'].keys())
            for k in ('oneOf', 'allOf', 'anyOf'):
                for b in n.get(k, []): envprops(deref(S[path], b), seen)
    envprops(deref(S[path], node), set())
    is_env = 'payload' in props and ('sigs' in props or 'signatures' in props or 'device_sigs' in props or 'sig' in props)
    if bool(row['signed']) != bool(is_env) :
        print(f"  note: {t}: signed={row['signed']} top-level props={sorted(props)[:12]}")
    if row['signed'] and 'signer_roles' not in row: P(f"{t}: signed but no signer_roles")
    if not row['signed'] and 'auth_mechanism' not in row: P(f"{t}: unsigned but no auth_mechanism")

# --- signer_roles <-> key-roles
roles = {r['role']: r for r in R['key-roles.json']['roles']}
print("key roles:", len(roles), sorted(roles))
for t, row in reg_types.items():
    for sr in row.get('signer_roles', []):
        if sr not in roles: P(f"{t}: signer_role {sr} not in key-roles.json")
        else:
            ops = roles[sr]['allowed_operations']
            if not any(t in op for op in ops): P(f"{t}: signer_role {sr} allowed_operations does not mention {t}: {ops}")
for rname, r in roles.items():
    for op in r['allowed_operations'] + r['forbidden_operations']:
        for m in re.findall(r'seallink-[a-z0-9-]+/1', op):
            if m not in reg_types and m not in R['object-types.json']['reserved_internal_domains']:
                P(f"key-role {rname} op mentions unregistered type {m}")
    for op in r['allowed_operations']:
        for m in re.findall(r'seallink-[a-z0-9-]+/1', op):
            if m in reg_types and reg_types[m].get('signed') and rname not in reg_types[m].get('signer_roles', []):
                print(f"  note: key-role {rname} allowed op '{op}' but {m}.signer_roles={reg_types[m].get('signer_roles')}")

# --- refusal codes used in schemas
codes = {c['code']: c for c in R['refusal-codes.json']['codes']}
closure_codes = {c for c, v in codes.items() if v['creates_closure']}
cause = S['schemas/invocation.schema.json']['$defs']['JournalEntry']['oneOf'][0]['properties']['body']['properties']['cause']['enum']
print("closure cause enum:", cause)
print("registry creates_closure:", sorted(closure_codes))
for c in cause:
    if c not in codes: P(f"JournalEntry closure cause {c} is not a registered refusal code")
for c in sorted(closure_codes - set(cause)): P(f"registry closing code {c} missing from JournalEntry closure cause enum")
for c in sorted(set(cause) & set(codes)):
    if not codes[c]['creates_closure']: P(f"closure cause {c} registered with creates_closure=false")

# --- service types
st_pat = S['schemas/common.schema.json']['$defs']['ServiceTypeStr']['pattern']
m = re.match(r'^\^\((.*)\|\[a-z0-9-\]\+', st_pat)
st_schema = set(m.group(1).split('|'))
st_reg = {s['service_type'] for s in R['service-types.json']['standard_types']}
print("service types: registry", len(st_reg), "schema", len(st_schema))
if st_schema != st_reg: P(f"service types differ: reg-only {st_reg-st_schema} schema-only {st_schema-st_reg}")
custom = R['service-types.json']['custom_namespace_regex']
if custom.strip('^$') not in st_pat: P("custom service namespace regex not embedded in ServiceTypeStr")

# --- actions
act_re = re.compile(S['schemas/common.schema.json']['$defs']['ActionStr']['pattern'])
for a in R['actions.json']['actions']:
    if not act_re.match(a['action']): P(f"action {a['action']} violates ActionStr")
    if a['service_type'] not in st_reg: P(f"action {a['action']} service_type unregistered")
    for key in ('args_schema', 'result_schema'):
        path, _, ptr = a[key].partition('#')
        try: node = resolve_pointer(S[path], ptr)
        except Exception as e: P(f"action {a['action']} {key} unresolved: {e}"); continue
    if not (ROOT / a['profile']).exists(): P(f"action profile file missing {a['profile']}")
    for q in a['required_quotas']:
        kinds = {k['kind']: k for k in R['constraints.json']['standard_quota_kinds']}
        if q['kind'] not in kinds: P(f"action {a['action']} quota kind {q['kind']} unregistered")
        elif q['unit'] not in kinds[q['kind']]['units']: P(f"action {a['action']} quota unit {q['unit']} not in {kinds[q['kind']]['units']}")
    preds = {p['op'] for p in R['constraints.json']['predicates']}
    for arg, ops in a['allowed_where_predicates'].items():
        for op in ops:
            if op not in preds: P(f"action {a['action']} where {arg} op {op} unregistered")
        # arg exists in args schema?
        path, _, ptr = a['args_schema'].partition('#')
        node = resolve_pointer(S[path], ptr)
        if arg not in node.get('properties', {}): P(f"action {a['action']} allowed_where_predicates arg '{arg}' not a property of {a['args_schema']} (props={sorted(node.get('properties', {}))})")
    if a['guardian_event_class'] not in S['schemas/common.schema.json']['$defs']['GuardianEventClass']['enum']: P(f"action {a['action']} event class")
    st = [s for s in R['service-types.json']['standard_types'] if s['service_type'] == a['service_type']][0]
    if a['allows_executor_ref'] and not st['supports_executor_ref']: P(f"action {a['action']} allows_executor_ref but service type forbids")
print("actions:", len(R['actions.json']['actions']))

# --- predicates
pred_schema = {b['required'][0] for b in S['schemas/common.schema.json']['$defs']['ConstraintPredicate']['oneOf']}
pred_reg = {p['op'] for p in R['constraints.json']['predicates']}
print("predicates: registry", sorted(pred_reg), "schema", sorted(pred_schema))
if pred_schema != pred_reg: P("predicate sets differ")
# quota windows
qw_schema = S['schemas/common.schema.json']['$defs']['Quota']['properties']['window']['pattern']
for w in R['constraints.json']['quota_windows']:
    if w['pattern'].strip('^$') not in qw_schema: P(f"quota window {w['pattern']} not in schema pattern {qw_schema}")
qk = re.compile(S['schemas/common.schema.json']['$defs']['QuotaKindStr']['pattern'])
for k in R['constraints.json']['standard_quota_kinds']:
    if not qk.match(k['kind']): P(f"quota kind {k['kind']} violates QuotaKindStr")
print("quota kinds:", [k['kind'] for k in R['constraints.json']['standard_quota_kinds']])

# --- artifact schemes
ai = S['schemas/log.schema.json']['$defs']['ArtifactIdentity']['oneOf']
sch_schema = {ai[0]['properties']['scheme']['const']} | set(ai[1]['properties']['scheme']['enum'])
sch_reg = {s['scheme'] for s in R['artifact-schemes.json']['schemes']}
print("artifact schemes: registry", sorted(sch_reg), "schema", sorted(sch_schema))
if sch_reg != sch_schema: P("artifact scheme sets differ")
fx = [s for s in R['artifact-schemes.json']['schemes'] if s['scheme'] == 'fsverity-sha256'][0]['fixed_params']
sp = {k: v.get('const') for k, v in ai[0]['properties']['params']['properties'].items()}
if fx != sp: P(f"fsverity fixed_params differ: registry {fx} schema {sp}")
print("ArtifactIdentity branch1 keys:", json.dumps(ai[1])[:900])

# --- crypto algorithms
algs = {a['id']: a for a in R['crypto-algorithms.json']['algorithms']}
print("crypto algs:", [(a['id'], a['status'], a.get('module')) for a in R['crypto-algorithms.json']['algorithms']])
cm = S['schemas/common.schema.json']['$defs']
inv = S['schemas/invocation.schema.json']['$defs']
man = S['schemas/manifest.schema.json']['$defs']
for label, enum in (("DeviceKeyCore.alg", cm['DeviceKeyCore']['properties']['alg']['enum']),
                    ("DeviceThresholdPolicy.alg", cm['DeviceThresholdPolicy']['properties']['alg']['enum']),
                    ("AuthChallenge.auth_alg", inv['AuthChallenge']['properties']['payload']['properties']['auth_alg']['enum']),
                    ("AuthUpgrade.auth_alg", inv['AuthUpgrade']['properties']['payload']['properties']['auth_alg']['enum']),
                    ("TransportBindingSubject.key_alg", man['TransportBindingSubject']['properties']['key_alg']['enum'])):
    for a in enum:
        if a not in algs: P(f"{label} alg {a} not in crypto registry")
        elif algs[a]['status'] not in ('mti_v1', 'optional_module', 'active', 'decided'): print(f"  note: {label} {a} status={algs[a]['status']}")
    print("  ", label, enum)

# --- locator schemes
print("locator allowed:", [(s['scheme'], s['status']) for s in R['locator-schemes.json']['allowed_schemes']])
print("locator forbidden:", R['locator-schemes.json']['forbidden_schemes'])
loc_re = re.compile(cm['LocatorUri']['pattern'])
print("max_uri_length registry", R['locator-schemes.json']['syntax_invariants']['max_uri_length'], "schema maxLength", cm['LocatorUri']['maxLength'], cm['HttpsUri']['maxLength'], cm['RelayUri']['maxLength'])

# --- opreturn
op = R['opreturn-actions.json']
codes_hex = [a['code'] for a in op['actions']]
print("opreturn actions:", len(codes_hex), codes_hex[0], codes_hex[-1], "non-reserved:", sum(1 for a in op['actions'] if a['status'] != 'reserved'))
locs = {l['code']: l for l in op['locator_types']}
for a in op['actions']:
    for l in a['allowed_locators']:
        if l not in locs: P(f"opreturn {a['code']} locator {l} unregistered")
    for m in re.findall(r'seallink-[a-z0-9-]+/1', a['commitment'] + ' ' + a['description']):
        if m not in reg_types: P(f"opreturn {a['code']} mentions unregistered type {m}")
    if a['owning_spec'] not in ('SPEC-02','SPEC-04','SPEC-05','SPEC-06'): P(f"opreturn {a['code']} owning_spec {a['owning_spec']}")
for l in op['locator_types']:
    exp = 8 + 1 + 32 + 1 + l['pointer_bytes']
    if l['standard_script_bytes'] != exp: P(f"locator {l['code']} script bytes {l['standard_script_bytes']} != {exp}")
print()
print("TOTAL DIFFS:", len(problems))
