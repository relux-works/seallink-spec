"""(copied read-only from the draft.21 audit E3 slice; clean-room helper)"""
"""Draft 2020-12 validation helper over the normative schemas/ directory (no implementation code)."""
import json, glob, os
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

def registry(root='.'):
    reg = Registry()
    for f in glob.glob(os.path.join(root, 'schemas/*.schema.json')) + [os.path.join(root, 'conformance/schemas/chainview.schema.json'), os.path.join(root, 'conformance/schemas/independent-verification.schema.json')]:
        s = json.load(open(f, encoding='utf-8'))
        r = Resource.from_contents(s)
        reg = reg.with_resource(uri=s['$id'], resource=r)
    return reg

def object_types(root='.'):
    d = json.load(open(os.path.join(root, 'registry/object-types.json')))
    return {t['type']: t for t in d['types']}

def validator_for_type(typ, root='.', reg=None):
    ot = object_types(root)[typ]
    file_, _, frag = ot['schema'].partition('#')
    s = json.load(open(os.path.join(root, file_)))
    reg = reg or registry(root)
    return Draft202012Validator({'$ref': s['$id'] + ('#' + frag if frag else '')}, registry=reg)

def errors(typ, obj, root='.'):
    v = validator_for_type(typ, root)
    return sorted({(('/'.join(str(p) for p in e.absolute_path)) or '<root>') + ': ' + e.message[:160] for e in v.iter_errors(obj)})
