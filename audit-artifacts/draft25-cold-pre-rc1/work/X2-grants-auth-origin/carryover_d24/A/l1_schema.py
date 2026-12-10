import json, glob, os
import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
def registry():
    res = []
    for f in glob.glob('schemas/*.schema.json') + glob.glob('conformance/schemas/*.schema.json'):
        s = json.load(open(f))
        r = Resource.from_contents(s, default_specification=DRAFT202012)
        res.append((s['$id'], r))
        res.append((os.path.basename(f), r))
    return Registry().with_resources(res)
REG = registry()
def validator(schema_file, defname):
    s = json.load(open(schema_file))
    sub = {'$ref': s['$id'] + '#/$defs/' + defname}
    return jsonschema.Draft202012Validator(sub, registry=REG)
