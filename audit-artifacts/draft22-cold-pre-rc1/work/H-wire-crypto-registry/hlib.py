"""Slice H (wire / crypto / registry) shared helpers -- CLEAN-ROOM.

Reads ONLY the 41-file normative corpus (spec/, schemas/, registry/, decided profiles,
conformance/schemas/, CONFORMANCE.md, OPEN-QUESTIONS.md, vectors/RUNNERS.md) plus vectors/*.json.
Never imports or reads tools/*.py.  Pure stdlib + jsonschema/referencing (venv).

Run every script from the repo root with the venv python.
"""
import hashlib
import json
import os
import re
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
assert os.path.isfile(os.path.join(REPO, "registry", "object-types.json")), REPO
LOGDIR = os.path.join(HERE, "logs")
os.makedirs(LOGDIR, exist_ok=True)

RELEASE = "1.0.0-draft.22"
ID_PREFIX = "https://seallink.org/releases/v" + RELEASE + "/"

# --------------------------------------------------------------------------- corpus
SPEC_MD = ["spec/SPEC-0%d-%s.md" % (i, n) for i, n in enumerate([
    "architecture", "wire-and-crypto", "ledger-and-names", "identity-and-custody",
    "origin-and-guardianship", "contracts-and-credentials", "grants-and-delegation",
    "services-and-portability"])]
PROFILE_MD = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
OTHER_MD = ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
SCHEMAS = sorted("schemas/" + f for f in os.listdir(os.path.join(REPO, "schemas")) if f.endswith(".schema.json"))
CONF_SCHEMAS = ["conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json"]
REGISTRIES = sorted("registry/" + f for f in os.listdir(os.path.join(REPO, "registry")) if f.endswith(".json"))
CORPUS = SPEC_MD + SCHEMAS + REGISTRIES + PROFILE_MD + CONF_SCHEMAS + OTHER_MD
MD_FILES = SPEC_MD + PROFILE_MD + OTHER_MD
ALL_SCHEMAS = SCHEMAS + CONF_SCHEMAS
VECTOR_FILES = sorted("vectors/" + f for f in os.listdir(os.path.join(REPO, "vectors")) if f.endswith(".json"))


def rp(rel):
    return os.path.join(REPO, rel)


def read_text(rel):
    with open(rp(rel), encoding="utf-8") as f:
        return f.read()


def load_json(rel):
    with open(rp(rel), encoding="utf-8") as f:
        return json.load(f)


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


# --------------------------------------------------------------------------- schemas
_SCHEMA_DOCS = None


def schema_docs():
    global _SCHEMA_DOCS
    if _SCHEMA_DOCS is None:
        _SCHEMA_DOCS = {rel: load_json(rel) for rel in ALL_SCHEMAS}
    return _SCHEMA_DOCS


_REG = None


def registry():
    """Offline referencing.Registry over all 17 corpus schemas keyed by their root $id."""
    global _REG
    if _REG is None:
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
        res = [(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012))
               for d in schema_docs().values()]
        _REG = Registry().with_resources(res)
    return _REG


_VALS = {}


def validator(target):
    """target: 'schemas/x.schema.json[#/$defs/Y]' (corpus-relative path) -> Draft202012Validator."""
    if target in _VALS:
        return _VALS[target]
    from jsonschema import Draft202012Validator
    path, _, frag = target.partition("#")
    sid = schema_docs()[path]["$id"]
    v = Draft202012Validator({"$ref": sid + ("#" + frag if frag else "")}, registry=registry(),
                             format_checker=None)
    _VALS[target] = v
    return v


OBJECT_TYPES = {t["type"]: t for t in load_json("registry/object-types.json")["types"]}


def schema_errors(obj, type_str=None, target=None):
    v = validator(OBJECT_TYPES[type_str]["schema"] if type_str else target)
    return sorted((list(e.absolute_path), e.message[:200]) for e in v.iter_errors(obj))


# --------------------------------------------------------------------------- Restricted JCS serializer
def _jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch == '\n':
            out.append('\\n')
        elif o < 0x20:
            raise ValueError("control char < 0x20 not representable in Restricted JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(k):
    return k.encode("utf-16-be")


def jcs(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        raise ValueError("null forbidden")
    if isinstance(v, int):
        if v < 0 or v > 9007199254740991:
            raise ValueError("uint53 only")
        return str(v)
    if isinstance(v, float):
        raise ValueError("float forbidden")
    if isinstance(v, str):
        return _jcs_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(v[k]) for k in sorted(v, key=_utf16_key)) + "}"
    raise TypeError(type(v))


def jcs_bytes(v):
    return jcs(v).encode("utf-8")


def size(v):
    return len(jcs_bytes(v))


# --------------------------------------------------------------------------- hashes (SPEC-01 SL-WIRE-011 / SL-WIRE-014)
def sha256(b):
    return hashlib.sha256(b).digest()


def h_tag(tag, msg):
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


def object_id(obj):
    """SL-WIRE-011.1: SHA256(payload_bytes); payload_bytes = JCS(payload) for signed objects, else full doc."""
    pl = obj["payload"] if isinstance(obj, dict) and "payload" in obj else obj
    return sha256(jcs_bytes(pl)).hex()


def signing_digest(obj):
    pl = obj["payload"] if "payload" in obj else obj
    return h_tag(pl["type"], jcs_bytes(pl))


def content_addr(obj):
    return sha256(jcs_bytes(obj)).hex()


def clause_commit(salt32, body_bytes):
    return h_tag("seallink-clause/1", salt32 + body_bytes)


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True, ensure_ascii=False)
        f.write("\n")


def result(confirmed, reason):
    print(("RESULT: CONFIRMED" if confirmed else "RESULT: NOT-CONFIRMED") + " -- " + reason)
    sys.exit(0 if confirmed else 1)
