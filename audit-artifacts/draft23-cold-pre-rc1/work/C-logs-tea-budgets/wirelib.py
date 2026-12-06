# Copied from draft.21 audit artifact B-wire-maxima/wirelib.py (read-only source) for slice C (draft.22); schemas unchanged except TEA.ancestor_log_ids.
"""Shared helpers for slice B (wire feasibility at protocol maxima).

Pure-stdlib + jsonschema/referencing.  Deterministic.  No network.
Run PoCs from the repo root with the venv python, e.g.
  /tmp/claude-1001/s/447856876254/scratchpad/venv312/bin/python \
      audit-artifacts/draft21-cold-pre-rc1/work/B-wire-maxima/poc_logfraud_64x32of32.py

Only the normative corpus is read: schemas/*.schema.json and registry/object-types.json.
"""
import hashlib
import json
import os
import sys

REPO = os.path.abspath(os.getcwd())
if not os.path.isfile(os.path.join(REPO, "registry", "object-types.json")):
    # allow running from elsewhere: walk up from this file
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    if os.path.isfile(os.path.join(cand, "registry", "object-types.json")):
        REPO = cand
WORKDIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- registry/schemas
with open(os.path.join(REPO, "registry", "object-types.json"), encoding="utf-8") as _f:
    OBJECT_TYPES = {t["type"]: t for t in json.load(_f)["types"]}

SCHEMAS = {}
for _fn in sorted(os.listdir(os.path.join(REPO, "schemas"))):
    if _fn.endswith(".schema.json"):
        with open(os.path.join(REPO, "schemas", _fn), encoding="utf-8") as _f:
            SCHEMAS[_fn] = json.load(_f)

_VALIDATORS = {}


def _registry():
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for fn, s in SCHEMAS.items():
        res.append((s["$id"], Resource.from_contents(s, default_specification=DRAFT202012)))
    return Registry().with_resources(res)


def validator_for_target(target):
    """target like 'schemas/log.schema.json#/$defs/LogFraudProof'."""
    if target in _VALIDATORS:
        return _VALIDATORS[target]
    from jsonschema import Draft202012Validator
    fn, _, frag = target.partition("#")
    sid = SCHEMAS[os.path.basename(fn)]["$id"]
    uri = sid + ("#" + frag if frag else "")
    v = Draft202012Validator({"$ref": uri}, registry=_registry())
    _VALIDATORS[target] = v
    return v


def validator_for_type(type_str):
    return validator_for_target(OBJECT_TYPES[type_str]["schema"])


def schema_errors(obj, type_str=None, target=None):
    v = validator_for_type(type_str) if type_str else validator_for_target(target)
    errs = sorted(v.iter_errors(obj), key=lambda e: list(e.absolute_path))
    return [f"{list(e.absolute_path)[:6]}: {e.message[:160]}" for e in errs]


# ---------------------------------------------------------------- Restricted JCS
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
            raise ValueError("control char not allowed in Restricted JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    """Restricted RFC 8785 JCS (SPEC-01 SL-WIRE-006): no whitespace, UTF-16 key order,
    integers only, literal UTF-8 strings with only \\" \\\\ \\n escapes."""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        raise ValueError("null forbidden (SL-WIRE-004)")
    if isinstance(v, int):
        if v < 0 or v > 9007199254740991:
            raise ValueError("uint53 only")
        return str(v)
    if isinstance(v, float):
        raise ValueError("floats forbidden")
    if isinstance(v, str):
        return _jcs_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise TypeError(type(v))


def jcs_bytes(v):
    return jcs(v).encode("utf-8")


def size(v):
    return len(jcs_bytes(v))


def depth(v, d=1):
    if isinstance(v, dict):
        return max([d] + [depth(x, d + 1) for x in v.values() if isinstance(x, (dict, list))])
    if isinstance(v, list):
        return max([d] + [depth(x, d + 1) for x in v if isinstance(x, (dict, list))])
    return d - 1


def json_depth(v):
    """SPEC-01 SL-WIRE-001: root object depth 1; each nested container +1."""
    def rec(x, d):
        m = d
        if isinstance(x, dict):
            for y in x.values():
                if isinstance(y, (dict, list)):
                    m = max(m, rec(y, d + 1))
        elif isinstance(x, list):
            for y in x:
                if isinstance(y, (dict, list)):
                    m = max(m, rec(y, d + 1))
        return m
    return rec(v, 1)


# ---------------------------------------------------------------- deterministic material
def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.hexdigest()


def hex64(tag, i=0):
    return H("hex64", tag, i)


def hexn(tag, nhex):
    out = ""
    i = 0
    while len(out) < nhex:
        out += H("hexn", tag, i)
        i += 1
    return out[:nhex]


def xonly(tag, i):
    return H("xonly", tag, i)


def compressed(tag, i):
    return "02" + H("cpk", tag, i)


def sig128(tag, i):
    return H("sig-a", tag, i) + H("sig-b", tag, i)


def name_str(n, tag="n"):
    """Valid NameStr (^[a-z0-9][a-z0-9./_-]{0,254}$) of exact length n."""
    base = "id/" + tag
    s = (base + "x" * 300)[:n]
    return s


def outpoint(tag, vout):
    return {"txid": hex64("op-" + tag), "vout": vout}


# ---------------------------------------------------------------- policies
def threshold_policy(tag, n, m=None):
    pks = sorted(xonly(tag, i) for i in range(n))
    return {"m": n if m is None else m, "pks": pks}


def signature_set(tag, n, m=None, nsigs=None):
    pol = threshold_policy(tag, n, m)
    k = pol["m"] if nsigs is None else nsigs
    sigs = [{"pk": pk, "sig": sig128(tag, j)} for j, pk in enumerate(pol["pks"][:k])]
    return {"policy": pol, "sigs": sigs}


def p2wpkh_policy(tag):
    return {"kind": "key", "pk": compressed(tag, 0)}


def multisig_policy(tag, n, m=None):
    pks = sorted(compressed(tag, i) for i in range(n))
    return {"kind": "multisig", "m": n if m is None else m, "pks": pks}


def owner_policy(kind, tag):
    if kind == "key":
        return p2wpkh_policy(tag)
    if kind == "ms15":
        return multisig_policy(tag, 15)
    if kind == "ms2of3":
        return multisig_policy(tag, 3, 2)
    raise ValueError(kind)


# ---------------------------------------------------------------- log objects (schemas/log.schema.json)
class Prof:
    """Size profile for log objects."""

    def __init__(self, name_len=255, owner="ms15", role_n=32, seal="ms15", network="main",
                 smt_siblings=256, batch_steps=16, ckpt_hashes=12, cons_hashes=None,
                 seq=4096, vout_reg=111111):
        self.name_len = name_len
        self.owner = owner
        self.role_n = role_n
        self.seal = seal
        self.network = network
        self.smt_siblings = smt_siblings
        self.batch_steps = batch_steps
        self.ckpt_hashes = ckpt_hashes
        self.cons_hashes = cons_hashes
        self.seq = seq
        self.vout_reg = vout_reg

    def describe(self):
        return dict(name_len=self.name_len, owner_policy=self.owner, role_policy_n=self.role_n,
                    seal_policy=self.seal, network=self.network, smt_siblings=self.smt_siblings,
                    batch_steps=self.batch_steps, checkpoints_proof_hashes=self.ckpt_hashes,
                    consistency_hashes=self.cons_hashes, seq=self.seq, reg_vout=self.vout_reg)


def issuer_pin(p, tag="issuer"):
    return {
        "name": name_str(p.name_len, "notary"),
        "registration": outpoint(tag + "-reg", p.vout_reg),
        "owner_policy": owner_policy(p.owner, tag + "-own"),
        "role_policy": threshold_policy(tag + "-role", p.role_n),
    }


def seal_policy(p, tag):
    if p.seal == "key":
        return p2wpkh_policy(tag)
    if p.seal == "ms15":
        return multisig_policy(tag, 15)
    raise ValueError(p.seal)


def log_checkpoint(p, tag, log_tag="L", seq=None, terminal=False, handover=True, predecessor=True,
                   seq1_with_pred=False):
    """seallink-log-checkpoint/1 envelope at maximal honest size for profile p."""
    s = p.seq if seq is None else seq
    if not terminal and s >= 4096:
        s = 4095  # SPEC-05 §6: seq == 4096 MUST be terminal (same digit count, size unchanged)
    pl = {
        "type": "seallink-log-checkpoint/1",
        "network": p.network,
        "genesis": hex64("genesis"),
        "role": "release",  # longest LogRole enum value
        "issuer": issuer_pin(p),
        "log_id": hex64("log", log_tag),
        "genesis_seal_outpoint": outpoint("gso-" + log_tag, 1 if predecessor else p.vout_reg),
        "seq": s,
        "prev_log_outpoint": outpoint("plo-" + tag, 1),
        "terminal": terminal,
        "batch_count": 65536,
        "cumulative_entries_count": 268435456,
        "batch_root": hex64("br", tag),
        "denials_root": hex64("dr", tag),
        "checkpoints_root": hex64("cr", tag),
    }
    if s >= 2:
        pl["prev_checkpoint_id"] = hex64("pcid", tag)
        if predecessor:
            pl["predecessor_log_id"] = hex64("predlog", log_tag)
    else:
        if predecessor:
            pl["predecessor_log_id"] = hex64("predlog", log_tag)
            pl["predecessor_terminal_denials_root"] = hex64("ptdr", log_tag)
    if terminal:
        if handover:
            pl["handover_next_vout"] = 1
            pl["handover_next_policy"] = seal_policy(p, "ho-" + tag)
    else:
        pl["next_log_vout"] = 1
        pl["next_log_policy"] = seal_policy(p, "nl-" + tag)
    return {"payload": pl, "signatures": signature_set("issuer-role", p.role_n)}


def log_revocation(p, tag, state_seq=2**52):
    pl = {
        "type": "seallink-log-revocation/1",
        "network": p.network,
        "genesis": hex64("genesis"),
        "role": "release",
        "issuer": issuer_pin(p),
        "log_id": hex64("log", "L"),
        "denial_key": "rel:" + hex64("denied", tag) + "|*",
        "state_seq": state_seq,
        "reason_code": "r" * 64,
        "issued_at": 4102444800,
    }
    if state_seq >= 2:
        pl["prev_record_id"] = hex64("prev-rec", tag)
    return {"payload": pl, "signatures": signature_set("issuer-role", p.role_n)}


def log_reinstatement(p, tag, state_seq=2**52):
    pl = {
        "type": "seallink-log-reinstatement/1",
        "network": p.network,
        "genesis": hex64("genesis"),
        "role": "release",
        "issuer": issuer_pin(p),
        "log_id": hex64("log", "L"),
        "denial_key": "rel:" + hex64("denied", tag) + "|*",
        "state_seq": state_seq,
        "prev_record_id": hex64("prev-rec", tag),
        "reason_code": "r" * 64,
        "issued_at": 4102444800,
    }
    return {"payload": pl, "signatures": signature_set("issuer-role", p.role_n)}


def smt_proof(p, tag, state="absent", nsib=None):
    n = p.smt_siblings if nsib is None else nsib
    sp = {
        "root": hex64("smt-root", tag),
        "key_str": "rel:" + hex64("denied", "x") + "|*",
        "state": state,
        "bitmap_hex": hex64("bitmap", tag),
        "siblings": [hex64("sib-" + tag, i) for i in range(n)],
    }
    if state == "included":
        sp["value"] = hex64("smt-val", tag)
    return sp


def batch_proof(p, tag, steps=None):
    n = p.batch_steps if steps is None else steps
    return {"root": hex64("bp-root", tag), "leaf_digest": hex64("bp-leaf", tag),
            "steps": [{"side": "L" if i % 2 else "R", "hash": hex64("bp-" + tag, i)} for i in range(n)]}


def inclusion_proof(p, tag, nh=None):
    n = p.ckpt_hashes if nh is None else nh
    return {"leaf_index": 4094, "tree_size": 4095, "hashes": [hex64("ip-" + tag, i) for i in range(n)]}


def consistency_proof(p, tag, nh=None):
    n = (p.cons_hashes if p.cons_hashes is not None else p.ckpt_hashes) if nh is None else nh
    return {"first": 4094, "second": 4095, "hashes": [hex64("cp-" + tag, i) for i in range(n)]}


def predecessor_hop(p, k, extras="none"):
    """PredecessorTerminalCheckpoint for handover log L_k (terminal, with handover).
    extras: 'none' (cold verifier), 'catchup' (head_inclusion+head_consistency),
            'reorg' (reorg_prev_* incl. consistency), 'schemamax' (everything at schema max)."""
    lt = f"L{k}"
    hop = {"checkpoint": log_checkpoint(p, "term-" + lt, log_tag=lt, terminal=True, handover=True,
                                        predecessor=(k > 0)),
           "checkpoint_txid": hex64("term-txid", lt)}
    if extras in ("catchup", "schemamax"):
        nh = 64 if extras == "schemamax" else None
        hop["head_inclusion_proof"] = inclusion_proof(p, "hip-" + lt, nh)
        hop["head_consistency_proof"] = consistency_proof(p, "hcp-" + lt, nh)
    if extras in ("reorg", "schemamax"):
        nh = 64 if extras == "schemamax" else None
        hop["reorg_prev_checkpoint"] = log_checkpoint(p, "reorg-" + lt, log_tag=lt, terminal=False,
                                                      predecessor=(k > 0))
        hop["reorg_prev_checkpoint_txid"] = hex64("reorg-txid", lt)
        hop["reorg_prev_checkpoints_proof"] = inclusion_proof(p, "rpp-" + lt, nh)
        hop["reorg_prev_consistency_proof"] = consistency_proof(p, "rpc-" + lt, nh)
    return hop


def predecessor_chain(p, hops, extras="none"):
    # newest-to-oldest: [0] = L_{hops-1} (immediate predecessor) ... [-1] = L_0 (root)
    return [predecessor_hop(p, hops - 1 - i, extras) for i in range(hops)]


def state_record_inclusion(p, tag):
    return {"checkpoint": log_checkpoint(p, "intro-" + tag, log_tag="L64"),
            "checkpoint_txid": hex64("intro-txid", tag),
            "batch_proof": batch_proof(p, "intro-" + tag),
            "checkpoints_proof": inclusion_proof(p, "intro-" + tag)}


def fraud_common(p):
    return {"type": "seallink-log-fraud/1", "network": p.network, "genesis": hex64("genesis"),
            "role": "release", "log_id": hex64("log", "L64"),
            "genesis_seal_outpoint": outpoint("gso-L64", 1),
            "predecessor_log_id": hex64("log", "L63")}


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")


def result(confirmed, reason):
    print(("RESULT: CONFIRMED" if confirmed else "RESULT: NOT-CONFIRMED") + " -- " + reason)
    sys.exit(0 if confirmed else 1)
