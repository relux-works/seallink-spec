#!/usr/bin/env python3
"""Slice W task 2c (empirical): for every registered object type, take schema-valid instances found in the vectors
(up to 60 distinct shapes per type, keyed by statement_kind / command / kind / credential_kind / details kind), inject an
unknown member "zz_unknown_member": true into EVERY nested JSON object of the instance (one injection at a time) and
re-validate against the registry schema of the type.  An injection that still validates marks an OPEN position.
Positions inside the SPEC-01:224 user-keyed opaque maps (claims, claim_commitments, identity_commitments, params,
arguments, where, avatars) and the name-value root are expected to be open and are reported separately.
Third-party jsonschema only; no implementation code.  Output: survey_closedness_empirical.json + stdout.
"""
import copy
import json
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402

OPAQUE = {"claims", "claim_commitments", "identity_commitments", "params", "arguments", "where", "avatars"}
FILES = ["vectors/security-conformance.json", "vectors/refusal-coverage-matrix.json", "vectors/constraints-and-schemas.json",
         "vectors/wire-jcs-and-hashes.json", "vectors/ledger-scripts-and-opreturn.json",
         "vectors/trace-01-mail-offline-revoke.json", "vectors/trace-02-guardian-succession-assent.json",
         "vectors/trace-03-delegation-pool-single-use.json", "vectors/trace-04-agent-guardian-intake.json"]


def obj_type(o):
    if isinstance(o.get("payload"), dict):
        t = o["payload"].get("type")
        if ("signatures" in o or "guardian_approvals" in o) and isinstance(t, str):
            return t, o["payload"]
        return None, None
    t = o.get("type")
    return (t, o) if isinstance(t, str) else (None, None)


def shape_key(t, p):
    for k in ("statement_kind", "command", "kind", "credential_kind", "set_kind", "fraud_mode", "target_type", "mode"):
        if isinstance(p.get(k), str):
            return t + "|" + k + "=" + p[k]
    d = p.get("details")
    if isinstance(d, dict) and isinstance(d.get("kind"), str):
        return t + "|details.kind=" + d["kind"]
    return t


def collect(v, out, types):
    if isinstance(v, dict):
        t, p = obj_type(v)
        if t in types:
            out.append((t, shape_key(t, p), v))
        for x in v.values():
            collect(x, out, types)
    elif isinstance(v, list):
        for x in v:
            collect(x, out, types)


def dict_paths(v, path=()):
    if isinstance(v, dict):
        yield path
        for k, x in v.items():
            yield from dict_paths(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from dict_paths(x, path + (i,))


def get(v, path):
    for p in path:
        v = v[p]
    return v


def main():
    types = W.object_types()
    validators = {t: W.validator_for(types[t]["schema"]) for t in types}
    found = defaultdict(dict)
    for f in FILES:
        d = json.load(open(f, encoding="utf-8"))
        cands = []
        collect(d, cands, types)
        for t, sk, inst in cands:
            if sk in found[t] or len(found[t]) >= 60:
                continue
            if validators[t].is_valid(inst):
                found[t][sk] = inst
        del d
    report = {"types_with_instances": {}, "open_positions": [], "expected_open": []}
    for t in sorted(types):
        insts = found.get(t, {})
        report["types_with_instances"][t] = sorted(insts)
        for sk, inst in insts.items():
            for path in dict_paths(inst):
                mutated = copy.deepcopy(inst)
                get(mutated, path)["zz_unknown_member"] = True
                if validators[t].is_valid(mutated):
                    keys = [str(p) for p in path if isinstance(p, str)]
                    rec = (t, sk, "/".join(str(p) for p in path) or "<root>")
                    if (set(keys) & OPAQUE) or t == "seallink-name-value/1":
                        report["expected_open"].append(rec)
                    else:
                        report["open_positions"].append(rec)
    missing = [t for t in sorted(types) if not found.get(t)]
    report["types_without_valid_instance"] = missing
    json.dump(report, open(os.path.join(HERE, "survey_closedness_empirical.json"), "w"), indent=1)
    n_shapes = sum(len(v) for v in found.values())
    print("types: %d, with >=1 valid vector instance: %d, shapes tested: %d" % (len(types), len(types) - len(missing), n_shapes))
    print("types without a valid instance in the vectors: %s" % missing)
    print("expected-open positions (opaque maps): %d e.g. %s" % (len(report["expected_open"]), report["expected_open"][:6]))
    print("UNEXPECTED open positions: %d" % len(report["open_positions"]))
    for r in report["open_positions"][:60]:
        print("   ", r)


if __name__ == "__main__":
    main()
