#!/usr/bin/env python3
"""Check (slice H, task 3): `seallink-member-entry/1` <= 8,192 B (registry/object-types.json + SPEC-01 SL-WIRE-001/Step 7).

Builds the ABSOLUTE schema-maximal MemberEntry (64-char qualified network, 255-char owner & name, 10-digit vouts,
15-of-15 multisig owner_policy and seal policy [the largest OwnerScriptPolicy], 16 x 64-char roles), validates it
against schemas/manifest.schema.json#/$defs/MemberEntry, and measures Restricted-JCS bytes. Also tries the other
OwnerScriptPolicy templates (branch either_of_2 5+5 keys, arbiter_or_both) and reports the generic schema upper bound
(schema_ub.py, over-approximating) for every registered type vs its cap.
Verified-clean check: RESULT: NOT-CONFIRMED (no defect) iff the absolute maximum fits 8,192 B.
"""
import hashlib
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import OBJECT_TYPES, REPO, schema_errors, size, write_json, LOGDIR, result
from schema_ub import UB, load_schemas

T = "seallink-member-entry/1"
CAP = OBJECT_TYPES[T]["max_bytes"]


def hx(tag, n=64):
    out, i = "", 0
    while len(out) < n:
        out += hashlib.sha256(f"{tag}/{i}".encode()).hexdigest()
        i += 1
    return out[:n]


def ckey(tag, i):
    return "02" + hx(f"{tag}{i}")


def multisig(tag, n=15):
    return {"kind": "multisig", "m": n, "pks": sorted(ckey(tag, i) for i in range(n))}


def bks(tag, n=5):
    return {"m": n, "pks": sorted(ckey(tag, i) for i in range(n))}


def policies():
    return {
        "multisig15": multisig("ms"),
        "either_of_2(5,5)": {"kind": "branch", "template": "either_of_2", "keys": {"a": bks("a"), "b": bks("b")}},
        "both_of_2(5,5)": {"kind": "branch", "template": "both_of_2", "keys": {"a": bks("a"), "b": bks("b")}},
        "arbiter_or_both(1,1,5)": {"kind": "branch", "template": "arbiter_or_both",
                                   "keys": {"a": ckey("a", 0), "b": ckey("b", 0), "arbiter": bks("arb")}},
    }


def entry(pol_owner, pol_seal):
    net = "abcdefghijklmnopqrstuvwxyzabcde:" + "a" * 32  # 31-char slug + ':' + 32-char net = 64 (Network maxLength)
    return {"type": T, "network": net, "owner": "o" * 255, "salt": hx("salt"), "name": "n" * 255,
            "registration": {"txid": hx("reg"), "vout": 4294967295}, "owner_policy": pol_owner,
            "roles": sorted("r%02d" % i + "x" * 61 for i in range(16)),
            "seal": {"txid": hx("seal"), "vout": 4294967295, "script_policy": pol_seal}}


rows = []
P = policies()
for ko, po in P.items():
    for ks, ps in P.items():
        e = entry(po, ps)
        errs = schema_errors(e, T)
        rows.append({"owner_policy": ko, "seal_policy": ks, "bytes": size(e), "schema_valid": not errs,
                     "errors": [str(x) for x in errs[:2]]})
valid = [r for r in rows if r["schema_valid"]]
if not valid:
    print("no schema-valid maximal instance", rows[:2])
    sys.exit(2)
mx = max(valid, key=lambda r: r["bytes"])
for r in sorted(rows, key=lambda r: -r["bytes"])[:6]:
    print(f"owner={r['owner_policy']:24s} seal={r['seal_policy']:24s} {r['bytes']:5d} B valid={r['schema_valid']} {r['errors']}")

# generic schema upper bound for all types (over-approximation)
S = load_schemas(REPO)
ubrows = []
for t, e in OBJECT_TYPES.items():
    fn, _, frag = e["schema"].partition("#")
    fn = os.path.basename(fn)
    u = UB(S)
    node, f = (u.resolve("#" + frag, fn) if frag else (S[fn], fn))
    v = u.ub(node, f)
    ubrows.append({"type": t, "max_bytes": e["max_bytes"], "schema_ub": None if v == math.inf else v,
                   "ub_fits": v != math.inf and v <= e["max_bytes"]})
safe = [r for r in ubrows if r["ub_fits"]]
print("types whose generic schema UB already fits their cap:", ", ".join(f"{r['type']}({r['schema_ub']}<={r['max_bytes']})" for r in safe))
write_json(os.path.join(LOGDIR, "member_entry_cap.json"), {"cap": CAP, "rows": rows, "max": mx, "schema_ub": ubrows})
result(mx["bytes"] > CAP, f"absolute schema-max seallink-member-entry/1 = {mx['bytes']} B ({mx['owner_policy']} owner, "
       f"{mx['seal_policy']} seal) <= {CAP} B; generic UB = "
       f"{next(r['schema_ub'] for r in ubrows if r['type'] == T)} B")
