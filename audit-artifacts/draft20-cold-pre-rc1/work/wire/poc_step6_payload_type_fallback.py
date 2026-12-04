#!/usr/bin/env python3
"""poc_step6_payload_type_fallback — SPEC-01 §7 Step 6: "if root contains "payload", require payload is a JSON object ...
and read payload.type; otherwise read root type. A missing ... type refuses WIRE_TYPE".
The reference falls back to the ROOT `type` when `payload` is an object without `type`, so
{"payload":{...no type...},"type":"seallink-end/1"} proceeds to Step 8 and refuses WIRE_MEMBER instead of WIRE_TYPE.
No vector in vectors/*.json has this shape (scanned below), so the divergence is unpinned.

Usage: python3 -B poc_step6_payload_type_fallback.py [--repo PATH] [--scan-vectors]
"""
import sys

sys.dont_write_bytecode = True
import glob  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import REPO, sl, sv  # noqa: E402


def scan_vectors():
    hits = []

    def chk(o, where):
        if isinstance(o, dict) and isinstance(o.get("payload"), dict) and "type" not in o["payload"] and "type" in o:
            hits.append(where)

    def walk(n, path, f):
        if isinstance(n, dict):
            chk(n, f + ":" + path)
            for k, val in n.items():
                walk(val, path + "/" + k, f)
        elif isinstance(n, list):
            for i, val in enumerate(n):
                walk(val, path + "/" + str(i), f)
        elif isinstance(n, str) and '"payload"' in n and n.startswith("{"):
            try:
                chk(json.loads(n), f + ":" + path)
            except ValueError:
                pass
        elif isinstance(n, str) and n.startswith("7b") and len(n) % 2 == 0 and "227061796c6f616422" in n:
            try:
                chk(json.loads(bytes.fromhex(n)), f + ":" + path + "(hex)")
            except ValueError:
                pass

    for f in sorted(glob.glob(os.path.join(REPO, "vectors", "*.json"))):
        walk(json.load(open(f, encoding="utf-8")), "", os.path.basename(f))
    return hits


def main():
    print(f"repo: {REPO}")
    spec = open(os.path.join(REPO, "spec/SPEC-01-wire-and-crypto.md"), encoding="utf-8").read().splitlines()
    for i, line in enumerate(spec, 1):
        if line.startswith("6. **Registered `type` check**"):
            print(f"  spec/SPEC-01-wire-and-crypto.md:{i}: {line[:420]}")
    src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
    for i, line in enumerate(src, 1):
        if 'obj["payload"].get("type") if "type" in obj["payload"] else obj.get("type")' in line:
            print(f"  tools/seallink_verifier.py:{i}: {line.strip()}")
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    cases = [("payload without type, root type registered", {"payload": {"a": "b"}, "type": "seallink-end/1"}, "WIRE_TYPE"),
             ("payload without type, root type = unsigned card", {"payload": {"a": "b"}, "type": "seallink-card/1"}, "WIRE_TYPE"),
             ("payload without type, no root type", {"payload": {"a": "b"}}, "WIRE_TYPE")]
    bad = []
    for label, obj, prose in cases:
        ok, code = v.verify_wire_bytes(sl.jcs_encode(obj))
        ref = "OK" if ok else code
        print(f"  {label:50s} prose={prose:10s} reference={ref}")
        if ref != prose:
            bad.append(label)
    if "--scan-vectors" in sys.argv:
        hits = scan_vectors()
        print(f"  vectors with a payload-without-type + root-type shape: {len(hits)} {hits[:5]}")
    else:
        print("  (pass --scan-vectors to confirm no vector pins this shape; loads the 94 MB security suite)")
    if bad:
        print(f"CONFIRMED: reference Step 6 falls back to root `type` and refuses WIRE_MEMBER where SPEC-01 §7 Step 6 mandates WIRE_TYPE ({len(bad)} case(s))")
        return 0
    print("NOT REPRODUCED: reference follows Step 6")
    return 1


if __name__ == "__main__":
    sys.exit(main())
