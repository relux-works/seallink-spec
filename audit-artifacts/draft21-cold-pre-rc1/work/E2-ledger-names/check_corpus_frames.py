#!/usr/bin/env python3
"""Verified-clean check: decode every SLNK OP_RETURN hex string in every vector suite with the clean-room
SPEC-02 §5.2 decoder and cross-tabulate frame validity with each case's expected outcome; also parse every
name-output script with the clean-room CNameScript grammar."""
import json, os, re, sys
from collections import Counter
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C

HEXRE = re.compile(r"^(?:[0-9a-f]{2})+$")
SCRIPT_KEYS = {"output_script_hex", "script_pubkey_hex", "prevout_script_pubkey_hex", "spk_hex", "script_hex"}


def main():
    ok_sizes, bad = Counter(), []
    names = Counter()
    for fn in sorted(os.listdir("vectors")):
        if not fn.endswith(".json"):
            continue
        with open(os.path.join("vectors", fn), "rb") as f:
            doc = json.loads(f.read())
        units = [(c.get("id") or c.get("code"), c) for c in doc["cases"]] if isinstance(doc.get("cases"), list) else [(fn, doc)]
        for cid, c in units:
            exp = (c.get("expected_verdict"), c.get("expected_refusal")) if isinstance(c, dict) else (None, None)
            def walk(o, path):
                if isinstance(o, dict):
                    for k, v in o.items(): walk(v, path + (k,))
                elif isinstance(o, list):
                    for i, v in enumerate(o): walk(v, path + (i,))
                elif isinstance(o, str) and HEXRE.match(o):
                    if o.startswith("6a05534c4e4b") and len(o) >= 18:
                        b = bytes.fromhex(o)
                        try:
                            d = C.decode_slnk(b); ok_sizes[("0x%02x" % d["action"], len(b))] += 1
                        except C.Refuse as e:
                            bad.append((fn, cid, exp, "0x%02x" % b[6], len(b), e.why))
                    elif path and path[-1] in SCRIPT_KEYS and o[:2] in ("51", "52", "53") and len(o) >= 8:
                        names["name-script" if C.parse_cnamescript(bytes.fromhex(o)) else "non-name 0x51..0x53 script"] += 1
            walk(c, ())
    print("decoded OK by (action, script bytes):", sorted(ok_sizes.items()))
    print("decode failures (suite, case, expected, action, bytes, reason):")
    for r in sorted(set(bad), key=str):
        print("  ", r)
    print("name-output field classification:", dict(names))
    x0c = {k: v for k, v in ok_sizes.items() if k[0] == "0x0c"}
    x13 = {k: v for k, v in ok_sizes.items() if k[0] == "0x13"}
    bad_unexpected = [r for r in bad if r[2][1] not in ("CHAIN_FRAME_INVALID",) and r[0] != "ledger-scripts-and-opreturn.json"]
    print("0x0c sizes:", x0c, "0x13 sizes:", x13)
    print("failing frames in cases NOT expecting CHAIN_FRAME_INVALID:", sorted(set((r[1], r[2]) for r in bad_unexpected), key=str))
    ok = set(k[1] for k in x0c) == {78} and set(k[1] for k in x13) == {82}
    print("RESULT: %s" % ("CONFIRMED every valid 0x0c frame is 78B and every valid 0x13 frame is 82B" if ok else "NOT-CONFIRMED frame size drift"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
