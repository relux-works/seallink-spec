#!/usr/bin/env python3
"""PoC E2-F8: the 'decoded' objects asserted by vectors/ledger-scripts-and-opreturn.json use JSON keys that the
normative corpus never defines (SPEC-02 §5.2 / registry use binding_id, target_reg_txid, target_reg_vout, cand_id,
typed_digest; the vectors use commitment, reg_txid, reg_vout, critical_scope, advisory). RUNNERS §5.2 does not
define how 'decoded'/'parsed' are compared, so a clean-room runner either cannot assert them or must guess."""
import json, os, re, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C


def spec_shape(d):
    """Decoded frame using only names that appear in SPEC-02 §5.2 / registry custom_payload_format."""
    out = {}
    for k, v in d.items():
        if k == "class":
            continue
        out[k] = ("0x%02x" % v) if k in ("action", "loc_type") else v
    return out


def main():
    V = json.load(open("vectors/ledger-scripts-and-opreturn.json"))
    rows = [("opreturn_frames", it) for it in V["opreturn_frames"]] + [("opreturn_criticality", it) for it in V["opreturn_criticality"]]
    mism = []
    for sec, it in rows:
        d = C.decode_slnk(bytes.fromhex(it["script_hex"]))
        if spec_shape(d) != it["decoded"]:
            mism.append((sec + "#" + it["id"], sorted(set(it["decoded"]) ^ set(spec_shape(d)))))
    print("rows whose vector 'decoded' differs from a spec-named decode: %d / %d" % (len(mism), len(rows)))
    for m in mism:
        print("  ", m)
    corpus = []
    for root in ("spec", "profiles", "registry", "schemas", "conformance/schemas"):
        for dp, _, fns in os.walk(root):
            if "drafts" in dp:
                continue
            for fn in fns:
                if fn.endswith((".md", ".json")):
                    corpus.append(os.path.join(dp, fn))
    corpus.append("vectors/RUNNERS.md")
    text = {p: open(p, encoding="utf-8").read() for p in corpus}
    for key in ("critical_scope", '"advisory"', "reg_txid\"", "`reg_txid`", "reg_vout", "decoded"):
        hits = [p for p, t in text.items() if key in t and not (key in ("reg_vout",) and "b2_reg_vout" in t and t.count(key) == t.count("b2_" + key))]
        print("normative files containing %-16s: %s" % (key, hits))
    r52 = text["vectors/RUNNERS.md"].split("### 5.2")[1].split("### 5.3")[0]
    print("RUNNERS §5.2 mentions 'decoded' or 'parsed':", ("decoded" in r52) or ("parsed" in r52))
    if mism and "critical_scope" not in "".join(text.values()) and not (("decoded" in r52) or ("parsed" in r52)):
        print("RESULT: CONFIRMED %d direct-suite rows assert 'decoded' keys that no normative file defines" % len(mism))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
