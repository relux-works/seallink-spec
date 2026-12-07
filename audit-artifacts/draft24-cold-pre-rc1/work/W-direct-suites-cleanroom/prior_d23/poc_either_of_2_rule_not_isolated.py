#!/usr/bin/env python3
"""PoC A-02: the only vector for SPEC-02 §3.1 'either_of_2 ... forbidding `a` from being a 2-of-2 BranchKeySpec
(-> CHAIN_SCRIPT_UNSUPPORTED)' also violates the §3.1 canonical pair order (canonical_JCS(a) < canonical_JCS(b) when
either side is a BranchKeySpec object), so a verifier WITHOUT the 2-of-2 rule still refuses it with the same code.

Method: (1) evaluate script_policies_negative#either-of-2-2of2-branch-a-forbidden with the full SPEC-02 §3.1 checker and
with the 2-of-2 rule removed; (2) scan every either_of_2 ScriptPolicy in all 9 vector files for a 2-of-2 BranchKeySpec
on branch a; (3) build an isolating counter-example (a = 2-of-2, b = 2-of-3, both objects, canonical order holds) and
show only the 2-of-2 rule rejects it (so an isolating vector is constructible).
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ec as EC  # noqa: E402
import cl23_pipeline as PL  # noqa: E402
import cl23_wire as W  # noqa: E402


def without_2of2_rule(sp):
    if sp.get("kind") == "branch" and sp.get("template") == "either_of_2":
        a = sp["keys"]["a"]
        if isinstance(a, dict) and a.get("m") == 2 and len(a.get("pks", [])) == 2:
            # same policy with the 2-of-2 rule disabled: rename template check by evaluating ordering + keys only
            ks = sp["keys"]
            ca = ks["a"] if isinstance(ks["a"], str) else W.jcs(ks["a"])
            cb = ks["b"] if isinstance(ks["b"], str) else W.jcs(ks["b"])
            if isinstance(ks["a"], dict) or isinstance(ks["b"], dict):
                ca, cb = W.jcs(ks["a"]), W.jcs(ks["b"])
            return "pair order a < b" if not ca < cb else None
    return PL.check_script_policy(sp)


def pk(i):
    P = EC.SECP.mul(i, EC.SECP.G)
    return ("03" if P[1] & 1 else "02") + "%064x" % P[0]


def main():
    led = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    neg = led["script_policies_negative"][0]
    full = PL.check_script_policy(neg["policy"])
    nor = without_2of2_rule(neg["policy"])
    a, b = neg["policy"]["keys"]["a"], neg["policy"]["keys"]["b"]
    print("script_policies_negative#%s: a=%s b=%s; canonical_JCS(a) < canonical_JCS(b): %s; full checker -> %s; checker WITHOUT the "
          "2-of-2 rule -> %s" % (neg["id"], "2-of-2 object" if isinstance(a, dict) else "key", "object" if isinstance(b, dict) else "single key",
                                 W.jcs(a) < W.jcs(b), full, nor))
    total = iso = 0
    for fn in sorted(glob.glob("vectors/*.json")):
        stack = [json.load(open(fn, encoding="utf-8"))]
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                if o.get("kind") == "branch" and o.get("template") == "either_of_2" and isinstance(o.get("keys"), dict):
                    total += 1
                    ka, kb = o["keys"].get("a"), o["keys"].get("b")
                    if isinstance(ka, dict) and ka.get("m") == 2 and len(ka.get("pks", [])) == 2 and isinstance(kb, dict) and W.jcs(ka) < W.jcs(kb):
                        iso += 1
                stack.extend(o.values())
            elif isinstance(o, list):
                stack.extend(o)
    print("either_of_2 policies across all 9 vector files: %d; with a 2-of-2 BranchKeySpec on a AND canonical order satisfied: %d" % (total, iso))
    keys = sorted(pk(i) for i in range(2, 7))
    a2 = {"m": 2, "pks": sorted(keys[:2])}
    b3 = {"m": 2, "pks": sorted(keys[2:5])}
    if not W.jcs(a2) < W.jcs(b3):
        a2, b3 = {"m": 2, "pks": sorted(keys[3:5])}, {"m": 2, "pks": sorted(keys[:3])}
    cex = {"kind": "branch", "template": "either_of_2", "keys": {"a": a2, "b": b3}}
    print("isolating counter-example: canonical order holds: %s; full checker -> %s; without 2-of-2 rule -> %s"
          % (W.jcs(a2) < W.jcs(b3), PL.check_script_policy(cex), without_2of2_rule(cex)))
    ok = full is not None and nor is not None and iso == 0 and PL.check_script_policy(cex) and without_2of2_rule(cex) is None
    if ok:
        print("RESULT: CONFIRMED the sole either_of_2 2-of-2-on-a negative is also refused by the canonical pair-order rule (a verifier without "
              "the 2-of-2 rule emits the same REFUSE/CHAIN_SCRIPT_UNSUPPORTED row); 0 of %d either_of_2 policies in the vectors isolate the rule, "
              "although an isolating policy is constructible" % total)
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        sys.exit(2)
