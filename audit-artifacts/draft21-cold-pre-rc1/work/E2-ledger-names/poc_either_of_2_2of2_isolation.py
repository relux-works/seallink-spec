#!/usr/bin/env python3
"""PoC E2-F5: the only vector for SPEC-02 §3.1 "forbidding `a` from being a 2-of-2 BranchKeySpec" in either_of_2
(script_policies_negative#either-of-2-2of2-branch-a-forbidden) is ALSO non-canonical under the §3.1 ordering rule
(canonical_JCS(a) < canonical_JCS(b)): an object always sorts after a key string, so the vector is refused even by
an implementation that lacks the 2-of-2 rule. A correctly ordered colliding policy exists and compiles to the exact
scriptPubKey of arbiter_or_both, so the rule is security-relevant (termination-branch semantics) yet unpinned.
"""
import json, os, sys, types
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "cleanroom_ledger.py"), encoding="utf-8").read()


def load(src, name):
    m = types.ModuleType(name)
    m.__file__ = os.path.join(HERE, name + ".py")
    exec(compile(src, m.__file__, "exec"), m.__dict__)
    return m


def main():
    C = load(SRC, "cl_orig")
    rule = 'if t == "either_of_2" and _is_spec(a) and a["m"] == 2 and len(a["pks"]) == 2:'
    assert rule in SRC
    M = load(SRC.replace(rule, "if False:"), "cl_no_2of2")
    V = json.load(open("vectors/ledger-scripts-and-opreturn.json"))
    neg = V["script_policies_negative"][0]["policy"]
    a, b = neg["keys"]["a"], neg["keys"]["b"]
    print("vector policy: a=%s (object) b=%s (string)" % (json.dumps(a), b[:10] + ".."))
    print("canonical_JCS(a) < canonical_JCS(b)?", C.canonical_jcs(a) < C.canonical_jcs(b), "-> ordering rule alone already refuses")
    for mod, label in ((C, "with 2-of-2 rule"), (M, "WITHOUT 2-of-2 rule")):
        try:
            mod.compile_policy(neg); print("  %s: vector policy ACCEPTED" % label)
        except mod.Refuse as e:
            print("  %s: vector policy refused %s (%s)" % (label, e.code, e.why))
    rows_m = M.run_ledger_suite()
    ok_m = sum(r[4] for r in rows_m)
    print("direct suite with the 2-of-2 rule removed: %d/%d rows ok" % (ok_m, len(rows_m)))
    # correctly ordered colliding pair (both sides objects)
    k = ["023b7210e879ce4783889c2a97e0affd7dfd8bc98081e27572181df4fb5e0f4882",
         "03b6fb5e620f4be7987ea6b240b5f731d5814691dd57429b68eb522a6bc0080b3b"]
    arb = {"m": 2, "pks": ["02513c0df2541b9bcd92e786b23e515ed45926ebab0641caa38965f1e5ae757076",
                           "03339a9c2d6f4744be5107a5e80ac54ca0b362577c09765c4a1147812b71c32dcf",
                           "03adf396bd8ca79d71046b8f7c7fa70b0b001644b6120fa5ef1782c860b387db2a"]}
    e2 = {"kind": "branch", "template": "either_of_2", "keys": {"a": {"m": 2, "pks": k}, "b": arb}}
    aob = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": k[0], "b": k[1], "arbiter": arb}}
    print("crafted either_of_2(a=2-of-2, b=2-of-3): ordering ok?", C.canonical_jcs(e2["keys"]["a"]) < C.canonical_jcs(e2["keys"]["b"]))
    spk_e2 = M.compile_policy(e2)[1]
    spk_aob = C.compile_policy(aob)[1]
    print("  compiled scriptPubKey (rule removed): %s" % spk_e2.hex())
    print("  arbiter_or_both scriptPubKey        : %s" % spk_aob.hex())
    try:
        C.compile_policy(e2); refused = None
    except C.Refuse as e:
        refused = e.code
    print("  spec-conforming implementation refuses crafted policy:", refused)
    # corpus-wide: any either_of_2 with object a (that is correctly ordered) in any vector?
    found = []
    def walk(o, path):
        if isinstance(o, dict):
            if o.get("template") == "either_of_2" and isinstance(o.get("keys", {}).get("a"), dict):
                found.append(path)
            for kk, v in o.items(): walk(v, path + "/" + str(kk))
        elif isinstance(o, list):
            for i, v in enumerate(o): walk(v, path + "/" + str(i))
    for fn in sorted(os.listdir("vectors")):
        if fn.endswith(".json"):
            with open(os.path.join("vectors", fn), "rb") as f:
                walk(json.loads(f.read()), fn)
    print("corpus occurrences of either_of_2 with BranchKeySpec object on branch a:", found)
    if ok_m == len(rows_m) and spk_e2 == spk_aob and refused == "CHAIN_SCRIPT_UNSUPPORTED" and \
            all(p.startswith("ledger-scripts-and-opreturn.json/script_policies_negative") for p in found):
        print("RESULT: CONFIRMED 2-of-2-on-branch-a rule is unpinned: its only vector is already non-canonical; removing the rule keeps 88/88 while an ordered colliding policy aliases arbiter_or_both")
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
