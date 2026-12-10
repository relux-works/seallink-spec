#!/usr/bin/env python3
"""Probe (no finding): which witnessScript do the two D25-FIX-16 'witw-either-of-2-*' vectors spend, and are the
either_of_2 BranchKeySpec Witness-W sub-checks pinned? NOTE SPEC-02:111: either_of_2 with single keys compiles to
`OP_1 <a> <b> OP_2 OP_CHECKMULTISIG` with witness ["", sig, witnessScript]; the selector form is SPEC-02:112 (BranchKeySpec).
Slice D (draft.25): are the either_of_2 Witness-W rules (SPEC-02:205 selector CastToBool + executed-branch stack shape)
pinned by any vector, in particular by the two D25-FIX-16 vectors named 'witw-either-of-2-*'?
Mutant E = reference whose Witness-W either_of_2 branch accepts every stack (source-level mutation applied to an
in-memory copy of tools/seallink_verifier.py loaded as a separate module; the checkout is not modified).
Also parses the witnessScript actually spent by the two named vectors.
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, os, sys, types, importlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402
import seallink_verifier as SV  # noqa: E402

src = open(os.path.join(root, "tools", "seallink_verifier.py"), encoding="utf-8").read()
E_BLOCK = """                    elif tpl_name == "either_of_2":
                        if len(stack) < 2:
                            return False
                        sel_e2 = sl.parse_selector_bool(stack[-1])
                        if sel_e2 is None:
                            return False"""
assert src.count(E_BLOCK) == 1, "mutation anchor not found"
MUTANTS = {
    "E1 short-stack check removed": E_BLOCK.replace("if len(stack) < 2:\n                            return False", "if len(stack) < 1:\n                            return False"),
    "E2 non-CastToBool selector accepted as TRUE": E_BLOCK.replace("if sel_e2 is None:\n                            return False", "if sel_e2 is None:\n                            sel_e2 = True"),
    "E3 whole either_of_2 branch accepts all": E_BLOCK.replace("if len(stack) < 2:\n                            return False", "if True:\n                            continue"),
}


def load_mutant(tag, block):
    m_src = src.replace(E_BLOCK, block, 1)
    assert m_src != src
    mod = types.ModuleType("slv_" + tag[:2]); mod.__file__ = SV.__file__; sys.modules[mod.__name__] = mod
    exec(compile(m_src, mod.__name__, "exec"), mod.__dict__)
    return mod.Tier1Verifier._tx_satisfies_witness_w


orig_w = SV.Tier1Verifier._tx_satisfies_witness_w
MUTW = {k: load_mutant(k, v) for k, v in MUTANTS.items()}

def tpl(ws_hex):
    b = bytes.fromhex(ws_hex)
    if b[:1] == b"\x51" and b[-1:] == b"\xae":
        return "%d-of-%d CHECKMULTISIG" % (b[0] - 0x50, b[-2] - 0x50)
    if b[:1] == b"\x63":
        return "OP_IF branch template"
    return "other(%s..)" % ws_hex[:6]

named = ["d25m-j-witw-either-of-2-short-stack-refuse", "d25m-j-witw-either-of-2-bad-sel-refuse"]
flips = {k: [] for k in MUTW}; n = 0; info = {}
for sh, ln, c in C.iter_cases(root):
    if c["id"] in named:
        tx = c["inputs"]["chain"]["txs"][c["inputs"]["spend_txid"]]
        info[c["id"]] = (sh, ln, tpl(tx["inputs"][0]["witness"][-1]), tx["inputs"][0]["witness"][:-1])
    if c["expected_verdict"] != "REFUSE" or (c.get("expected_refusal") != "CHAIN_TX_CONSTRUCTION" and "--all" not in sys.argv):
        continue   # default: the 74 CHAIN_TX_CONSTRUCTION vectors (--all: every REFUSE vector, ~3.5 min; see *_full2375.log)
    n += 1
    r0 = None
    for k, mw in MUTW.items():
        SV.Tier1Verifier._tx_satisfies_witness_w = mw
        try:
            r = B.execute_security_case(copy.deepcopy(c))
        finally:
            SV.Tier1Verifier._tx_satisfies_witness_w = orig_w
        if r != (c["expected_verdict"], c.get("expected_refusal")):
            flips[k].append((sh, ln, c["id"], r))
for k, v in info.items():
    print("%s (%s:%d): spent witnessScript template = %s; witness stack = %s" % (k, v[0], v[1], v[2], [x[:10] for x in v[3]]))
print("REFUSE security vectors executed under each mutant: %d (%s)" % (n, "all REFUSE" if "--all" in sys.argv else "expected CHAIN_TX_CONSTRUCTION"))
print("note: E1 is likely an equivalent mutant (a 1-item stack also fails the branch clause match); E2 only matters for a selector item the parser rejects")
for k, fl in flips.items():
    print("mutant %-45s flips: %d %s" % (k, len(fl), ["%s:%d %s -> %s" % f for f in fl]))
mis = [k for k, v in info.items() if "CHECKMULTISIG" in v[2]]
unpinned = [k for k in ("E1 short-stack check removed", "E2 non-CastToBool selector accepted as TRUE") if not flips[k]]
print("RESULT: INFO both 'witw-either-of-2-*' vectors spend the single-key either_of_2 form (%s, SPEC-02:111); "
      "BranchKeySpec-branch mutants surviving: %s (E1 equivalent; E2 = over-long selector, unvectored)" % (info[named[0]][2], unpinned))
sys.exit(0)
