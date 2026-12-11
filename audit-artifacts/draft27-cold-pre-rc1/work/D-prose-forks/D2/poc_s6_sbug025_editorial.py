"""D2 PoC (SBUG-025 editorial leftovers): the concrete leaf.executor check now sits strictly after Step 8 and before Step 9
(SPEC-06:157), but (a) the RUNNERS.md:179 verify_invocation order summary still lists only `2b Executor` (invocation.executor)
and `10 ... executor_ref`, omitting the 8->9 concrete-executor step; (b) pinned vector notes still describe the old placement
or a deeper path than the one that actually fires (resolved at Step 2 invocation.executor != executor_cfg).
Behaviour itself is consistent (see poc_s6_sbug025_executor_order.py).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

d2lib.assert_text("spec/SPEC-06-grants-and-delegation.md", 157, "Strictly **AFTER Step 8** and strictly **BEFORE Step 9 R8.5**")
r179 = d2lib.text_line("vectors/RUNNERS.md", 179)
d2lib.assert_text("vectors/RUNNERS.md", 179, "`8` Contract/framework -> `9` Depth-2 delegation -> `10` Window/anchor/Profile `W`/seal/`executor_ref`")
a = not any(w in r179 for w in ("leaf.executor", "concrete", "Grant executor", "grant.executor"))
print("(a) RUNNERS.md:179 lacks the concrete leaf.executor step between 8 and 9:", a)
stale = []
for rid in ("branch-inv-step10d-grant-executor-mismatch", "d26m-s7-grant-eref-preauth-bad-ecfg-name-0w", "d26m-s7-grant-eref-preauth-bad-rkey-0w"):
    c = d2lib.case(3, rid)
    inp = c["inputs"]
    ie, ec = inp["invocation"]["payload"]["executor"], inp["executor_cfg"]
    step2 = ie["name"] != ec.get("name") or ie["key"] != ec.get("key")
    print(f"(b) {rid}: note={c['note']!r} | actually resolved at Step 2 (invocation.executor != executor_cfg): {step2}")
    if "Step 10d" in c["note"] or step2:
        stale.append(rid)
d2lib.verdict(a and len(stale) == 3, "editorial only; pinned verdicts are still derivable")
