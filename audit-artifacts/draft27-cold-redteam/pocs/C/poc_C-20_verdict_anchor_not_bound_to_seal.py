#!/usr/bin/env python3
"""C-20 — The `0x03` verdict anchor is not bound to a grant-seal spend and the moderator can fork
the verdict chain.

Base: published vector d7-obj-verdict-ordinal1-0x03-admit (0x03 frame inside the grant-seal spend).
(a) The registry defines 0x03 as "evidence inside a grant-seal spend", but verify_verdict only
    checks commitment / Witness W / depth: the same verdict anchored in the moderator's own
    unrelated wallet transaction is ADMITTED as an anchored verdict (no seal involvement).
(b) The ordinal chain is checked one hop back only: two DIFFERENT ordinal-2 verdicts chained to
    the same ordinal-1 verdict both ADMIT (moderator can show different histories to different
    audiences); `tip_height` is never checked against the chain.
Controls: the published seal-spend anchor admits; a 0x03 committing a different verdict refuses.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import H, finalize, h32, kp, rm, sl, spk_hex  # noqa: E402

R = H.Result("C-20")
c1 = H.case("d7-obj-verdict-ordinal1-0x03-admit")
inp = c1["inputs"]
atx = inp["anchor_txid"]
tx = inp["chain"]["txs"][atx]
R.check("CONTROL: published 0x03 inside the grant-seal spend admits", H.run(c1), ("ADMIT", None))

c2 = copy.deepcopy(c1)
ch = c2["inputs"]["chain"]
mpol = {"kind": "key", "pk": kp("c20-moderator-wallet")["comp"]}
fund, a2 = h32("c20-mod-fund"), h32("c20-mod-0x03")
ch["txs"][fund] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(mpol), "spent_by_txid": a2}}}
ch["txs"][a2] = {**{k: copy.deepcopy(v) for k, v in tx.items() if k not in ("inputs", "block_hash")}, "inputs": [rm.make_policy_input(fund, 0, mpol)]}
c2["inputs"]["anchor_txid"] = a2
finalize(c2["inputs"])
R.check("(a) EXPLOIT: same verdict anchored in an unrelated moderator wallet tx admits", H.run(c2), ("ADMIT", None))

c3 = copy.deepcopy(c2)
other = sl.encode_opreturn(0x03, h32("c20-other-verdict")).hex()
for o in c3["inputs"]["chain"]["txs"][a2].get("outputs", {}).values():
    if o.get("script_pubkey_hex", "").startswith("6a"):
        o["script_pubkey_hex"] = other
c3["inputs"]["chain"]["txs"][a2].pop("opreturn_hex", None)
R.check("CONTROL: 0x03 committing another verdict refuses", H.run(c3)[0], "REFUSE")

# (b) fork of the ordinal chain
c4 = H.case("d7-obj-verdict-ordinal2-chained-admit")
mod = kp("d7-mod-key")
v2 = c4["inputs"]["verdict"]
assert v2["signatures"]["policy"]["pks"] == [mod["xonly"]]
v2b = sl.sign_envelope({**v2["payload"], "violated_rule": "a-different-rule-for-another-audience", "tip_height": 1}, [mod["sk"]])
c5 = copy.deepcopy(c4)
c5["inputs"]["verdict"] = v2b
R.check("(b) original ordinal-2 verdict admits", H.run(c4), ("ADMIT", None))
R.check("(b) EXPLOIT: conflicting ordinal-2 verdict (same prev, tip_height=1) also admits", H.run(c5), ("ADMIT", None))
R.note("spec: SPEC-05:92/:94 (optional detached 0x03, one-hop prev_verdict check); registry/opreturn-actions.json 0x03 'inside a grant-seal spend'")
R.note("code: tools/seallink_verifier.py:17827-17850 (one-hop prev_verdict chain), 17860-17870 (0x03 check: commitment/W/depth only, no seal binding; tip_height never checked)")
R.finish("CLASS I LOW CONFIRMED")
