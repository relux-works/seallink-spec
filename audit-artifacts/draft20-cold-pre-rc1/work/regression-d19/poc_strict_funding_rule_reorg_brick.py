#!/usr/bin/env python3
"""GRANTS-09 PoC (LOW): the strict funding rule (D19-DEC-5) turns an ordinary shallow reorg into a PERMANENT,
non-retryable refusal of a lawfully issued, already-admitted grant.

Normative citations
-------------------
* spec/SPEC-02-ledger-and-names.md:201        "... every funding input of T MUST resolve to a verified active-chain confirmed prevout
                                              transaction whose confirmed block height satisfies strictly prevout_confirmed_height < anchor_height"
                                              (only the grant's own linkage output may share the anchor's block)
* spec/SPEC-06-grants-and-delegation.md:161   Step 10c "... confirmed funding inputs < anchor_height (CHAIN_TX_CONSTRUCTION)"
* registry/refusal-codes.json                 CHAIN_TX_CONSTRUCTION: "retryable": false
* tools/seallink_verifier.py:14334-14355      ph_i >= a_h / ph_t >= a_h -> CHAIN_TX_CONSTRUCTION

Scenario
--------
Issuer funds the seal-creation tx T from F (confirmed h=749996), confirms T at 749997 and the 0x01 anchor A at
749998 - fully compliant (F < A).  The executor admits invocations.  A 3-block reorg later replaces blocks
749996..749998; F, T and A (a valid unconfirmed chain) are re-mined together in the first replacement block.
Every individual fact is still true on the new active chain (same txids, anchor within (R, R+K], seal unspent),
but now h(F) == h(A), so the grant is CHAIN_TX_CONSTRUCTION forever; nothing the issuer broadcasts can repair it
(the linkage output is spent), only a brand-new seal + grant + anchor.
For a multi-leaf 0x02 batch the same event (some T_i co-mined with A) kills every sibling leaf at once.
The spec gives issuers no warning to fund T (and A's fee inputs) from deeply buried coins.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32 = rm._h32
F_TX, T_TX, A_TX = _h32("alice-fund-tx"), _h32("alice-seal-tx"), _h32("alice-iss-tx")


def place(f, heights):
    ch = f["chain"]
    for txid, h in heights.items():
        tx = ch["txs"][txid]
        tx["confirmed_height"] = h
        tx.pop("block_hash", None)
        tx.pop("block_time", None)
    rm.normalize_chain_fixture(ch)
    return f


def run(f, journal):
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    r = v.verify_invocation(f["invocation"], f["bundle"], sv.ChainView(f["chain"]), journal, f["executor_cfg"], actual_message_meta=f["actual_message_meta"])
    return r.verdict, r.refusal_code


def heights(f):
    t = f["chain"]["txs"]
    return {n: (t[x]["confirmed_height"], t[x]["block_hash"][:10]) for n, x in (("F", F_TX), ("T", T_TX), ("A", A_TX))}


def main() -> int:
    j = sv.FencedJournal(_h32("poc9-j"), chain_scope=("main", G))
    before = place(rm._base_invocation_fixture(), {F_TX: 749996, T_TX: 749997, A_TX: 749998})
    r0 = run(before, j)
    print(f"before reorg: {heights(before)}  recent_block R=749990  tip={before['chain']['tip_height']}  -> {r0}")

    after = place(rm._base_invocation_fixture(), {F_TX: 749996, T_TX: 749996, A_TX: 749996})
    # a fresh invocation (new nonce) on the post-reorg chain, same grant, same journal
    import seallink_ref as sl
    p = dict(copy.deepcopy(after["invocation"]["payload"]), nonce=_h32("poc9-n2"))
    after["invocation"] = sl.sign_envelope(p, [after["_keys"]["agent_req"]["sk"]])
    r1 = run(after, j)
    print(f"after 3-block reorg (F,T,A re-mined in one block): {heights(after)}  -> {r1}")
    codes = {c["code"]: c for c in json.load(open(os.path.join(REPO, "registry", "refusal-codes.json")))["codes"]}
    print(f"registry: CHAIN_TX_CONSTRUCTION retryable={codes['CHAIN_TX_CONSTRUCTION']['retryable']}")
    same_grant = before["bundle"]["grants"][0] == after["bundle"]["grants"][0]
    if r0 == ("ADMIT", None) and r1 == ("REFUSE", "CHAIN_TX_CONSTRUCTION") and same_grant and codes["CHAIN_TX_CONSTRUCTION"]["retryable"] is False:
        print("CONFIRMED: a compliant, previously admitted grant becomes permanently CHAIN_TX_CONSTRUCTION when a reorg co-mines its funding tx with the anchor")
        return 0
    print(f"NOT REPRODUCED: before={r0} after={r1} same_grant={same_grant}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
