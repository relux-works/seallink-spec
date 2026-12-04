#!/usr/bin/env python3
"""CONTRACTS-03 PoC — framework-assent T_ref: draft.20 prose (SPEC-05:46) vs the reference (admit_and_reserve Step 8).

SPEC-05 §2.2 (draft.20, D20-FIX-23 citation): assent freshness of an anchored contract is evaluated against the anchor block time
"— for a framework contract, using `framework_anchor_txid` when `0x07`-anchored, else the bound child contract's
`contract_anchor_txid`". The reference does not implement the "else" branch: when the framework has no 0x07 anchor it verifies the
framework assents in LIVE mode (anchor_height=None, freshness against decision_now), tools/seallink_verifier.py:14449-14477.

Honest flow: framework F (not 0x07-anchored) and child contract C share parties; all four assents are signed at T0-100..T0+180000
and 0x01-anchored; C is 0x07-anchored at block_time T0 (when every assent is fresh); the framework assents are anchored at a height
<= C's anchor. 55.5 h later (all assents past expires_at) the child grant is invoked.
  * reference admit_and_reserve                                   -> REFUSE CONTRACT_ASSENT_INVALID (framework assents "expired")
  * the evaluation SPEC-05:46 prescribes (framework assents at C's   -> ADMIT  (computed with the reference's own verify_contract_assents
    0x07 anchor height/time, D20-DEC-6 anchors <= that height)           using C's anchor height/time and the framework assent anchors)
  * control: same flow with F 0x07-anchored                          -> ADMIT
No published vector distinguishes the two behaviours (see FINDINGS.md: prose-faithful mutant passes the security suite).
Usage: python3 -B poc_framework_assent_tref_prose_vs_ref.py [--repo PATH]
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _c20  # noqa: E402

sl, sv, rm, bss = _c20.import_tools()
G = rm.GENESIS_MAIN
h32, kp = rm._h32, rm._kp
T0 = 1795220000


def anchor_tx(chain, txid, height, action, commit):
    chain["txs"][txid] = {"confirmed_height": height, "opreturn_hex": sl.encode_opreturn(action, commit).hex(), "outputs": {}}
    return txid


def assent(contract, pid, role, sk, iat, exp, tag):
    p = {"expires_at": exp, "genesis": G, "issued_at": iat, "network": "main", "nonce": h32(tag), "party_id": pid, "party_role": role,
         "target_id": sl.object_id(contract), "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
    return sl.sign_envelope(p, [sk])


def fw_fixture(tag: str):
    f = rm._contract_fx()
    K = f["_keys"]
    fw_seal_pol = {"keys": sl.canonical_branch_pair(kp(f"fws-a-{tag}")["comp"], kp(f"fws-b-{tag}")["comp"]), "kind": "branch", "template": "either_of_2"}
    fw_seal_tx = h32(f"fw-seal-{tag}")
    f["chain"]["txs"][fw_seal_tx] = {"confirmed_height": 749400, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(fw_seal_pol)}}}
    fw = {"clause_commitments": [h32(f"fw-cc-{tag}")], "contract_salt": h32(f"fw-salt-{tag}"), "genesis": G, "machine_clause_indices": [],
          "network": "main", "parties": copy.deepcopy(f["bundle"]["contract"]["parties"]), "profile": "org.seallink/agent-session-v1",
          "seal": {"script_policy": fw_seal_pol, "txid": fw_seal_tx, "vout": 0}, "type": "seallink-contract/1",
          "window": {"not_after_height": 775000, "not_before_height": 748500}}
    fa = [assent(fw, "client-1", "client", K["alice_gr"]["sk"], T0 - 100, T0 + 180000, f"fwa1-{tag}"),
          assent(fw, "worker-1", "worker", K["agent_req"]["sk"], T0 - 100, T0 + 180000, f"fwa2-{tag}")]
    c = copy.deepcopy(f["bundle"]["contract"])
    c["framework_id"] = sl.object_id(fw)
    ca = [assent(c, "client-1", "client", K["alice_gr"]["sk"], T0 - 1000, T0 + 180000, f"ca1-{tag}"),
          assent(c, "worker-1", "worker", K["agent_req"]["sk"], T0 - 1000, T0 + 180000, f"ca2-{tag}")]
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["contract_id"] = sl.object_id(c)
    rm._reanchor_grant(f, gp)
    f["invocation"] = sl.sign_envelope(copy.deepcopy(f["invocation"]["payload"]), [K["agent_req"]["sk"]])
    b = f["bundle"]
    b["contract"], b["contract_assents"], b["framework_contract"], b["framework_assents"] = c, ca, fw, fa
    rm.attach_assent_anchors(f["chain"], b, ca, anchor_height=749510, tag=f"aa-{tag}")
    rm.attach_assent_anchors(f["chain"], b, fa, anchor_height=749440, anchor_key="framework_assent_anchors", tag=f"faa-{tag}")
    b["contract_anchor_txid"] = anchor_tx(f["chain"], h32(f"c07-{tag}"), 749520, 0x07, sl.object_id(c))
    return f, fw, fa


def later(f, dt: int, dh: int):
    ch = f["chain"]
    now = ch["now"] + dt
    ch["now"] = now
    ch["tip_header_time"] = ch["tip_median_time_past"] = now - 10
    ch["tip_first_sight"] = now - 5
    ch["clock_watermark"] = now - 1000
    th = h32(f"tip-{ch['tip_height'] + dh}")
    ch.setdefault("blocks", {})[th] = ch["tip_height"] + dh
    rm.sync_chain_tip(ch, height=ch["tip_height"] + dh, tip_hash=th)
    ip = copy.deepcopy(f["invocation"]["payload"])
    ip["iat"], ip["exp"], ip["nonce"] = now - 10, now + 290, h32(f"later-nonce-{dt}")
    f["invocation"] = sl.sign_envelope(ip, [f["_keys"]["agent_req"]["sk"]])


def invoke(f):
    return bss.execute_security_case({"runner": "invocation", "module": "core", "inputs": rm._strip_private(f)})


def main() -> int:
    print("Normative text vs reference:")
    print("  " + _c20.quote("spec/SPEC-05-contracts-and-credentials.md", "else the bound child contract's `contract_anchor_txid`"))
    print("  " + _c20.quote("tools/seallink_verifier.py", 'fw_atxid = bundle.get("framework_anchor_txid")'))
    print("  " + _c20.quote("tools/seallink_verifier.py", "anchor_height=fw_anchor_height,"))
    DT, DH = 200000, 330  # +55.5 h: every assent is past expires_at (T0+180000) w.r.t. decision_now
    # X: framework NOT 0x07-anchored, child 0x07-anchored when all assents were fresh, framework assents anchored <= child h_anchor
    f, fw, fa = fw_fixture("x")
    later(f, DT, DH)
    rm.normalize_chain_fixture(f["chain"])
    r_ref = invoke(f)
    ctx = f["chain"]["txs"][f["bundle"]["contract_anchor_txid"]]
    c_h, c_bt = ctx["confirmed_height"], ctx["block_time"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    r_prose = v.verify_contract_assents(fw, fa, None, sv.ChainView(f["chain"]), anchor_height=c_h, anchor_time=c_bt,
                                        assent_anchors=f["bundle"]["framework_assent_anchors"])
    print(f"\nX  framework NOT 0x07-anchored; child 0x07 at h={c_h} block_time={c_bt}; assents valid {fa[0]['payload']['issued_at']}..{fa[0]['payload']['expires_at']}; "
          f"decision_now={f['chain']['now']} (+55.5 h)")
    print(f"   reference admit_and_reserve                                         -> {r_ref}")
    print(f"   SPEC-05:46 evaluation (framework assents at child's anchor, anchors) -> {(r_prose.verdict, r_prose.refusal_code)}")
    # Control: framework 0x07-anchored
    f2, fw2, fa2 = fw_fixture("c")
    f2["bundle"]["framework_anchor_txid"] = anchor_tx(f2["chain"], h32("fw07-c"), 749450, 0x07, sl.object_id(fw2))
    later(f2, DT, DH)
    rm.normalize_chain_fixture(f2["chain"])
    r_ctl = invoke(f2)
    print(f"C  control: same flow, framework 0x07-anchored at h=749450              -> {r_ctl}")
    if r_ref == ("REFUSE", "CONTRACT_ASSENT_INVALID") and (r_prose.verdict, r_prose.refusal_code) == ("ADMIT", None) and r_ctl == ("ADMIT", None):
        print("CONFIRMED: for a framework without its own 0x07 the reference judges framework assents against decision_now (REFUSE after 72 h) "
              "while SPEC-05:46 prescribes the child contract's anchor (ADMIT) — honest framework flows split between prose- and reference-conformant verifiers")
        return 0
    print(f"NOT REPRODUCED: ref={r_ref} prose={(r_prose.verdict, r_prose.refusal_code)} control={r_ctl}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
