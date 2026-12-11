#!/usr/bin/env python3
"""C-07 (+ X-06) — `h_formation` is chosen by the bundle, not by the contract.

Fixture: build_refusal_matrix._contract_fx() re-drafted with party client-1 name-pinned to id/alice,
a neutral BIP-340 arbiter/moderator N (arbiter_signing_policy + moderation.moderator_key), and an
arbiter_or_both seal confirmed at 749000 (seal height = cascade step 3).
Breaching party alice later (749800) self-updates `link.grant` to N's PUBLIC key (no secret
needed).  Anyone may mint extra 0x07(contract_id) anchors (0x07 needs no authorisation):
an early one @749100 and a late one @749900.
C-07 exploit: the SAME neutral-arbiter termination and the SAME moderator verdict ADMIT with no
anchor / the early anchor / a garbage txid (silently ignored), but REFUSE WIRE_SIGNATURE when the
presenter attaches the late (authentic) 0x07 -> verifier outcome depends on presenter choice.
X-06 exploit: the same contract unsealed with window.not_before_height = 0 and no anchor resolves
h_formation = tip, so alice's post-formation update alone turns a valid arbiter termination into
WIRE_SIGNATURE (breaching-party DoS).
Negative control: before alice's update every variant ADMITs.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, add_owner_update, finalize, h32, kp, rm, run, sl, spk_hex  # noqa: E402

R = H.Result("C-07")
f = rm._contract_fx()
K = f["_keys"]
N = kp("c07-neutral")
ab = sl.canonical_branch_pair(kp("cseal-a")["comp"], kp("cseal-b")["comp"])


def mk_contract(sealed: bool = True, nb: int = 749000) -> dict:
    c = copy.deepcopy(f["bundle"]["contract"])
    c["parties"][0] = {"name_pin": {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]},
                       "party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [K["alice_gr"]["xonly"]]}}
    c["arbiter_signing_policy"] = {"m": 1, "pks": [N["xonly"]]}
    c["moderation"] = {"moderator_key": N["xonly"], "moderator_kind": "organization", "rules_sha256": h32("c07-rules")}
    if sealed:
        pol = {"keys": {"a": ab["a"], "arbiter": kp("c07-arb-onchain")["comp"], "b": ab["b"]}, "kind": "branch", "template": "arbiter_or_both"}
        c["seal"] = {"script_policy": pol, "txid": h32("c07-seal"), "vout": 0}
    else:
        c.pop("seal", None)
    c["window"] = {"not_after_height": 770000, "not_before_height": nb}
    return c


def mk_chain(c: dict, alice_update: bool) -> dict:
    ch = copy.deepcopy(f["chain"])
    if "seal" in c:
        ch["txs"][c["seal"]["txid"]] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(c["seal"]["script_policy"])}}}
    for tag, hh in (("early", 749100), ("late", 749900)):
        ch["txs"][h32(f"c07-0x07-{tag}")] = {"block_time": 1795218000 + (hh - 748000), "confirmed_height": hh,
                                             "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(c)).hex(), "outputs": {}}
    if alice_update:
        val = json.loads(sl.parse_name_output_raw(bytes.fromhex(ch["names"]["id/alice"]["updates"][-1]["output_script_hex"]))["value_bytes"])
        val["link"]["grant"] = N["xonly"]  # breaching party points its own link.grant at the arbiter's PUBLIC key
        add_owner_update(ch, "id/alice", height=749800, txid=h32("c07-alice-upd"), value=val)
    return ch


def term(c):
    return sl.sign_envelope({"contract_id": sl.object_id(c), "genesis": GEN, "issued_at": 1795220000, "network": "main", "reason": "Arbiter ruling",
                             "termination_branch": "arbiter", "type": "seallink-termination/1"}, [N["sk"]])


def verdict(c):
    return sl.sign_envelope({"contract_id": sl.object_id(c), "genesis": GEN, "grant_id": h32("c07-grant"), "network": "main", "ordinal": 1,
                             "request_salted_sha256": h32("rq"), "response_salted_sha256": h32("rs"), "rules_sha256": h32("c07-rules"),
                             "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "r1"}, [N["sk"]])


def both(c, ch, anchor):
    ti = {"chain": copy.deepcopy(ch), "contract": c, "termination": term(c)}
    vi = {"chain": copy.deepcopy(ch), "contract": c, "verdict": verdict(c)}
    if anchor:
        ti["contract_anchor_txid"] = anchor
        vi["contract_anchor_txid"] = anchor
    return (run("termination", finalize(ti)), run("verdict", finalize(vi)))


OK2 = (("ADMIT", None), ("ADMIT", None))
c = mk_contract()
pre, post = mk_chain(c, False), mk_chain(c, True)
for lab, anc in (("no anchor", None), ("early 0x07", h32("c07-0x07-early")), ("late 0x07", h32("c07-0x07-late"))):
    R.check(f"CONTROL (before alice's update), {lab}: termination & verdict admit", both(c, pre, anc), OK2)
R.check("after alice's update, no anchor (seal height): termination & verdict ADMIT", both(c, post, None), OK2)
R.check("after alice's update, early authentic 0x07: termination & verdict ADMIT", both(c, post, h32("c07-0x07-early")), OK2)
R.check("after alice's update, garbage anchor silently ignored: ADMIT", both(c, post, h32("garbage")), OK2)
R.check("EXPLOIT: after alice's update, LATE authentic 0x07 flips the same evidence to WIRE_SIGNATURE",
        both(c, post, h32("c07-0x07-late")), (("REFUSE", "WIRE_SIGNATURE"), ("REFUSE", "WIRE_SIGNATURE")))

cu = mk_contract(sealed=False, nb=0)
ti_pre = {"chain": mk_chain(cu, False), "contract": cu, "termination": term(cu)}
ti_post = {"chain": mk_chain(cu, True), "contract": cu, "termination": term(cu)}
for k in ("c07-0x07-early", "c07-0x07-late"):
    ti_pre["chain"]["txs"].pop(h32(k))
    ti_post["chain"]["txs"].pop(h32(k))
R.check("X-06 CONTROL: unsealed/unanchored nb=0 contract, before update: arbiter termination admits", run("termination", finalize(ti_pre)), ("ADMIT", None))
R.check("X-06 EXPLOIT: h_formation = tip -> breaching party's later update DoSes the arbiter", run("termination", finalize(ti_post)), ("REFUSE", "WIRE_SIGNATURE"))
R.note("spec: SPEC-05:71-75 (4-step cascade, 'else' fall-through, step 4 tip), :58 (0x07 unauthorised), :76 (slice at h_formation)")
R.note("code: tools/seallink_verifier.py:17589-17621 (_resolve_contract_formation_height: any confirmed 0x07 wins, invalid falls through, tip fallback)")
R.finish("CLASS I LOW CONFIRMED")
