#!/usr/bin/env python3
"""C-19 — verify_termination is non-monotonic in confirmation depth and checks the statement
against LIVE keys, so the same termination evidence flips ADMIT -> REFUSE -> ADMIT over time.

Fixture: build_refusal_matrix._contract_fx() (either_of_2 seal confirmed @749000) with party
client-1 name-pinned to id/alice (signing key = live link.grant).  alice signs an `either_party`
termination and spends the seal with a 0x08 frame.  operator_min_depth = 6.
Exploit: spend in mempool -> ADMIT; first confirmation (depth 1) -> CHAIN_DEPTH_INSUFFICIENT;
depth 6 -> ADMIT again.  After alice later rotates link.grant, the identical (already accepted)
statement + spend is refused.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, add_owner_update, finalize, h32, kp, rm, run, sl, spk_hex  # noqa: E402

R = H.Result("C-19")
f = rm._contract_fx()
K = f["_keys"]
c = copy.deepcopy(f["bundle"]["contract"])
c["parties"][0] = {"name_pin": {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]},
                   "party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [K["alice_gr"]["xonly"]]}}
tp = {"contract_id": sl.object_id(c), "genesis": GEN, "issued_at": 1795220000, "network": "main", "reason": "exit", "termination_branch": "either_party", "type": "seallink-termination/1"}
tenv = sl.sign_envelope(tp, [K["alice_gr"]["sk"]])
SIG = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def chain(state: str, depth: int | None = None, rotate: bool = False) -> dict:
    ch = copy.deepcopy(f["chain"])
    pol = c["seal"]["script_policy"]
    _, ws = sl.compile_script_policy(pol)
    stx = h32("c19-spend")
    ch["txs"][c["seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = stx
    t = {"inputs": [{"prev_txid": c["seal"]["txid"], "prev_vout": 0, "prevout_script_pubkey_hex": spk_hex(pol), "script_sig_hex": "", "witness": ["", SIG, ws.hex()]}],
         "opreturn_hex": sl.encode_opreturn(0x08, sl.signing_digest(tp).hex()).hex(), "outputs": {}}
    if state == "mempool":
        t["in_mempool"] = True
    else:
        t["confirmed_height"] = ch["tip_height"] - depth + 1
    ch["txs"][stx] = t
    if rotate:
        val = json.loads(sl.parse_name_output_raw(bytes.fromhex(ch["names"]["id/alice"]["updates"][-1]["output_script_hex"]))["value_bytes"])
        val["link"]["grant"] = kp("c19-alice-new-grant")["xonly"]
        add_owner_update(ch, "id/alice", height=ch["tip_height"] - 1, txid=h32("c19-rot"), value=val)
    return ch


def term(ch):
    return run("termination", finalize({"chain": ch, "contract": c, "spend_txid": h32("c19-spend"), "termination": tenv, "operator_min_depth": 6}, positive=False))


R.check("t0: termination spend in mempool -> ADMIT", term(chain("mempool")), ("ADMIT", None))
R.check("t1: first confirmation (depth 1 < 6) -> REFUSE", term(chain("confirmed", 1)), ("REFUSE", "CHAIN_DEPTH_INSUFFICIENT"))
R.check("t2: depth 6 -> ADMIT again", term(chain("confirmed", 6)), ("ADMIT", None))
r_rot = term(chain("confirmed", 6, rotate=True))
R.check("t3: after alice rotates link.grant, the same accepted evidence is refused", r_rot[0], "REFUSE")
R.note(f"t3 refusal code: {r_rot[1]}")
R.note("spec: SPEC-05:80 (mempool spend accepted; confirmed spend needs depth >= operator_min_depth), :79 (statements vs LIVE link.grant)")
R.note("code: tools/seallink_verifier.py:18002-18036 (_verify_0x08_spend: mempool ok, shallow confirmed -> CHAIN_DEPTH_INSUFFICIENT)")
R.finish("CLASS I LOW CONFIRMED")
