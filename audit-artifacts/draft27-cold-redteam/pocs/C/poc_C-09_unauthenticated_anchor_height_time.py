#!/usr/bin/env python3
"""C-09 (+ X-07) — `anchor_height` / `anchor_time` are unauthenticated inputs of
verify_assent / verify_contract_assents (SPEC-05:43 step (4) only checks that both are present;
SPEC-05:73 makes a supplied `anchor_height` cascade step 2 of h_formation).  CLASS II.

(1) Reference defends in its own integrations: the invocation path derives the pair from a
    verified 0x07 (`_resolve_child_0x07_anchor`) or verified 0x01/0x02 root-grant anchor
    (tools/seallink_verifier.py:20286-20316, 20361-20372) and never reads bundle heights; when a
    contract_anchor_txid IS supplied, a disagreeing anchor_time is refused CHAIN_FRAME_INVALID.
(2) The normative API as wired by the conformance runner contract (RUNNERS.md:239 lists
    anchor_height/anchor_time next to presenter evidence such as assent_anchors) accepts caller
    values: 6-month-old abandoned assents (re-anchored via 0x01 today, which anyone can do) are
    ADMITTED by claiming anchor_time = issued_at + 1h; and the caller picks the h_formation /
    h_anchor used for the neutrality slice and ward roster (X-07).
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, add_owner_update, finalize, h32, kp, rm, run, sl, spk_hex  # noqa: E402

R = H.Result("C-09")
f = rm._contract_fx()
K = f["_keys"]
c = copy.deepcopy(f["bundle"]["contract"])
cid = sl.object_id(c)
ch = copy.deepcopy(f["chain"])
tip, now = ch["tip_height"], ch["now"]
OLD = now - 180 * 86400  # assents signed ~6 months ago and abandoned (72h validity)
assents, anchors = [], {}
for pid, role, k in (("client-1", "client", K["alice_gr"]), ("worker-1", "worker", K["agent_req"])):
    a = sl.sign_envelope({"expires_at": OLD + 72 * 3600, "genesis": GEN, "issued_at": OLD, "network": "main", "nonce": h32(f"c09-{pid}"),
                          "party_id": pid, "party_role": role, "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k["sk"]])
    atx = h32(f"c09-{pid}-0x01")
    ch["txs"][atx] = {"block_time": now - 600, "confirmed_height": tip - 5, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a)).hex(), "outputs": {}}
    assents.append(a)
    anchors[pid] = {"txid": atx}
base = {"chain": ch, "contract": c, "assents": assents, "assent_anchors": anchors}

# (1) chain-derived anchors defend
R.check("(1) live/unanchored evaluation refuses the stale assents", run("contract_assents", finalize(copy.deepcopy(base))), ("REFUSE", "CONTRACT_ASSENT_INVALID"))
ch07 = copy.deepcopy(ch)
ch07["txs"][h32("c09-0x07")] = {"block_time": now - 300, "confirmed_height": tip - 2, "opreturn_hex": sl.encode_opreturn(0x07, cid).hex(), "outputs": {}}
R.check("(1) genuine 0x07 anchor -> anchor_time derived from chain -> stale assents refused",
        run("contract_assents", finalize({**copy.deepcopy(base), "chain": ch07, "contract_anchor_txid": h32("c09-0x07")})), ("REFUSE", "CONTRACT_ASSENT_INVALID"))
R.check("(1) genuine 0x07 + disagreeing caller anchor_time -> CHAIN_FRAME_INVALID",
        run("contract_assents", finalize({**copy.deepcopy(base), "chain": ch07, "contract_anchor_txid": h32("c09-0x07"), "anchor_height": tip - 2, "anchor_time": OLD + 3600})),
        ("REFUSE", "CHAIN_FRAME_INVALID"))
# (2) spec-literal API wiring: caller-supplied pair, only the pairing check applies
R.check("(2) CLASS II: caller anchor_height=tip, anchor_time=issued_at+1h -> abandoned assents ADMITTED",
        run("contract_assents", finalize({**copy.deepcopy(base), "anchor_height": tip, "anchor_time": OLD + 3600})), ("ADMIT", None))

# X-07: the caller-chosen anchor_height also chooses h_formation / h_anchor
N = kp("c09-neutral")
cx = copy.deepcopy(f["bundle"]["contract"])
cx["parties"][0] = {"name_pin": {"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]},
                    "party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [K["alice_gr"]["xonly"]]}}
cx["arbiter_signing_policy"] = {"m": 1, "pks": [N["xonly"]]}
cidx = sl.object_id(cx)
chx = copy.deepcopy(f["chain"])
chx["txs"][cx["seal"]["txid"]] = {"block_time": 1795218980, "confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(cx["seal"]["script_policy"])}}}
ax, anx = [], {}
for pid, role, k in (("client-1", "client", K["alice_gr"]), ("worker-1", "worker", K["agent_req"])):
    a = sl.sign_envelope({"expires_at": 1795400000, "genesis": GEN, "issued_at": 1795219000, "network": "main", "nonce": h32(f"c09x-{pid}"),
                          "party_id": pid, "party_role": role, "target_id": cidx, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k["sk"]])
    atx = h32(f"c09x-{pid}-0x01")
    chx["txs"][atx] = {"block_time": 1795219485, "confirmed_height": 749500, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a)).hex(), "outputs": {}}
    ax.append(a)
    anx[pid] = {"txid": atx}
val = json.loads(sl.parse_name_output_raw(bytes.fromhex(chx["names"]["id/alice"]["updates"][-1]["output_script_hex"]))["value_bytes"])
val["link"]["grant"] = N["xonly"]
add_owner_update(chx, "id/alice", height=749800, txid=h32("c09x-alice-upd"), value=val)
xin = {"chain": chx, "contract": cx, "assents": ax, "assent_anchors": anx, "anchor_time": 1795219485}
r_early = run("contract_assents", finalize({**copy.deepcopy(xin), "anchor_height": 749600}))
r_late = run("contract_assents", finalize({**copy.deepcopy(xin), "anchor_height": 749900}))
R.check("X-07: caller anchor_height 749600 (before party's key change) -> ADMIT", r_early, ("ADMIT", None))
R.check("X-07: caller anchor_height 749900 (after) -> REFUSE (same contract, same assents, same chain)", r_late[0], "REFUSE")
R.note(f"X-07 late-height refusal code: {r_late[1]}")
R.note("spec: SPEC-05:43 (4) pairing-only check, :46 freshness vs anchor_time, :73 cascade step 2; CONFORMANCE.md:44 forbids presenter heights (unenforced by the API contract)")
R.note("reference defence: tools/seallink_verifier.py:10820-10842 (0x07-derived pair must match; else caller pair used after a pairing check), 20286-20330 & 20362-20389 (internal callers derive the pair from verified anchors)")
R.finish("CLASS II LOW CONFIRMED")
