#!/usr/bin/env python3
"""PoC ADP-03 — chained mempool `OP_NAME_UPDATE`s: the observer reports only the update that spends the
last CONFIRMED name output; an owner-signed revocation chained behind another pending update is invisible.

Slice: tools/nc_rpc_adapter.py `_discover_mempool_name_updates` (called from `_discover_name_lineages`
and `pre_effect_recheck`).

SPEC-02 §1.1 promises Tier 1 "absence of spends or name updates in the active chain and its locally
observed mempool"; §3.3(4) says a valid owner-authored SIGHASH_ALL mempool `OP_NAME_UPDATE` that changes or
removes `link.grant` "immediately accelerates revocation locally (`NAME_ROLE_CHANGED`)".

`_discover_mempool_name_updates` only matches mempool txs whose input is `(last_confirmed.txid,
last_confirmed.vout)`. Namecoin accepts a `NAME_UPDATE` whose name input is itself still in the mempool
(nc28.0 `CheckNameTransaction`: "If the name input is pending ... return true", names/main.cpp), and the
wallet's `name_update` builds on a pending update by default. So when the owner has ANY earlier update
pending (M1: routine renewal / unrelated value tweak) and then rotates or removes a compromised role key
(M2, spending M1's output), the ChainView carries only M1 and the verifier keeps honouring the old key —
no `NAME_ROLE_CHANGED`, no closure — until both confirm.

Reachability: two ordinary owner-signed txs in the node's mempool, M1 = NAME_UPDATE(same value) spending the
confirmed name output, M2 = NAME_UPDATE(new `link.grant`) spending M1:0. Both carry real BIP-143 SIGHASH_ALL
signatures. The beneficiary is whoever holds the role key being revoked (e.g. a stolen `link.grant` hot key).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapter_poc_kit import MockNode, banner, k, observer, sl, sv, tx_json, verifier  # noqa: E402

NAME = "id/adp03-school"


def setup():
    node = MockNode(start_height=200)
    sk, pk = k.key("adp03-owner")
    spk = k.p2wpkh_spk(pk)
    pol = {"kind": "key", "pk": pk}
    grant_old = sl.xonly_pubkey(sl.deterministic_privkey("adp03-grant-compromised"))
    grant_new = sl.xonly_pubkey(sl.deterministic_privkey("adp03-grant-rotated"))
    v_old = sl.jcs_encode({"link": {"grant": grant_old}})
    v_new = sl.jcs_encode({"link": {"grant": grant_new}})
    rand = b"\x07" * 20
    nn = k.name_new_tx(spk, NAME, rand)
    node.mine([nn])
    for _ in range(12):
        node.mine([])
    fu = k.firstupdate_tx(nn, sk, pk, spk, NAME, rand, v_old)      # self-funded SIGHASH_ALL FIRSTUPDATE
    node.mine([fu])
    for _ in range(3):
        node.mine([])
    return node, sk, pk, spk, pol, v_old, v_new, fu


def judge(node: MockNode, pol: dict, fu: bytes, *, recheck_of: dict | None = None, obs=None):
    obs = obs or observer(node)
    if recheck_of is None:
        cv = obs.build_chain_view(extra_names=[NAME], extra_policies=[pol])
    else:
        cv = obs.pre_effect_recheck(recheck_of, [])
    ch = sv.ChainView(cv)
    v = verifier()
    obs_err = v.check_chain_observation(ch)
    reg = {"txid": tx_json(fu)["txid"], "vout": 0}
    rec, err = v.resolve_name(NAME, ch, expected_owner_policy=pol, expected_registration=reg)
    assert err is None and rec is not None, err
    _pol, role_err = v.resolve_role_policy(rec, "grant", recent_block_height=ch.tip_height)
    mus = [m.get("txid", "")[:12] for m in cv["names"][NAME].get("mempool_updates", [])]
    return cv, obs, obs_err, role_err, mus


def main() -> int:
    banner("ADP-03  chained mempool OP_NAME_UPDATE: revocation behind a pending update is invisible to Tier 1")

    # control 1: empty mempool
    node, sk, pk, spk, pol, v_old, v_new, fu = setup()
    _, _, o0, r0, m0 = judge(node, pol, fu)
    print(f"[control] empty mempool:                         observation={o0} link.grant -> {r0}  mempool_updates={m0}")

    # control 2: revocation spends the confirmed name output directly
    node, sk, pk, spk, pol, v_old, v_new, fu = setup()
    m_direct = k.update_tx(fu, 0, sk, pk, spk, NAME, v_new)
    node.broadcast(m_direct)
    _, _, o1, r1, m1l = judge(node, pol, fu)
    print(f"[control] M2 spends confirmed output directly:   observation={o1} link.grant -> {r1}  mempool_updates={m1l}")

    # attack/gap: M1 (no-op) pending, M2 (rotation) chained on M1
    node, sk, pk, spk, pol, v_old, v_new, fu = setup()
    m1 = k.update_tx(fu, 0, sk, pk, spk, NAME, v_old)
    m2 = k.update_tx(m1, 0, sk, pk, spk, NAME, v_new)
    node.broadcast(m1)
    node.broadcast(m2)
    cv, obs, o2, r2, m2l = judge(node, pol, fu)
    m1_id, m2_id = tx_json(m1)["txid"], tx_json(m2)["txid"]
    print(f"[gap]     M1 (same value) pending, M2 (rotated link.grant) spends M1:0:")
    print(f"          node mempool = [{m1_id[:12]}.., {m2_id[:12]}..]; gettxout(M1:0, include_mempool) = {node._rpc('gettxout', m1_id, 0, True)}")
    print(f"          observation={o2} link.grant -> {r2}  mempool_updates={m2l}  (M2 reported: {m2_id[:12] in m2l})")

    # the pre-effect recheck has the same blind spot
    _, _, o3, r3, m3l = judge(node, pol, fu, recheck_of=cv, obs=obs)
    print(f"[gap]     pre_effect_recheck on that view:       observation={o3} link.grant -> {r3}  mempool_updates={m3l}")

    bug = (
        o0 is None and r0 is None
        and o1 is None and r1 == "NAME_ROLE_CHANGED"
        and o2 is None and r2 is None and m2l == [m1_id[:12]]
        and o3 is None and r3 is None
    )
    print()
    if bug:
        print("[CONFIRMED] ADP-03: with M1->M2 chained in the reading node's mempool the ChainView lists only M1, so "
              "resolve_role_policy() returns no NAME_ROLE_CHANGED (build_chain_view AND pre_effect_recheck), while the "
              "same rotation spending the confirmed output directly is refused.")
        return 0
    print("[NOT REPRODUCED] ADP-03")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
