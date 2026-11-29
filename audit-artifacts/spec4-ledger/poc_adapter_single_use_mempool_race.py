#!/usr/bin/env python3
"""PoC ADP-01 — stale mempool snapshot turns an HONEST single-use grantee spend into
`absent_from_utxo` -> `SEAL_SPENT` + PERMANENT journal closure.

Slice: tools/nc_rpc_adapter.py (`build_chain_view`, `_get_raw_tx`, `_find_spender_cold`).

Flow under test (SPEC-02 §6.2): the grantee spends a `single_use_1_of_2` seal via branch 0 with an
`OP_RETURN 0x11` frame and presents the invocation while that use-tx is still unconfirmed. The spec
row for this is `pending_confirm` -> `CHAIN_DEPTH_INSUFFICIENT`, "Refuse without closure; retryable".

The adapter snapshots `getrawmempool` ONCE at the start of the bracket and later asks
`gettxout(seal, include_mempool=true)`. If the use-tx reaches the reading node's mempool between those
two RPCs (ordinary P2P propagation right after the grantee broadcast), then
  * `gettxout` is `null` (the live mempool spends the seal),
  * the spender is not in the stale snapshot, and `_get_raw_tx(use_txid)` DROPS the unconfirmed tx the node
    just returned because it is "not in mempool_set" (nc_rpc_adapter.py:670),
  * the block scan finds nothing,
so the output is reported `absent_from_utxo = true` with no spender. The tip did not move, so the bracket
is `consistent` and the verifier accepts the observation, classifies the seal as `revoked`, and writes a
permanent `SEAL_SPENT` closure for the grant. The grant is burned at this executor although the only
thing that happened on the network is the honest branch-0 use.

Reachability: no attacker transaction at all — one honest tx (`use_tx`) that enters the node's mempool
after `getrawmempool` answered and before `gettxout` is asked. Every RPC answer below is what a real
nc28.0 node returns in that interleaving.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapter_poc_kit import MockNode, REGTEST_GENESIS, banner, coin_tx, k, observer, sl, sv, tx_json, verifier  # noqa: E402

INV_CA = "ab" * 32          # content_addr(invocation/1) committed by the grantee's 0x11 frame
GRANT_ID = "cd" * 32
SEAL_VALUE = 100_000


def build(arrival: str):
    node = MockNode(start_height=300)
    _isk, ipk = k.key("adp01-issuer")
    gsk, gpk = k.key("adp01-grantee")
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": ipk, "grantee": gpk}}
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    seal_raw = coin_tx(su_spk, value=SEAL_VALUE)
    node.mine([seal_raw])
    for _ in range(3):
        node.mine([])
    seal_txid = tx_json(seal_raw)["txid"]
    seal = {"txid": seal_txid, "vout": 0, "script_policy": su_pol}

    # Honest grantee use: branch 0 witness [sig_grantee, "", witnessScript] (real BIP-143 SIGHASH_ALL) + 0x11 frame.
    vouts = [(0, sl.encode_opreturn(0x11, INV_CA)), (SEAL_VALUE - 10_000, k.p2wpkh_spk(gpk))]
    prev_le = bytes.fromhex(seal_txid)[::-1]
    unsigned = sl.parse_raw_tx(k.raw_tx(2, [(prev_le, 0, b"", 0xFFFFFFFF, [])], vouts))
    z = sl.compute_bip143_sighash(unsigned, 0, su_ws, SEAL_VALUE, 0x01)
    use_raw = k.raw_tx(2, [(prev_le, 0, b"", 0xFFFFFFFF, [k.ecdsa_sign(z, gsk), b"", su_ws])], vouts)
    use_txid = tx_json(use_raw)["txid"]

    if arrival == "before":          # control: use-tx already in the mempool when the bracket opens
        node.broadcast(use_raw)
    elif arrival == "during":        # race: use-tx is accepted right after getrawmempool was answered
        def after_snapshot(n: MockNode):
            snap = list(n.mempool)
            if use_txid not in n.mempool:
                n.broadcast(use_raw)
            return snap
        node.hooks["getrawmempool"] = after_snapshot
    return node, seal, use_raw, use_txid


def evaluate(node: MockNode, seal: dict, use_txid: str, journal: sv.FencedJournal):
    obs = observer(node)
    # Wire hints exactly as a presentation carries them: the grant seal {txid, vout, script_policy} + invocation use_txid.
    cv = obs.build_chain_view(wire_objects=[{"seal": seal, "use_txid": use_txid}])
    ch = sv.ChainView(cv)
    v = verifier()
    obs_err = v.check_chain_observation(ch)
    state, code, _ = v.evaluate_single_use_seal(seal, use_txid, INV_CA, 1, ch, journal=journal, grant_id=GRANT_ID)
    return cv, obs_err, state, code


def new_journal() -> sv.FencedJournal:
    j = sv.FencedJournal("11" * 32)
    j.bind_chain("regtest", REGTEST_GENESIS)
    return j


def main() -> int:
    banner("ADP-01  stale mempool snapshot: honest single-use 0x11 spend -> absent_from_utxo -> permanent SEAL_SPENT closure")

    # --- control: use-tx present before the bracket opens
    node, seal, use_raw, use_txid = build("before")
    j_ctl = new_journal()
    cv, obs_err, state, code = evaluate(node, seal, use_txid, j_ctl)
    out = cv["txs"][seal["txid"]]["outputs"]["0"]
    print(f"[control] use-tx in mempool BEFORE the bracket: seal output = {{spent_by_txid: {str(out.get('spent_by_txid'))[:16]}.., absent_from_utxo: {out.get('absent_from_utxo')}}}")
    print(f"[control] check_chain_observation={obs_err}  single-use state={state}/{code}  closures written={len(j_ctl.closures)}")
    control_ok = (obs_err is None and state == "pending_confirm" and code == "CHAIN_DEPTH_INSUFFICIENT" and not j_ctl.closures)

    # --- race: identical chain, identical honest tx, arriving between getrawmempool and gettxout
    node, seal, use_raw, use_txid = build("during")
    j = new_journal()
    cv, obs_err, state, code = evaluate(node, seal, use_txid, j)
    out = cv["txs"][seal["txid"]]["outputs"]["0"]
    live_mp = node._rpc("getrawmempool")
    print()
    print(f"[race]    reading node's live mempool at the end of the bracket contains the use-tx: {use_txid in live_mp}")
    print(f"[race]    bracket consistent={cv['observation_bracket']['consistent']}  check_chain_observation={obs_err}")
    print(f"[race]    ChainView seal output = {{spent_by_txid: {out.get('spent_by_txid')}, absent_from_utxo: {out.get('absent_from_utxo')}}}; use-tx in ChainView.txs: {use_txid in cv['txs']}")
    print(f"[race]    single-use state={state}/{code}  closures written={len(j.closures)}")
    closure = j.lookup_closure({"subject_id": GRANT_ID, "subject_kind": "grant"})
    print(f"[race]    journal closure for grant: cause={closure and closure.get('cause')} spend_txid={closure and closure.get('spend_txid')}")

    # --- aftermath: the honest use confirms; the chain says ready_once, but the grant is already permanently closed
    node.hooks.clear()
    node.mine([use_raw])
    node.mine([])
    cv2, obs_err2, state2, code2 = evaluate(node, seal, use_txid, j)
    still_closed = j.lookup_closure({"subject_id": GRANT_ID, "subject_kind": "grant"}) is not None
    print()
    print(f"[after]   use-tx confirmed at depth 2: chain-only single-use state={state2}/{code2}; grant closure still in journal: {still_closed}")

    bug = (
        control_ok
        and obs_err is None
        and cv["observation_bracket"]["consistent"] is True
        and out.get("absent_from_utxo") is True
        and "spent_by_txid" not in out
        and use_txid in live_mp
        and state == "revoked" and code == "SEAL_SPENT"
        and closure is not None and closure.get("cause") == "SEAL_SPENT"
        and state2 == "ready_once" and still_closed
    )
    print()
    if bug:
        print("[CONFIRMED] ADP-01: an honest branch-0 0x11 spend that reaches the mempool between `getrawmempool` and "
              "`gettxout` is reported as absent_from_utxo; Tier1Verifier writes a permanent SEAL_SPENT closure "
              "(spec row: pending_confirm / CHAIN_DEPTH_INSUFFICIENT, no closure).")
        return 0
    print("[NOT REPRODUCED] ADP-01")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
