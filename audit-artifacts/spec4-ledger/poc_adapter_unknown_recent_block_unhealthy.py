#!/usr/bin/env python3
"""PoC ADP-04 — a presenter-supplied `recent_block` hash the node has never seen flips
`node_reachable = false`, so the whole observation is refused `CHAIN_UNHEALTHY` (retryable, "reading node
is ... unreachable") instead of the presenter-fault code `CHAIN_RECENCY_INVALID` (non-retryable).

Slice: tools/nc_rpc_adapter.py `_active_confirmed_height` (sets `self._hdr_rpc_failed = True` on ANY
`getblockheader` RuntimeError) + `build_chain_view` (`node_reachable = ... and not _hdr_rpc_failed`).

`_collect_wire_hints` copies every 64-char `recent_block` string from the untrusted wire object into
`target_blocks`; `build_chain_view` calls `_active_confirmed_height(bh)` for each. A real nc28.0 node answers
`getblockheader <unknown hash>` with RPC error -5 "Block not found" (and -8 for a non-hex string), which
`make_cli_rpc` raises as `RuntimeError`. The adapter cannot tell that apart from a dead node and reports the
reading node unreachable. SPEC-02 §4(2): "unverified presenter hints MUST NEVER be treated as ... chain
facts"; §4(4): an off-chain `recent_block` is `CHAIN_RECENCY_INVALID`.

Reachability: no on-chain action. The presenter puts any 64 hex chars (or 64 non-hex chars) in `recent_block`.
Control: a block hash the node KNOWS but that is not on the active chain (a real stale block) is handled
correctly (healthy view, hash simply absent from `blocks`).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapter_poc_kit import MockNode, banner, coin_tx, k, observer, sl, sv, tx_json, verifier  # noqa: E402


def main() -> int:
    banner("ADP-04  unknown presenter `recent_block` hash -> node_reachable=false -> CHAIN_UNHEALTHY for the whole view")
    node = MockNode(start_height=200)
    _sk, pk = k.key("adp04-issuer")
    pol = {"kind": "key", "pk": pk}
    seal_raw = coin_tx(k.p2wpkh_spk(pk))
    node.mine([seal_raw])                       # an honest, unspent, confirmed revocable seal
    node.mine([])
    stale = node.disconnect_tip()               # a real stale block the node still knows (header served, confirmations -1)
    node.mine([], salt="winner")
    node.mine([])
    seal = {"txid": tx_json(seal_raw)["txid"], "vout": 0, "script_policy": pol}
    active_hash = node.blocks[150]["hash"]
    v = verifier()

    def run(label: str, recent_block: str):
        obs = observer(node)
        cv = obs.build_chain_view(wire_objects=[{"seal": seal}, {"recent_block": recent_block}])
        ch = sv.ChainView(cv)
        obs_err = v.check_chain_observation(ch)
        st, code, _ = v.evaluate_seal(seal, ch)
        print(f"[{label}] recent_block={recent_block[:16]}..  node_reachable={cv['node_reachable']}  "
              f"in blocks={recent_block in cv['blocks']}  check_chain_observation={obs_err}  honest seal -> {st}/{code}")
        return cv, obs_err, st, code

    cv_a, e_a, st_a, c_a = run("control: active block ", active_hash)
    cv_s, e_s, st_s, c_s = run("control: stale block  ", stale["hash"])
    cv_u, e_u, st_u, c_u = run("attack : unknown hash ", "ab" * 32)
    cv_z, e_z, st_z, c_z = run("attack : non-hex 64ch ", "zz" * 32)

    reg = {c["code"]: c for c in __import__("json").loads((Path(__file__).resolve().parents[2] / "registry/refusal-codes.json").read_text())["codes"]}
    print()
    print(f"registry: CHAIN_UNHEALTHY retryable={reg['CHAIN_UNHEALTHY']['retryable']} ({reg['CHAIN_UNHEALTHY']['description']})")
    print(f"registry: CHAIN_RECENCY_INVALID retryable={reg['CHAIN_RECENCY_INVALID']['retryable']} ({reg['CHAIN_RECENCY_INVALID']['description']})")

    bug = (
        cv_a["node_reachable"] is True and e_a is None and st_a == "unspent" and active_hash in cv_a["blocks"]
        and cv_s["node_reachable"] is True and e_s is None and st_s == "unspent" and stale["hash"] not in cv_s["blocks"]
        and cv_u["node_reachable"] is False and e_u == "CHAIN_UNHEALTHY" and c_u == "CHAIN_UNHEALTHY"
        and cv_z["node_reachable"] is False and e_z == "CHAIN_UNHEALTHY"
    )
    print()
    if bug:
        print("[CONFIRMED] ADP-04: an unknown/garbage `recent_block` hint makes the adapter report the (perfectly healthy) "
              "reading node as unreachable; the verifier refuses everything in that view, including an unrelated honest "
              "unspent seal, with retryable CHAIN_UNHEALTHY instead of CHAIN_RECENCY_INVALID.")
        return 0
    print("[NOT REPRODUCED] ADP-04")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
