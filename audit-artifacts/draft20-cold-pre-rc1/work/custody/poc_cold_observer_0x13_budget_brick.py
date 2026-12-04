#!/usr/bin/env python3
"""CUSTODY-04 PoC — residual of D20-FIX-09: the key holder of ANY tracked name lineage (e.g. the superseded B_1 kept by a hostile
ex-guardian / thief of a rotated-away key) makes every cold observer answer CHAIN_UNHEALTHY with ~64 standard transactions.

`ColdNamecoinObserver.build_chain_view` Step 4b (tools/nc_rpc_adapter.py) follows the `b2_reg_txid` of EVERY well-formed 0x13 frame
found on a confirmed NAME_UPDATE of a tracked lineage — regardless of whether the frame is inert for the automaton — runs
`name_history` on the name it points at, and when `len(name_registrations) >= max_hint_names (64)` sets
`rebind_budget_exhausted -> node_reachable = False`, which `Tier1Verifier.check_chain_observation` refuses as CHAIN_UNHEALTHY.

The verifier itself needs none of those lineages: SPEC-04 §6.1 item 1 orders "B_1-only checks BEFORE b2_reg", so the same frames
are inert (ward / superseded B_1) and the origin ADMITs when the ChainView simply omits the undiscovered names (part C).

Offline: replays a recorded RPC transcript of a private Namecoin Core nc28.0 regtest node (evidence/, built by
evidence/live_nc28_0x13_budget_setup.py: 66 standard self-updates of `id/k5-b1`, each with one 82-byte 0x13 frame pointing at the
OP_NAME_FIRSTUPDATE of a different pre-existing stranger name).
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
import nc_rpc_adapter as nca  # noqa: E402

HERE = Path(__file__).resolve().parent
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


tr = json.loads((HERE / "evidence" / "nc28_regtest_0x13_budget_transcript.json").read_text(encoding="utf-8"))
replay = {c["key"]: c for c in tr["calls"]}
n_calls = {"n": 0}


def replay_rpc(method: str, *args, **_kw):
    n_calls["n"] += 1
    ent = replay.get(json.dumps([method, list(args)], sort_keys=True, separators=(",", ":")))
    if ent is None:
        raise RuntimeError(f"replay miss: {method} {args!r}")
    if "error" in ent:
        raise RuntimeError(ent["error"])
    return copy.deepcopy(ent["result"])


def observe(names: list[str], **kw):
    n_calls["n"] = 0
    obs = nca.ColdNamecoinObserver(replay_rpc, [("peer-1", replay_rpc)], network="regtest", clock_mode="regtest_deterministic",
                                   allow_local_clock_for_testing=True)
    cv = obs.build_chain_view(extra_names=names, **kw)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"])
    return cv, v.check_chain_observation(sv.ChainView(cv)), n_calls["n"]


print("A. The chain (recorded from nc28.0, -acceptnonstdtxn=0)")
setup = json.loads((HERE / "evidence" / "live_nc28_0x13_budget_setup.out.json").read_text(encoding="utf-8"))
check(len(setup["frames"]) == 66 and all(f["allowed"] is True for f in setup["frames"]),
      "66 self-updates of the tracked name, each carrying one 82-byte SLNK 0x13 frame, all passed testmempoolaccept (standard) and were mined")
hist = replay[json.dumps(["name_history", ["id/k5-b1"]], sort_keys=True, separators=(",", ":"))]["result"]
n_13 = 0
targets = set()
for h in hist:
    txd = replay[json.dumps(["getrawtransaction", [h["txid"], True]], sort_keys=True, separators=(",", ":"))]["result"]
    for o in txd["vout"]:
        hx = o["scriptPubKey"]["hex"]
        if hx.startswith("6a05534c4e4b13"):
            d = sl.decode_opreturn(bytes.fromhex(hx))
            n_13 += 1
            targets.add(d["b2_reg_txid"])
print(f"  id/k5-b1: {len(hist)} confirmed name operations, {n_13} well-formed 0x13 frames, {len(targets)} distinct b2_reg_txid targets (other people's names)")
check(n_13 == 66 and len(targets) == 66, "every frame names a different stranger registration; none carries a T_offer consent input (all are inert for any automaton)")

print("\nB. REAL ColdNamecoinObserver on that chain")
cv, obs_err, calls = observe(["id/k5-b1"])
print(f"  default budget (max_hint_names=64): node_reachable={cv['node_reachable']} names_in_view={len(cv['names'])} rpc_calls={calls} -> check_chain_observation = {obs_err}")
check(cv["node_reachable"] is False and obs_err == "CHAIN_UNHEALTHY", "default cold observation of the tracked name is CHAIN_UNHEALTHY (every entry point refuses before looking at any object)")
cv2, obs_err2, calls2 = observe(["id/k5-b1"], max_hint_names=128)
print(f"  max_hint_names=128               : node_reachable={cv2['node_reachable']} names_in_view={len(cv2['names'])} rpc_calls={calls2} -> {obs_err2}")
check(cv2["node_reachable"] is True and obs_err2 is None, "control: only the name budget flips the verdict (the attacker scales linearly: one more tx per extra budget unit)")
cv3, obs_err3, calls3 = observe(["id/victim"])
print(f"  unrelated name on the same chain  : node_reachable={cv3['node_reachable']} names_in_view={len(cv3['names'])} rpc_calls={calls3} -> {obs_err3}")
check(cv3["node_reachable"] is True and len(cv3["names"]) == 1,
      "D20-FIX-09 holds for strangers: confirmed 0x13 frames on an UNTRACKED name are not followed (1 name, no extra RPC)")

print("\nC. The automaton never needed those lineages (frames are inert before b2_reg is inspected)")
c1 = L.load_case("d12-h1-unknown-preimage-0x13-ignored-on-ward-admit")
st1, e1 = L.run_origin(c1["inputs"])
print(f"  vector d12-h1-unknown-preimage-0x13-ignored-on-ward-admit: {L.verdict(st1, e1)}")
c2 = L.load_case("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
inp2 = c2["inputs"]
ch2 = copy.deepcopy(inp2["chain"])
L.set_tip(ch2, 750300)
for i in range(70):       # 70 frames on the SUPERSEDED B_1 (after B_2 was promoted at 749644), b2 targets not present in the ChainView
    L.append_update(ch2, "id/child-leo", 749700 + i, value=b"{}", opreturn_hex=L.frame_0x13(L.h32(f"cand{i}"), L.h32(f"stranger-fu-{i}"), 0, 144), version=0x7100)
st2, e2 = L.run_origin(inp2, chain=ch2)
print(f"  recovered origin (B_2 active) whose superseded B_1 carries 70 such frames, b2 lineages absent from the view: {L.verdict(st2, e2)}")
check(e1 is None and e2 is None and st2["binding"]["name"] == "id/child-leo-ok2",
      "Tier1Verifier ADMITs both: the only component that refuses is the adapter's global node_reachable=False")

print("\nD. Prose")
s2 = (REPO / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
s4 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
check("max_hint_names" not in s2 and "max_hint_names" not in s4, "no normative text defines a name-discovery budget or what an adapter must do when it is exceeded")
check("so post-rebind corruption of `B_1` NEVER poisons completed `B_2`" in s4, "SPEC-04 §6.1 item 4: 'post-rebind corruption of B_1 NEVER poisons completed B_2'")
check("zero charge against `MAX_AUTOMATON_STEPS`, and no DoS" in s4, "SPEC-04 §6.1 item 1: an inert 0x13 causes 'no state transition, zero charge against MAX_AUTOMATON_STEPS, and no DoS'")

print()
L.finish(ok, "64 standard self-updates with inert 0x13 frames on any tracked lineage (e.g. a superseded B_1) make the reference cold observer return "
             "node_reachable=False / CHAIN_UNHEALTHY for the whole view, although the automaton treats every one of those frames as inert.")
