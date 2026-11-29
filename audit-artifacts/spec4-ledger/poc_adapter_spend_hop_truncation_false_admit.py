#!/usr/bin/env python3
"""PoC ADP-07 — `max_spend_hops` (default 16) silently truncates the spend-chain walk: the output at hop 17
is emitted WITHOUT `spent_by_txid` / `absent_from_utxo` although the node says it is spent. On the 0x0c
recovery-seal chain (whose records carry no per-hop outpoint, so every hop counts from the origin's
`recovery_seal`) this hides every recovery after the 17th -> Tier1Verifier ADMITS a superseded binding.

Slice: tools/nc_rpc_adapter.py `build_chain_view` step 4:
    if (op_txid, op_vout) in visited_ops or hop > max_spend_hops:
        continue                      # <- no flag, no error, no node_reachable=False
SPEC-02 §6.1: "confirmed output is absent from node's UTXO set (gettxout == null -> adapter MUST report
absent_from_utxo = true, NEVER silent unspent)". The verifier walks up to 257 recovery-seal hops
(`seen_rec_ops`), the adapter 16.

Scenario (the repo's own `build_refusal_matrix._base_origin_fixture()` ward origin, `dual_party_delayed`):
  rounds 1..17  disposer+arbiter spend the recovery seal with `0x0c <candidate>`; the bound owner cancels each
                one in time with an owner-authored `OP_NAME_UPDATE` carrying `0x10 <candidate>`;
  round 18      a further `0x0c` is NOT cancelled and matures (deadline <= tip): on chain the origin is now bound
                to the recovered name `id/child-leo-final`; the old binding `id/child-leo` is superseded.
Ground truth (declarative ChainView, every spend flagged): asserting the old binding -> ORIGIN_BINDING_INVALID.
Through the unmodified adapter with default budgets: the 17th continuation recovery seal comes back unflagged,
the 18th `0x0c` tx is not in the view, and the verifier returns ward / `id/child-leo` for the OLD binding.

Transcript: `FixtureNode` below serves that fixture chain as JSON-RPC answers (hand-written dict transcripts, the
same style as the adapter's own `self_test()` mocks): `gettxout` is `null` exactly for outputs the chain has
spent, `getblock <h> 2` returns the txs confirmed at that height, `name_history` lists the name's updates.
Reachability on a real node: 18 ordinary seal-spend txs with a standard 42-byte `OP_RETURN SLNK 0x0c` frame and
17 ordinary `OP_NAME_UPDATE`s with a `0x10` frame. The party that benefits (the bound owner resisting recovery)
only has to cancel 17 attempts; after that it no longer needs to (or, post-majority lockout, no longer can).
Controls: (a) base fixture through the same harness == direct verdict; (b) 16 cancelled rounds + 1 matured (17
hops) is observed correctly; (c) the 18-round chain with `max_spend_hops=32` is observed correctly.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "tools", Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_refusal_matrix as rm  # noqa: E402  (repo fixture builder, unmodified)
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

FAKE_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32     # structurally valid BIP-66 DER (+ sighash byte appended)


def h32(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


# --------------------------------------------------------------------------- scenario (declarative ground truth)

def scenario(n_cancelled: int) -> tuple[dict[str, Any], list[tuple[str, int]], dict[str, Any]]:
    """Base ward-origin fixture + `n_cancelled` cancelled 0x0c rounds + one matured 0x0c round."""
    f = rm._base_origin_fixture()
    ch, ob = f["chain"], f["origin_bundle"]
    nr = ob["origin"]["payload"]["name_recovery"]
    rec_pol = nr["recovery_seal"]["script_policy"]
    rec_spk = sl.compile_script_policy(rec_pol)[0].hex()
    oid = f["_origin_id"]
    b1 = ob["name_binding"]

    def candidate(label: str) -> dict[str, Any]:
        c = {
            "binding_mode": "recovery", "genesis": b1["genesis"], "name": f"id/child-leo-{label}", "network": "main",
            "next_recovery_policy": rec_pol, "next_recovery_vout": 0, "origin_id": oid, "owner_policy": b1["owner_policy"],
            "registration": {"txid": h32("adp07-reg-" + label), "vout": 0}, "seq": 2,
            "supersedes_binding_id": sl.object_id(b1), "type": "seallink-name-binding/1",
        }
        ch["names"][c["name"]] = sv.make_name_history(
            c["name"], c["registration"], c["owner_policy"], {"link": {"origin": oid}}, first_height=749050, update_height=749060
        )
        return c

    c_attempt, c_final = candidate("attempt"), candidate("final")
    leo = ch["names"]["id/child-leo"]["updates"]
    seal = (nr["recovery_seal"]["txid"], 0)
    seals = [seal]
    height = 749100
    for i in range(1, n_cancelled + 2):
        last = i == n_cancelled + 1
        cand = c_final if last else c_attempt
        cid = sl.object_id(cand)
        rtx = h32(f"adp07-0x0c-{i}")
        ch["txs"][seal[0]]["outputs"][str(seal[1])]["spent_by_txid"] = rtx
        ch["txs"][rtx] = {"confirmed_height": height, "opreturn_hex": sl.encode_opreturn(0x0C, cid).hex(),
                          "outputs": {"0": {"script_pubkey_hex": rec_spk}}}
        if not last:  # the bound owner cancels in time (owner-authored SIGHASH_ALL update with 0x10 <candidate>)
            pl = leo[-1]
            leo.append({
                "block_time": ch["tip_median_time_past"] - 600 * (ch["tip_height"] - (height + 5)),
                "confirmed_height": height + 5, "op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, cid).hex(),
                "output_script_hex": pl["output_script_hex"], "owner_policy": pl["owner_policy"],
                "prev_input": {"sighash_bytes": [1], "txid": pl["txid"], "vout": pl["vout"], "witness_policy": pl["owner_policy"]},
                "txid": h32(f"adp07-0x10-{i}"), "vout": 0,
            })
        seal = (rtx, 0)
        seals.append(seal)
        height += 20
    ob["recovery_bindings"] = [c_attempt, c_final]
    return f, seals, c_final


# --------------------------------------------------------------------------- fixture chain served as JSON-RPC

class FixtureNode:
    """Serves a declarative fixture ChainView as the JSON-RPC answers of a healthy, synced nc28.0 node."""

    def __init__(self, chain: dict[str, Any], wire: Any) -> None:
        self.c = chain
        self.tip = int(chain["tip_height"])
        pols: dict[str, dict[str, Any]] = {}
        nca._collect_wire_hints(wire, names=set(), policies_by_spk=pols, outpoints=set(), txids=set(), block_hashes=set(),
                                continuation_vouts_by_frame={}, recovery_delays=set())
        self.pols = pols
        self.calls: dict[str, int] = {}
        self.tx: dict[str, dict[str, Any]] = {}
        self.by_height: dict[int, list[str]] = {}
        self.hash2h: dict[str, int] = {chain["tip_hash"]: self.tip, chain["genesis"]: 0}
        self.spent: dict[tuple[str, int], str] = {}
        self.name_hist: dict[str, list[dict[str, Any]]] = {}

        self.mtp: dict[int, int] = {int(hh): int(t) for hh, t in (chain.get("block_times") or {}).items()}

        def rec(txid: str, height: int, version: int | None = None, block_time: int | None = None) -> dict[str, Any]:
            if txid not in self.tx:
                self.tx[txid] = {"txid": txid, "version": 2, "vin": [], "vout": [], "height": height}
                self.by_height.setdefault(height, []).append(txid)
            if version is not None:
                self.tx[txid]["version"] = version
            if block_time is not None:
                self.mtp.setdefault(height, int(block_time))
            return self.tx[txid]

        def add_out(r: dict[str, Any], n: int, spk: str, value: float = 0.0001) -> None:
            if not any(o["n"] == n for o in r["vout"]):
                r["vout"].append({"n": n, "value": value, "scriptPubKey": {"hex": spk}})

        def add_opret(r: dict[str, Any], hexs: str) -> None:
            if any(o["scriptPubKey"]["hex"] == hexs for o in r["vout"]):
                return
            used = {o["n"] for o in r["vout"]}
            add_out(r, min(set(range(len(used) + 1)) - used), hexs, 0.0)

        def add_in(r: dict[str, Any], ptx: str, pv: int, wit: list[str], seq: int = 0xFFFFFFFF) -> None:
            if not any(v["txid"] == ptx and v["vout"] == pv for v in r["vin"]):
                r["vin"].append({"txid": ptx, "vout": pv, "scriptSig": {"asm": "", "hex": ""}, "txinwitness": wit, "sequence": seq})

        for txid, tv in chain["txs"].items():
            r = rec(txid, int(tv["confirmed_height"]), tv.get("version"), tv.get("block_time"))
            for kk, o in (tv.get("outputs") or {}).items():
                add_out(r, int(kk), o["script_pubkey_hex"])
                if o.get("spent_by_txid"):
                    self.spent[(txid, int(kk))] = o["spent_by_txid"]
            for i in tv.get("inputs") or []:
                add_in(r, i["prev_txid"], i["prev_vout"], list(i.get("witness", [])), i.get("sequence", 0xFFFFFFFF))
        for txid, tv in chain["txs"].items():
            if tv.get("opreturn_hex"):
                add_opret(self.tx[txid], tv["opreturn_hex"])
        for name, lin in chain["names"].items():
            prev = None
            for u in lin["updates"]:
                # real name transactions always carry nVersion 0x7100 (NAMECOIN_TX_VERSION)
                r = rec(u["txid"], int(u["confirmed_height"]), u.get("version", 0x7100), u.get("block_time"))
                add_out(r, int(u["vout"]), u["output_script_hex"], 0.01)
                if u.get("opreturn_hex"):
                    add_opret(r, u["opreturn_hex"])
                if prev is not None:
                    sh = (u.get("prev_input") or {}).get("sighash_bytes") or [1]
                    add_in(r, prev["txid"], prev["vout"], self._witness(sl.compile_script_policy(prev["owner_policy"])[0].hex(), sh[0]))
                self.name_hist.setdefault(name, []).append({"name": name, "txid": u["txid"], "vout": u["vout"], "height": u["confirmed_height"]})
                prev = u
        for (ptx, pv), stx in self.spent.items():      # every flagged spend is a real input of its spender
            spk = next(o["scriptPubKey"]["hex"] for o in self.tx[ptx]["vout"] if o["n"] == pv)
            add_in(self.tx[stx], ptx, pv, self._witness(spk, 1))
        for r in self.tx.values():
            r["vout"].sort(key=lambda o: o["n"])

    def _witness(self, spk_hex: str, sighash: int) -> list[str]:
        sig = FAKE_SIG + f"{sighash:02x}"
        pol = self.pols.get(spk_hex)
        if pol is None:
            return [sig, "02" + "bb" * 32]
        if pol["kind"] == "key":
            return [sig, pol["pk"]]
        ws = sl.compile_script_policy(pol)[1].hex()
        if pol["kind"] == "multisig":
            return [""] + [sig] * int(pol["m"]) + [ws]
        return {"both_of_2": ["", sig, sig, ws], "either_of_2": ["", sig, ws]}.get(pol.get("template"), [sig, ws])

    def _hash(self, h: int) -> str:
        bh = self.c["tip_hash"] if h == self.tip else (self.c["genesis"] if h == 0 else h32(f"fixture-block-{h}"))
        self.hash2h[bh] = h
        return bh

    def rpc(self, method: str, *a: Any, **_kw: Any) -> Any:
        self.calls[method] = self.calls.get(method, 0) + 1
        c = self.c
        if method == "getblockchaininfo":
            return {"chain": c["network"], "blocks": self.tip, "headers": c["best_header_height"], "bestblockhash": c["tip_hash"],
                    "mediantime": c["tip_median_time_past"], "initialblockdownload": False}
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip}}
        if method == "getblockhash":
            if not isinstance(a[0], int) or not 0 <= a[0] <= self.tip:
                raise RuntimeError("namecoin-cli getblockhash failed: Block height out of range")
            return self._hash(a[0])
        if method == "getblockheader":
            if a[0] not in self.hash2h:
                raise RuntimeError("namecoin-cli getblockheader failed: Block not found")
            h = self.hash2h[a[0]]
            return {"hash": a[0], "height": h, "confirmations": self.tip - h + 1,
                    "time": c["tip_header_time"] - 600 * (self.tip - h),
                    "mediantime": self.mtp.get(h, c["tip_median_time_past"] - 600 * (self.tip - h))}
        if method == "getblock":
            h = self.hash2h[a[0]]
            return {"hash": a[0], "height": h, "tx": [self._tx_json(t) for t in self.by_height.get(h, [])]}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if a[0] not in self.tx:
                raise RuntimeError("namecoin-cli getrawtransaction failed: No such mempool or blockchain transaction.")
            j = self._tx_json(a[0])
            h = self.tx[a[0]]["height"]
            j["blockhash"] = self._hash(h)
            j["confirmations"] = self.tip - h + 1
            return j
        if method == "gettxout":
            r = self.tx.get(a[0])
            o = next((o for o in r["vout"] if o["n"] == a[1]), None) if r else None
            if o is None or o["scriptPubKey"]["hex"].startswith("6a") or (a[0], a[1]) in self.spent:
                return None
            return {"bestblock": c["tip_hash"], "confirmations": self.tip - r["height"] + 1, "value": o["value"],
                    "scriptPubKey": {"hex": o["scriptPubKey"]["hex"]}, "coinbase": False}
        if method == "name_history":
            if a[0] not in self.name_hist:
                raise RuntimeError("namecoin-cli name_history failed: error code: -4\nerror message:\nname not found")
            return [dict(e) for e in self.name_hist[a[0]]]
        raise RuntimeError(f"namecoin-cli {method} failed: Method not found")

    def _tx_json(self, txid: str) -> dict[str, Any]:
        r = self.tx[txid]
        return {"txid": txid, "version": r["version"], "vin": [dict(v) for v in r["vin"]], "vout": [dict(o) for o in r["vout"]]}


# --------------------------------------------------------------------------- harness

def observe_and_verify(f: dict[str, Any], *, assert_binding_id: str | None, **budget: Any):
    ch, ob = f["chain"], f["origin_bundle"]
    node = FixtureNode(ch, ob)
    obs = nca.ColdNamecoinObserver(node.rpc, [("peer-a", node.rpc)], network="main", clock_mode="operational",
                                   clock_now_fn=lambda: ch["now"])
    cv = obs.build_chain_view(wire_objects=[ob], **budget)      # the presenter's origin bundle is the only hint source
    view = sv.ChainView(cv)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=f["trusted_origin_issuer_pins"])
    obs_err = v.check_chain_observation(view)
    st, err = v.verify_origin_and_status(ob, view, assert_binding_id=assert_binding_id)
    return node, cv, obs_err, summarize(st, err)


def direct(f: dict[str, Any], *, assert_binding_id: str | None):
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=f["trusted_origin_issuer_pins"])
    return summarize(*v.verify_origin_and_status(f["origin_bundle"], sv.ChainView(f["chain"]), assert_binding_id=assert_binding_id))


def summarize(st: dict[str, Any] | None, err: str | None) -> str:
    if st is None:
        return f"REFUSE/{err}"
    ev = [e.get("outcome") for e in st.get("recovery_events", [])]
    return f"ADMIT capacity={st.get('capacity')} binding={st['binding']['name']} (0x0c rounds seen: {len(ev)}, cancelled: {ev.count('cancelled_restored')})"


def main() -> int:
    print("=" * 100)
    print("ADP-07  max_spend_hops silent truncation: 18th recovery-seal spend invisible -> superseded binding ADMITTED")
    print("=" * 100)

    # control (a): base fixture, adapter path == declarative verdict
    f0 = rm._base_origin_fixture()
    b0 = sl.object_id(f0["origin_bundle"]["name_binding"])
    d0 = direct(f0, assert_binding_id=b0)
    _, _, e0, a0 = observe_and_verify(f0, assert_binding_id=b0)
    print(f"[control a] base fixture            declarative: {d0}")
    print(f"            via adapter (obs={e0}): {a0}")

    # control (b): 16 cancelled + 1 matured (17 hops): still fully visible
    f16, seals16, cf16 = scenario(16)
    b1 = sl.object_id(f16["origin_bundle"]["name_binding"])
    d16 = direct(f16, assert_binding_id=b1)
    _, _, e16, a16 = observe_and_verify(f16, assert_binding_id=b1)
    print(f"[control b] 16 cancelled + 1 matured, presenter asserts the OLD binding")
    print(f"            declarative ground truth: {d16}")
    print(f"            via adapter (obs={e16}): {a16}")

    # attack: 17 cancelled + 1 matured (18 hops)
    f17, seals, cf = scenario(17)
    b1 = sl.object_id(f17["origin_bundle"]["name_binding"])
    d17 = direct(f17, assert_binding_id=b1)
    d17n = direct(f17, assert_binding_id=None)
    node, cv, e17, a17 = observe_and_verify(f17, assert_binding_id=b1)
    hop17_tx, hop17_n = seals[17]
    out17 = cv["txs"][hop17_tx]["outputs"][str(hop17_n)]
    print(f"[attack]    17 cancelled + 1 matured (18 spends of the recovery-seal chain), presenter asserts the OLD binding")
    print(f"            declarative ground truth: {d17}        (unasserted: {d17n})")
    print(f"            node: gettxout(hop-17 continuation seal) = {node.rpc('gettxout', hop17_tx, hop17_n, True)}  "
          f"(spent by 18th 0x0c tx {seals[18][0][:12]}..)")
    print(f"            ChainView hop-17 output = {out17}   18th 0x0c tx in view: {seals[18][0] in cv['txs']}   "
          f"node_reachable={cv['node_reachable']} consistent={cv['observation_bracket']['consistent']}")
    print(f"            via adapter (obs={e17}): {a17}")

    # control (c): same chain, larger hop budget
    _, cv32, e32, a32 = observe_and_verify(f17, assert_binding_id=b1, max_spend_hops=32)
    print(f"[control c] same 18-spend chain with max_spend_hops=32 (obs={e32}): {a32}")

    bug = (
        d0 == a0 and e0 is None
        and d16 == a16 == "REFUSE/ORIGIN_BINDING_INVALID" and e16 is None
        and d17 == "REFUSE/ORIGIN_BINDING_INVALID" and "binding=id/child-leo-final" in d17n
        and e17 is None and cv["node_reachable"] is True
        and "spent_by_txid" not in out17 and "absent_from_utxo" not in out17 and seals[18][0] not in cv["txs"]
        and a17.startswith("ADMIT capacity=ward binding=id/child-leo ")
        and a32 == "REFUSE/ORIGIN_BINDING_INVALID" and e32 is None
    )
    print()
    if bug:
        print("[CONFIRMED] ADP-07: with 18 spends on the recovery-seal chain the default hop limit leaves the hop-17 seal "
              "silently 'unspent' (node: gettxout == null); Tier1Verifier admits the superseded binding id/child-leo, while "
              "ground truth and a max_spend_hops=32 observation both refuse ORIGIN_BINDING_INVALID.")
        return 0
    print("[NOT REPRODUCED] ADP-07")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
