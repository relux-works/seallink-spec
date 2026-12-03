#!/usr/bin/env python3
"""
LEDGER-01 — Witness Profile W / name-update authorship depend on third-party-malleable OP_IF selector bytes.

CLAIM
  For the IF/ELSE branch templates (`single_use_1_of_2`, `guardian_slot_pending`, `either_of_2` with a
  BranchKeySpec, `arbiter_or_both`) the witness "selector" items are NOT covered by any signature (BIP-143 does
  not sign witness data) and BIP-141 P2WSH v0 consensus evaluates them with CastToBool (MINIMALIF is a relay
  policy flag only for witness v0).  A block producer can therefore rewrite `""` -> `00` / `80` or `01` -> any
  truthy blob in somebody else's transaction without invalidating it or changing its txid.

  SealLink draft.19 gives those bytes consensus meaning, and gives them TWO DIFFERENT meanings:
    * prose  spec/SPEC-02-ledger-and-names.md:100  "witness selector evaluated via Bitcoin Script CastToBool"
    * prose  spec/SPEC-02-ledger-and-names.md:117  "CastToBool(wit[-2]) == false, CastToBool(wit[-3]) == false"
    * prose  spec/SPEC-04-origin-and-guardianship.md:125  "BOTH OP_IF selectors evaluate FALSE under ... CastToBool"
    * prose  spec/SPEC-02-ledger-and-names.md:197  "exact branch selector item(s) (\"01\" / \"\")"  (Profile W)
    * code   tools/seallink_verifier.py:2528-2565  (_tx_satisfies_witness_w: selector `in ("01", "")`)
    * code   tools/seallink_verifier.py:4910       (_is_0x0e_guardian_csv_branch: cast_to_bool)
    * code   tools/seallink_verifier.py:2596       (_extract_single_use_branch: cast_to_bool)
    * code   tools/seallink_verifier.py:6958-6962  (0x0e: CSV check OR Profile W failure -> contested_burned)
    * code   tools/nc_rpc_adapter.py:151-166       (_extract_sighash_bytes: every DER-shaped item of wit[:-1])
    * code   tools/seallink_verifier.py:2752-2755  (_owner_authorship_status: all(sighash_bytes == 0x01))

SCENARIOS (all three use a transaction that is byte-identical except for ONE unsigned witness selector item)
  A. 0x0e GUARDIAN_ACTIVATION (published positive vector `d19-mc3-0x0e-same-txid-diff-vout-first-active`):
     CSV witness [sig, "", "", ws] -> [sig, "", "00", ws].  Slot state: active -> contested_burned.
  B. 0x11 single-use consumption (published positive vector `d19-mc2-su-multi-input-same-vout-admit`):
     grantee witness [sig, "", ws] -> [sig, "00", ws].  ADMIT -> REFUSE CHAIN_TX_CONSTRUCTION (seal is spent on
     chain, so the single-use grant is destroyed for good).
  C. OP_NAME_UPDATE by an `arbiter_or_both` owner, observed through the reference cold adapter
     (tools/nc_rpc_adapter.py driven by a mock read-only RPC):
     selector "02": reference still says owner-authored although the same tx fails Profile W;
     selector = DER-shaped truthy blob ending in 0x81: owner-authored flips to False (NAME_WRITER_UNVERIFIED) and,
     on an ownership transfer, custody_broken becomes True (permanent, SPEC-02 §3.3 item 5).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASES = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]}


def h32(s: str) -> str:
    return hashlib.sha256(("ledger-poc:" + s).encode()).hexdigest()


# --------------------------------------------------------------------------------------------------------------
# A. 0x0e guardian activation
# --------------------------------------------------------------------------------------------------------------
def part_a() -> bool:
    print("=== A. 0x0e GUARDIAN_ACTIVATION: one unsigned selector byte burns the slot ===")
    base = CASES["d19-mc3-0x0e-same-txid-diff-vout-first-active"]
    txs = base["inputs"]["chain"]["txs"]
    loc = None
    for txid, tx in txs.items():
        for idx, inp in enumerate(tx.get("inputs") or []):
            w = inp.get("witness") if isinstance(inp, dict) else None
            if isinstance(w, list) and len(w) == 4 and w[1] == "" and w[2] == "":
                loc = (txid, idx)
    assert loc is not None, "CSV-branch input not found in published vector"
    txid, idx = loc
    v = sv.Tier1Verifier()

    def slot_state(case: dict) -> str:
        for st in ("active", "pending_delay", "vacant", "contested_burned", "halted"):
            c2 = copy.deepcopy(case)
            c2["inputs"]["expect_slot_states"] = {"1": st}
            if bss.execute_security_case(c2)[0].startswith("ADMIT"):
                return st
        return "?"

    results = {}
    for label, pos, new in (("canonical  [sig, '', '', ws]", None, None), ("inner sel   ''->'00'", 1, "00"), ("outer sel   ''->'00'", 2, "00"), ("outer sel   ''->'80'", 2, "80")):
        c = copy.deepcopy(base)
        inp = c["inputs"]["chain"]["txs"][txid]["inputs"][idx]
        if pos is not None:
            inp["witness"][pos] = new
        tx = c["inputs"]["chain"]["txs"][txid]
        chain = sv.ChainView(c["inputs"]["chain"])
        ws = bytes.fromhex(inp["witness"][3])
        pend_pol = sv.Tier1Verifier._parse_p2wsh_supported_template(ws)
        csv_ok = sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx, {"txid": inp["prev_txid"], "vout": inp["prev_vout"]}, pend_pol, pend_pol["delay_blocks"])
        w_ok = v._tx_satisfies_witness_w(tx, chain)
        falsy = [not sl.cast_to_bool(bytes.fromhex(x)) for x in inp["witness"][1:3]]
        st = slot_state(c)
        results[label] = st
        print(f"  {label:30s} selectors={inp['witness'][1:3]!s:14} CastToBool-false={falsy} | _is_0x0e_guardian_csv_branch={csv_ok} | Profile W={w_ok} | slot 1 state = {st}")
    ok = results["canonical  [sig, '', '', ws]"] == "active" and all(v_ == "contested_burned" for k, v_ in results.items() if not k.startswith("canonical"))
    print(f"  -> reference's own CastToBool check accepts the malleated witness, Profile W burns the slot: {ok}")
    return ok


# --------------------------------------------------------------------------------------------------------------
# B. 0x11 single-use consumption
# --------------------------------------------------------------------------------------------------------------
def part_b() -> bool:
    print("=== B. 0x11 SINGLE_USE_CONSUMPTION: one unsigned selector byte destroys the single-use grant ===")
    base = CASES["d19-mc2-su-multi-input-same-vout-admit"]
    seal, use = base["inputs"]["seal"], base["inputs"]["use_txid"]
    out = {}
    for sel in ("", "00", "80", "0000"):
        c = copy.deepcopy(base)
        for inp in c["inputs"]["chain"]["txs"][use]["inputs"]:
            if inp["prev_txid"] == seal["txid"] and inp["prev_vout"] == seal["vout"]:
                inp["witness"][1] = sel
        out[sel] = bss.execute_security_case(c)
        print(f"  grantee selector {sel!r:7} CastToBool={sl.cast_to_bool(bytes.fromhex(sel))!s:5} -> evaluate_single_use_seal = {out[sel]}")
    ok = out[""] == ("ADMIT", None) and all(out[s] == ("REFUSE", "CHAIN_TX_CONSTRUCTION") for s in ("00", "80", "0000"))
    print(f"  -> consensus-identical grantee spend is refused forever (seal already spent): {ok}")
    return ok


# --------------------------------------------------------------------------------------------------------------
# C. name-update authorship through the reference cold adapter
# --------------------------------------------------------------------------------------------------------------
class MockNode:
    """Tiny deterministic read-only Namecoin RPC mock (only the calls ColdNamecoinObserver issues)."""

    def __init__(self, tip: int) -> None:
        self.tip = tip
        self.bh = {h: h32(f"blk-{h}") for h in range(tip + 1)}
        self.h_of = {v: k for k, v in self.bh.items()}
        self.txs: dict[str, dict] = {}
        self.h_tx: dict[str, int] = {}
        self.spent: dict[tuple[str, int], str] = {}
        self.names: dict[str, list[tuple[str, int]]] = {}

    def add(self, txid: str, vin: list[dict], vout: list[dict], height: int, version: int = 0x7100) -> None:
        self.txs[txid] = {"txid": txid, "version": version, "vin": vin, "vout": [dict(o, n=i) for i, o in enumerate(vout)]}
        self.h_tx[txid] = height
        for i in vin:
            self.spent[(i["txid"], i["vout"])] = txid

    def _hdr(self, bh: str) -> dict:
        h = self.h_of[bh]
        t = 1795200000 + 600 * h
        return {"hash": bh, "height": h, "time": t, "mediantime": t - 3000, "confirmations": self.tip - h + 1}

    def _tx(self, txid: str) -> dict:
        t = dict(self.txs[txid])
        t["blockhash"] = self.bh[self.h_tx[txid]]
        t["confirmations"] = self.tip - self.h_tx[txid] + 1
        return t

    def rpc(self, m: str, *a):
        if m == "getblockchaininfo":
            bh = self.bh[self.tip]
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": bh, "initialblockdownload": False, "mediantime": self._hdr(bh)["mediantime"]}
        if m == "getblockhash":
            if a[0] not in self.bh:
                raise RuntimeError("error code: -8: Block height out of range")
            return self.bh[a[0]]
        if m == "getblockheader":
            return self._hdr(a[0])
        if m == "getblock":
            h = self.h_of[a[0]]
            return {"hash": a[0], "height": h, "tx": [self._tx(t) for t, th in self.h_tx.items() if th == h]}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip}}
        if m == "getrawmempool":
            return []
        if m == "getrawtransaction":
            if a[0] not in self.txs:
                raise RuntimeError("error code: -5: No such mempool or blockchain transaction.")
            return self._tx(a[0])
        if m == "gettxout":
            if a[0] not in self.txs or (a[0], a[1]) in self.spent or a[1] >= len(self.txs[a[0]]["vout"]):
                return None
            return {"confirmations": self.tip - self.h_tx[a[0]] + 1, "scriptPubKey": {"hex": self.txs[a[0]]["vout"][a[1]]["scriptPubKey"]["hex"]}}
        if m == "gettxspendingprevout":
            return [{"txid": q["txid"], "vout": q["vout"]} for q in a[0]]
        if m == "name_history":
            if a[0] not in self.names:
                raise RuntimeError("error code: -4: name not found")
            return [{"name": a[0], "txid": t, "vout": v, "height": self.h_tx[t]} for t, v in self.names[a[0]]]
        raise RuntimeError(f"unexpected mock RPC {m}")

    def peer(self, m: str, *a):
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": self.bh[self.tip], "initialblockdownload": False}
        if m == "getblockhash":
            return self.bh[a[0]]
        raise RuntimeError(f"unexpected mock peer RPC {m}")


def _der(tag: str, sighash: int = 0x01) -> str:
    def part(x: str) -> str:
        b = bytearray(hashlib.sha256((tag + x).encode()).digest())
        b[0] = (b[0] & 0x7F) | 0x01
        return bytes(b).hex()
    return "30440220" + part("r") + "0220" + part("s") + f"{sighash:02x}"


def part_c() -> bool:
    print("=== C. OP_NAME_UPDATE authorship (reference cold adapter): selector decides owner-authored / custody ===")
    pk = lambda lbl: sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:" + lbl))  # noqa: E731
    a_pk, b_pk = sorted([pk("a"), pk("b")])
    pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_pk, "b": b_pk, "arbiter": pk("arb")}}
    spk, ws = sl.compile_script_policy(pol)
    pol2 = {"kind": "key", "pk": pk("p2")}
    spk2, _ = sl.compile_script_policy(pol2)
    name = b"id/sel"
    rand = b"\x07" * 20

    def build(selector: str, transfer: bool) -> tuple[MockNode, dict]:
        n = MockNode(300)
        fund, new, fu, u1, u2 = (h32(x) for x in ("fund", "new", "fu", "u1", "u2"))
        both = lambda tag, sel: {"scriptSig": {"hex": ""}, "sequence": 0xFFFFFFFF, "txinwitness": ["", _der(tag + "a"), _der(tag + "b"), sel, ws.hex()]}  # noqa: E731
        n.add(fund, [], [{"scriptPubKey": {"hex": spk.hex()}, "value": 1.0}], 100, version=2)
        n.add(new, [dict(both("new", "01"), txid=fund, vout=0)], [{"scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk, hash20=sl.hash160(rand + name)).hex()}, "value": 0.01}], 110)
        n.add(fu, [dict(both("fu", "01"), txid=new, vout=0)], [{"scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name, rand=rand, value=b"{}").hex()}, "value": 0.01}], 125)
        n.add(u1, [dict(both("u1", "01"), txid=fu, vout=0)], [{"scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk, name=name, value=b"{}").hex()}, "value": 0.01}], 280)
        n.add(u2, [dict(both("u2", selector), txid=u1, vout=0)], [{"scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2 if transfer else spk, name=name, value=b"{}").hex()}, "value": 0.01}], 290)
        n.names[name.decode()] = [(fu, 0), (u1, 0), (u2, 0)]
        return n, {"txid": fu, "vout": 0}

    der_like_81 = "3006020101020101" + "81"  # strict-DER-shaped (r=1,s=1) truthy blob whose last byte is 0x81
    assert sl.parse_bip66_der_sig(bytes.fromhex(der_like_81)) is not None and sl.cast_to_bool(bytes.fromhex(der_like_81))
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=h32("blk-0"))
    rows = {}
    for label, sel, transfer in (
        ("self-update, selector 01 (canonical)", "01", False),
        ("self-update, selector 02", "02", False),
        ("self-update, selector DER-shaped ..81", der_like_81, False),
        ("TRANSFER,    selector 01 (canonical)", "01", True),
        ("TRANSFER,    selector DER-shaped ..81", der_like_81, True),
    ):
        node, reg = build(sel, transfer)
        obs = nca.ColdNamecoinObserver(node.rpc, [("peer-a", node.peer)], network="regtest", allow_local_clock_for_testing=True, clock_mode="regtest_deterministic")
        cv = obs.build_chain_view(extra_names=[name.decode()], extra_policies=[pol, pol2])
        ch = sv.ChainView(cv)
        assert v.check_chain_observation(ch) is None
        ups = cv["names"][name.decode()]["updates"]
        cls = v._classify_name_update_authorship(ups, len(ups) - 1)
        _, err = v.resolve_name(name.decode(), ch, expected_owner_policy=(pol2 if transfer else pol), expected_registration=reg)
        w_ok = v._tx_satisfies_witness_w(ch.get_tx(ups[-1]["txid"]), ch)
        rows[label] = (cls["owner_authored"], cls["prev_owner_sighash_all"], cls["custody_broken"], err, w_ok)
        print(f"  {label:40s} sighash_bytes={ups[-1]['prev_input']['sighash_bytes']!s:13} owner_authored={cls['owner_authored']!s:5} prev_owner_sighash_all={cls['prev_owner_sighash_all']!s:5} custody_broken={cls['custody_broken']!s:5} resolve_name={err or 'ADMIT'} | Profile W on same tx={w_ok}")
    ok = (
        rows["self-update, selector 01 (canonical)"][:4] == (True, True, False, None)
        and rows["self-update, selector 02"][0] is True and rows["self-update, selector 02"][4] is False      # authored by reference although Profile W fails
        and rows["self-update, selector DER-shaped ..81"][0] is False and rows["self-update, selector DER-shaped ..81"][3] == "NAME_WRITER_UNVERIFIED"
        and rows["TRANSFER,    selector 01 (canonical)"][2] is False
        and rows["TRANSFER,    selector DER-shaped ..81"][2] is True
    )
    print(f"  -> an unsigned selector item flips owner-authorship and breaks custody continuity in the reference: {ok}")
    return ok


def main() -> int:
    a, b, c = part_a(), part_b(), part_c()
    if a and b and c:
        print("CONFIRMED: one unsigned, consensus-equivalent OP_IF selector byte turns a valid 0x0e activation into contested_burned, a valid 0x11 single-use spend into permanent CHAIN_TX_CONSTRUCTION, and an owner-signed SIGHASH_ALL name transfer into custody_broken (prose says CastToBool in SPEC-02:100/117 + SPEC-04:125 but exact \"01\"/\"\" in SPEC-02:197)")
        return 0
    print(f"NOT REPRODUCED: part results A={a} B={b} C={c}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
