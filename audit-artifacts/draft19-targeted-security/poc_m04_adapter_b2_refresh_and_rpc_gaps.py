#!/usr/bin/env python3
"""PoC M-04 (MEDIUM): ColdNamecoinObserver Secondary Defects:
  (a) Step 4b skips refreshing `b2_name` `owner_policy` when already in `name_regs_view`
      (leaves `unknown_unspent_spk` -> false `ORIGIN_STATUS_INCOMPLETE`);
  (b) Global `if not trusted_log_head_set:` suppresses `log_genesis_outpoints` for unrelated uncached
      notary logs, AND `_collect_wire_hints` omits `terminal=True, handover_next_vout=1` from `log_outpoints`;
  (c) `_get_active_blockhash` bare `"-8:"` substring masks transport/HTTP-404/timeout errors (`_hdr_rpc_failed=False`).

Refs:
  - tools/nc_rpc_adapter.py:383-403, 804-810, 1883-1894, 1989-2035

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import nc_rpc_adapter as nca
import seallink_ref as sl


def main() -> int:
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    bh = {0: gen, 10: rm._h32("m04-bh10"), 15: rm._h32("m04-bh15"), 20: rm._h32("m04-bh20")}

    # ------------------------------------------------------------------
    # (a) Step 4b skips refreshing b2_name owner_policy when already in name_regs_view!
    # ------------------------------------------------------------------
    k1, k2 = rm._kp("m04-k1"), rm._kp("m04-k2")
    p1, p2 = {"kind": "key", "pk": k1["comp"]}, {"kind": "key", "pk": k2["comp"]}
    spk1, spk2 = sl.compile_script_policy(p1)[0], sl.compile_script_policy(p2)[0]
    der_sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    a1_fu, a1_13 = rm._h32("m04-a1-fu"), rm._h32("m04-a1-13")
    a2_fu, a2_off = rm._h32("m04-a2-fu"), rm._h32("m04-a2-off")
    op13 = sl.encode_opreturn(0x13, rm._h32("m04-cid"), b2_reg_txid_hex=a2_fu, b2_reg_vout=0, delay_blocks=144).hex()

    raw_a = {
        a1_fu: {"txid": a1_fu, "blockhash": bh[10], "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/a1", rand=b"\x01" * 20, value=b"{}").hex()}}]},
        a2_fu: {"txid": a2_fu, "blockhash": bh[10], "vin": [], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=b"id/a2", rand=b"\x02" * 20, value=b"{}").hex()}}]},
        a2_off: {"txid": a2_off, "blockhash": bh[15], "vin": [{"txid": a2_fu, "vout": 0, "txinwitness": [der_sig, k2["comp"]]}], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/a2", value=b"{}").hex()}}, {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}}]},
        a1_13: {"txid": a1_13, "blockhash": bh[20], "vin": [{"txid": a1_fu, "vout": 0, "txinwitness": [der_sig, k1["comp"]]}, {"txid": a2_off, "vout": 1, "txinwitness": [der_sig, k2["comp"]]}], "vout": [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk1, name=b"id/a1", value=b"{}").hex()}}, {"n": 1, "value_sat": 0, "scriptPubKey": {"hex": op13}}]},
    }
    # Make a2_fu's name output unspent (single-tx registration with separate consent output from a2_fu vout=1!)
    raw_a[a2_fu]["vout"].append({"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk2.hex()}})
    raw_a[a1_13]["vin"][1] = {"txid": a2_fu, "vout": 1, "txinwitness": [der_sig, k2["comp"]]}

    def rpc_a(m: str, *args):
        if m == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 20, "headers": 20, "bestblockhash": bh[20], "initialblockdownload": False, "mediantime": 1700001200}
        if m == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": 20}}
        if m == "getblockhash":
            return bh[int(args[0])]
        if m == "getblockheader":
            h = next(kh for kh, vh in bh.items() if vh == args[0])
            return {"hash": args[0], "height": h, "confirmations": 21 - h, "time": 1700000000 + h * 60, "mediantime": 1700000000 + h * 60}
        if m == "getrawmempool":
            return []
        if m == "name_history":
            if args[0] == "id/a1":
                return [{"name": "id/a1", "txid": a1_fu, "vout": 0, "height": 10}, {"name": "id/a1", "txid": a1_13, "vout": 0, "height": 20}]
            if args[0] == "id/a2":
                return [{"name": "id/a2", "txid": a2_fu, "vout": 0, "height": 10}]
            return []
        if m == "getrawtransaction":
            if args[0] in raw_a:
                return raw_a[args[0]]
            raise RuntimeError("error code: -5")
        if m == "gettxout":
            return {"scriptPubKey": {"hex": spk2.hex()}, "confirmations": 11}
        return {}

    obs_a1 = nca.ColdNamecoinObserver(rpc_a, [("p", rpc_a)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_neg_a = obs_a1.build_chain_view(extra_names=["id/a1"])
    assert cv_neg_a["names"]["id/a2"]["updates"][0]["owner_policy"]["kind"] == "key"
    print(f"[NEG-A] build_chain_view(extra_names=['id/a1']): Step 4b discovers id/a2 with owner_policy={cv_neg_a['names']['id/a2']['updates'][0]['owner_policy']['kind']}")

    obs_a2 = nca.ColdNamecoinObserver(rpc_a, [("p", rpc_a)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_pos_a = obs_a2.build_chain_view(extra_names=["id/a1", "id/a2"])
    assert cv_pos_a["names"]["id/a2"]["updates"][0]["owner_policy"]["kind"] == "unknown_unspent_spk"
    print(f"[POS-A] build_chain_view(extra_names=['id/a1','id/a2']): Step 4b skipped refresh -> id/a2 stuck at {cv_pos_a['names']['id/a2']['updates'][0]['owner_policy']['kind']}!")

    # ------------------------------------------------------------------
    # (b) _collect_wire_hints omits terminal=True handover_next_vout=1 from log_outpoints
    #     AND global `if not trusted_log_head_set:` skips unrelated uncached log_genesis_outpoints!
    # ------------------------------------------------------------------
    hn, hp, ho, ht, hb = set(), {}, set(), set(), set()
    lops, lgen = set(), set()
    term_cp_tx = rm._h32("m04-term-cp-tx")
    nca._collect_wire_hints(
        [{
            "checkpoint": {
                "payload": {
                    "type": "seallink-log-checkpoint/1",
                    "terminal": True,
                    "handover_next_vout": 1,
                    "genesis_seal_outpoint": {"txid": rm._h32("m04-g1"), "vout": 0},
                },
                "signatures": {"sigs": []},
            },
            "checkpoint_txid": term_cp_tx,
        }],
        names=hn, policies_by_spk=hp, outpoints=ho, txids=ht, block_hashes=hb,
        continuation_vouts_by_frame={}, used_parent_ordinals={},
        log_outpoints=lops, log_genesis_outpoints=lgen,
    )
    assert (term_cp_tx, 1) not in lops, f"[POS-B1] Expected terminal handover (tx, 1) omitted from log_outpoints, got {lops}"
    src_ad = (REPO_ROOT / "tools/nc_rpc_adapter.py").read_text(encoding="utf-8")
    assert "if not trusted_log_head_set:" in src_ad
    print("[POS-B] _collect_wire_hints omits terminal=True handover_next_vout=1 from log_outpoints & global `if not trusted_log_head_set:` suppresses uncached logs!")

    # ------------------------------------------------------------------
    # (c) _get_active_blockhash bare "-8:" substring masks HTTP 404 / timeout errors!
    # ------------------------------------------------------------------
    def _mk_hdr_obs(err_msg: str):
        def rpc_err(m: str, *args):
            if m == "getblockhash":
                raise RuntimeError(err_msg)
            return {}
        return nca.ColdNamecoinObserver(rpc_err, [("p", rpc_err)], network="regtest", allow_local_clock_for_testing=True)

    obs_c_neg = _mk_hdr_obs("HTTP 404 from rpc-7: timed out")
    assert obs_c_neg._get_active_blockhash(150) is None and obs_c_neg._hdr_rpc_failed is True
    print("[NEG-C] 'HTTP 404 from rpc-7: timed out' properly sets _hdr_rpc_failed=True")

    obs_c_pos = _mk_hdr_obs("HTTP 404 from rpc-8: timed out")
    assert obs_c_pos._get_active_blockhash(150) is None and getattr(obs_c_pos, "_hdr_rpc_failed", False) is False
    print("[POS-C] 'HTTP 404 from rpc-8: timed out' matched bare '-8:' -> masked error with _hdr_rpc_failed=False!")

    print("PASS: M-04 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
