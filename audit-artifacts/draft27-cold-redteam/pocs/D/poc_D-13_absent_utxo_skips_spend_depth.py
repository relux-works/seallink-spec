#!/usr/bin/env python3
"""D-13 — Migration proof (a): the `absent_from_utxo` branch skips the operator's spend-depth requirement.

Claim (Class I, LOW): with `operator_min_depth = 6`, `verify_migration(mode="activate")` admits a
predecessor grant seal that was spent in the TIP block (spend depth 1) whenever the ChainView reports the
seal as `absent_from_utxo = true` without locating the spender -- which is exactly what the reference cold
adapter (`tools/nc_rpc_adapter.py::_find_spender_cold`) emits for any seal created > 256 blocks before its
spend when the (source-supplied, optional) `predecessor_seal_spend_hints` are omitted. The same on-chain
facts with the spender located are refused (depth 1 < 6). The verdict therefore depends on whether the
*source* chose to ship a hint, not on the spend depth the dest operator configured.

Spec anchor: SPEC-07 §2.2 step 4(a) (spec/SPEC-07-services-and-portability.md:40):
  "EITHER a confirmed spending tx on the active chain via `spent_by_txid` or verified active-chain
   `predecessor_seal_spend_hints` at depth `>= operator_min_depth` OR confirmed `absent_from_utxo == true`
   (`SL-LDGR-011`) when `(tip_height - p_cre_h) >= operator_min_depth`"
Code: tools/seallink_verifier.py:23433-23471 (branch 1 at :23455 checks SPEND depth; branch 2 at :23467-23470
checks CREATION depth only); tools/nc_rpc_adapter.py:1075-1234 (_find_spender_cold: 256-block scan from creation,
then dual gettxout null -> absent_from_utxo=True).

Model: dest executor with operator_min_depth=6 (it wants reorg-safe predecessor closure). Holder's old
concrete-executor grant seal created at 749000; holder's revocation spend confirmed in tip block 750010.
Source fenced and signed the fence normally but shipped no spend hints (they are optional, non-normative).
Unmodified reference; fixture = the reference's own migration builder (build_d19_mut_c6._mk_mig_fx) with the
predecessor seal added exactly like build_draft26_mut_pack._mk_mig_with_pred_seal.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

import build_d19_mut_c6 as mc6  # noqa: E402  (reference builder module, read-only)
import nc_rpc_adapter as nca  # noqa: E402  (reference cold adapter, read-only)

sl, sv, rm = U.sl, U.sv, U.rm
TIP = 750010
P_CRE_H = 749000          # predecessor seal created 1010 blocks before the tip
P_SP_H_TIP = TIP          # revocation spend confirmed in the tip block -> depth 1
P_SP_H_DEEP = TIP - 5     # depth 6 control
OMD = 6


def build(tag: str, *, mode_out: str, sp_h: int | None) -> dict:
    """mode_out: 'absent' (adapter could not locate spender) | 'spent' (spender located via spent_by_txid)."""
    mx = mc6._mk_mig_fx(f"pocd13-{tag}", now_base=1795220010)
    k_ps = U.kp(f"pocd13-ps-{tag}")
    ps_pol = {"kind": "key", "pk": k_ps["comp"]}
    ps_tx = U.h32(f"pocd13-ps-tx-{tag}")
    p_seal = {"script_policy": ps_pol, "txid": ps_tx, "vout": 0}
    out0: dict = {"script_pubkey_hex": U.spk_hex(ps_pol)}
    if mode_out == "absent":
        out0["absent_from_utxo"] = True
    else:
        sp_tx = U.h32(f"pocd13-sp-tx-{tag}")
        out0["spent_by_txid"] = sp_tx
        mx["chain"]["txs"][sp_tx] = {"confirmed_height": sp_h, "inputs": [rm.make_policy_input(ps_tx, 0, ps_pol)], "outputs": {}}
    mx["chain"]["txs"][ps_tx] = {
        "confirmed_height": P_CRE_H,
        "inputs": [sv.make_segwit_input(U.h32(f"pocd13-fund-{tag}"), 0)],
        "outputs": {"0": out0},
    }
    rm.normalize_chain_fixture(mx["chain"])
    fp = copy.deepcopy(mx["_f_stmt_p"])
    fp["subject"]["predecessor_grant_seals"] = [p_seal]
    mx["export_bundle"]["fencing_statement"] = sl.sign_envelope(fp, [mx["_src_rk"]["sk"]])
    dp = copy.deepcopy(mx["dest_accept_stmt"]["payload"])
    dp["subject"]["fencing_statement_id"] = sl.object_id(fp)
    mx["dest_accept_stmt"] = sl.sign_envelope(dp, [mx["_dst_rk"]["sk"]])
    inputs = {k: mx[k] for k in ("chain", "dest_accept_stmt", "export_bundle", "holder_assent", "journal", "local_executor_pin", "manifests", "migration")}
    inputs["mode"] = "activate"
    inputs["operator_min_depth"] = OMD
    return {"id": f"poc-d13-{tag}", "runner": "migration", "module": "service-migration", "inputs": inputs, "_ps_tx": ps_tx}


def adapter_view(with_hint: bool) -> tuple:
    """Run the reference cold adapter's spender discovery against a mock node where the seal (created at
    P_CRE_H) is spent by a tx confirmed in the tip block. Returns (spender_or_None, absent_from_utxo)."""
    ptx = "a1" * 32
    sptx = "b2" * 32

    def bh(h: int) -> str:
        return f"{h:064x}"

    def rpc(method: str, *a):
        if method == "gettxout":
            return None  # output spent (confirmed) -> not in UTXO set, with or without mempool
        if method == "gettxspendingprevout":
            return [{"txid": ptx, "vout": 0}]  # no mempool spender
        if method == "getblockhash":
            h = int(a[0])
            if 0 <= h <= TIP:
                return bh(h)
            raise RuntimeError("error code: -8 block height out of range")
        if method == "getblock":
            h = int(a[0], 16)
            txs = [{"txid": sptx, "vin": [{"txid": ptx, "vout": 0}], "vout": []}] if h == P_SP_H_TIP else []
            return {"hash": a[0], "height": h, "tx": txs}
        if method == "getblockheader":
            h = int(a[0], 16)
            return {"height": h, "confirmations": TIP - h + 1, "mediantime": 1795219000 + h - P_CRE_H}
        if method == "getrawtransaction" and a[0] == sptx:
            return {"txid": sptx, "vin": [{"txid": ptx, "vout": 0}], "vout": [], "blockhash": bh(P_SP_H_TIP), "confirmations": 1}
        if method == "getrawmempool":
            return []
        raise RuntimeError("error code: -5 not found")

    obs = nca.ColdNamecoinObserver(rpc, [("p", rpc)], network="regtest", allow_local_clock_for_testing=True)
    sp, absent = obs._find_spender_cold(ptx, 0, P_CRE_H, tip_height=TIP, mempool_txs={}, mempool_set=set(),
                                         spend_txid_hint=(sptx if with_hint else None))
    return (sp["txid"] if isinstance(sp, dict) else None), absent


def main() -> None:
    r = U.Result("D-13")
    # 0. What the reference cold adapter actually reports for a depth-1 spend of an old seal.
    sp_nohint, abs_nohint = adapter_view(with_hint=False)
    sp_hint, abs_hint = adapter_view(with_hint=True)
    r.check("adapter (no source hint): spend at tip of seal created 1010 blocks earlier -> absent_from_utxo, spender unknown",
            (sp_nohint, abs_nohint), (None, True))
    r.check("adapter (with source hint): same chain -> spender located (spent_by_txid), not absent",
            (sp_hint is not None, abs_hint), (True, False))

    # 1. POSITIVE exploit assertion: absent_from_utxo view + operator_min_depth=6 -> activation ADMITTED.
    pos = build("absent", mode_out="absent", sp_h=None)
    r.note(f"tip={TIP} p_cre_h={P_CRE_H} actual spend height={P_SP_H_TIP} (depth 1) operator_min_depth={OMD}")
    r.check("POSITIVE: absent_from_utxo predecessor (spent 1 block deep) activates despite operator_min_depth=6",
            U.H.run(copy.deepcopy(pos)), ("ADMIT", None))

    # 2. NEGATIVE control: identical on-chain facts, spender located -> depth 1 < 6 -> refused.
    neg = build("spent-tip", mode_out="spent", sp_h=P_SP_H_TIP)
    r.check("NEGATIVE control: same spend located at depth 1 -> SERVICE_MIGRATION_INVALID",
            U.H.run(copy.deepcopy(neg)), ("REFUSE", "SERVICE_MIGRATION_INVALID"))
    neg1 = copy.deepcopy(neg)
    neg1["inputs"]["operator_min_depth"] = 1
    r.check("cause isolation: identical located depth-1 spend with operator_min_depth=1 -> ADMIT (refusal above is the depth rule)",
            U.H.run(neg1), ("ADMIT", None))

    # 3. Sanity: branch 1 admits once the located spend reaches depth 6.
    ok6 = build("spent-d6", mode_out="spent", sp_h=P_SP_H_DEEP)
    r.check("control: located spend at depth 6 -> ADMIT (branch 1 enforces depth correctly)",
            U.H.run(copy.deepcopy(ok6)), ("ADMIT", None))
    r.note("Impact bound: exploitation still needs a reorg that drops the revocation spend + an unfenced/stale source replica; "
           "the dest-operator's configured reorg-safety depth is silently void on the absent branch.")
    r.finish("CLASS I LOW CONFIRMED")


if __name__ == "__main__":
    main()
