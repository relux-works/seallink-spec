#!/usr/bin/env python3
"""PoC for F-02 [BLOCKER, Class I — H3-04 + nc_rpc_adapter.py]:
End-to-End Permanent B_1 Bricking (and 0x0c Recovery Lockout) via 0x13 Targeting a
Legacy-P2PKH-Registered B_2:
  - Runs the REAL ColdNamecoinObserver.build_chain_view() against an in-memory Namecoin RPC stub
    and pipes its output ChainView directly into Tier1Verifier.verify_origin_and_status()!
  - In tools/nc_rpc_adapter.py:2394-2396, _resolve_actionable_tracked_0x13 skips discovering B_2's
    name_history when B_2's OP_NAME_FIRSTUPDATE has a non-SegWit-v0 (P2PKH) trailing scriptPubKey,
    while STILL materializing txs[b2_fu] into ChainView.txs.
  - In tools/seallink_verifier.py:7488-7578, _validate_0x13_onchain never checks _is_sw_v0_hex
    on b2_fu before hitting `if b2_name is None or b2_nrec is None: return None, True`,
    permanently bricking B_1 with ORIGIN_STATUS_INCOMPLETE!

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import sys
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    op = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(op)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": op, "spk": spk}


def run_e2e_case(use_p2pkh_b2: bool) -> tuple[dict | None, str | None, dict]:
    k_reg_own = mk_key("f02-reg-own")
    k_reg_cred = mk_key("f02-reg-cred")
    k_subj = mk_key("f02-subj")
    k_stat = mk_key("f02-stat")
    k_bind = mk_key("f02-bind")
    k_b1 = mk_key("f02-b1")
    k_b2 = mk_key("f02-b2")

    tag = "p2pkh" if use_p2pkh_b2 else "segwit"
    fund_tx = h32(f"f02-fund-{tag}")
    reg_issuer_tx = h32(f"f02-reg-iss-{tag}")
    reg_issuer_u1_tx = h32(f"f02-reg-iss-u1-{tag}")
    stat_tx = h32(f"f02-stat-tx-{tag}")
    bind_tx = h32(f"f02-bind-tx-{tag}")
    orig_anc_tx = h32(f"f02-orig-anc-{tag}")
    bind_0c_tx = h32(f"f02-bind-0c-{tag}")
    b1_fu_tx = h32(f"f02-b1-fu-{tag}")
    b2_fu_tx = h32(f"f02-b2-fu-{tag}")
    b2_offer_tx = h32(f"f02-b2-offer-{tag}")
    b1_reb_tx = h32(f"f02-b1-reb-{tag}")
    b1_cancel_tx = h32(f"f02-b1-cancel-{tag}")

    v = sv.Tier1Verifier(
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
        trusted_origin_issuer_pins=[
            {"name": "id/registrar", "registration": {"txid": reg_issuer_tx, "vout": 0}, "valid_from_height": 90}
        ],
    )
    assert v.enforce_schemas is True and v.require_jsonschema is True

    net = v.pinned_network
    genesis = v.pinned_genesis
    now = int(time.time())
    tip_h = 150

    bhashes = {0: genesis}
    h_by_hash = {genesis: 0}
    btimes = {0: now - 1000000}
    for h in range(95, tip_h + 1):
        bh = h32(f"f02-blk-{tag}-{h}")
        bhashes[h] = bh
        h_by_hash[bh] = h
        btimes[h] = now - (tip_h - h) * 600 - 60

    orig_p = {
        "type": "seallink-origin/1",
        "network": net,
        "genesis": genesis,
        "origin_class": "person",
        "issuer": {
            "name": "id/registrar",
            "registration": {"txid": reg_issuer_tx, "vout": 0},
            "owner_policy": k_reg_own["owner_pol"],
            "role_policy": {"m": 1, "pks": [k_reg_cred["xonly"]]},
        },
        "request_sha256": h32("f02-req"),
        "subject_initial_key": k_subj["xonly"],
        "binding_seal": {"txid": bind_tx, "vout": 0, "script_policy": k_bind["owner_pol"]},
        "status_seal": {"txid": stat_tx, "vout": 0, "script_policy": k_stat["owner_pol"]},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": k_b1["owner_pol"]},
        "name_recovery": {"mode": "none"},
    }
    orig_env = sl.sign_envelope(orig_p, [k_reg_cred["sk"]])
    oid = sl.object_id(orig_p)

    b1_bind_p = {
        "type": "seallink-name-binding/1",
        "network": net,
        "genesis": genesis,
        "origin_id": oid,
        "seq": 1,
        "binding_mode": "initial",
        "name": "id/b1",
        "registration": {"txid": b1_fu_tx, "vout": 0},
        "owner_policy": k_b1["owner_pol"],
    }
    b1_bind_id = sl.object_id(b1_bind_p)

    op_09 = sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex()
    op_0c_init = sl.encode_opreturn(0x0C, b1_bind_id, reg_txid_hex=b1_fu_tx, reg_vout=0).hex()
    cand_id = h32(f"f02-cand-{tag}")
    op_13 = sl.encode_opreturn(0x13, cand_id, b2_reg_txid_hex=b2_fu_tx, b2_reg_vout=0, delay_blocks=144).hex()
    op_10 = sl.encode_opreturn(0x10, cand_id).hex()

    sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
    p2pkh_spk = bytes.fromhex("76a914" + "aa" * 20 + "88ac")
    b2_fu_tail = p2pkh_spk if use_p2pkh_b2 else bytes.fromhex(k_b2["spk"])

    out_reg = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        bytes.fromhex(k_reg_own["spk"]),
        name=b"id/registrar",
        rand=b"\x01" * 20,
        value=sl.jcs_encode({"link": {"cred": k_reg_cred["xonly"]}}),
    ).hex()
    out_reg_u1 = sl.encode_name_output(
        "NAME_UPDATE",
        bytes.fromhex(k_reg_own["spk"]),
        name=b"id/registrar",
        value=sl.jcs_encode({"link": {"cred": k_reg_cred["xonly"]}}),
    ).hex()
    out_nn_reg = sl.encode_name_output("NAME_NEW", bytes.fromhex(k_reg_own["spk"]), hash20=sl.hash160(b"\x01" * 20 + b"id/registrar")).hex()
    out_nn_b1 = sl.encode_name_output("NAME_NEW", bytes.fromhex(k_b1["spk"]), hash20=sl.hash160(b"\x02" * 20 + b"id/b1")).hex()
    out_nn_b2 = sl.encode_name_output("NAME_NEW", b2_fu_tail, hash20=sl.hash160(b"\x04" * 20 + b"id/b2")).hex()
    out_b1_fu = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        bytes.fromhex(k_b1["spk"]),
        name=b"id/b1",
        rand=b"\x02" * 20,
        value=sl.jcs_encode({"link": {"origin": oid}}),
    ).hex()
    out_b1_reb = sl.encode_name_output(
        "NAME_UPDATE",
        bytes.fromhex(k_b1["spk"]),
        name=b"id/b1",
        value=b"{}",
    ).hex()
    out_b1_cancel = sl.encode_name_output(
        "NAME_UPDATE",
        bytes.fromhex(k_b1["spk"]),
        name=b"id/b1",
        value=sl.jcs_encode({"link": {"origin": oid}}),
    ).hex()
    out_b2_fu = sl.encode_name_output(
        "NAME_FIRSTUPDATE", b2_fu_tail, name=b"id/b2", rand=b"\x04" * 20, value=b"{}"
    ).hex()
    out_b2_offer = sl.encode_name_output(
        "NAME_UPDATE", bytes.fromhex(k_b2["spk"]), name=b"id/b2", value=b"{}"
    ).hex()

    def mk_rpc_tx(txid: str, h: int, vin: list, vout: list, ver: int = 2) -> dict:
        return {
            "txid": txid,
            "version": ver,
            "blockhash": bhashes[h],
            "confirmations": tip_h - h + 1,
            "blocktime": btimes[h],
            "vin": vin,
            "vout": vout,
        }

    # Include self-funded funding inputs for NAME_FIRSTUPDATEs so ColdNamecoinObserver sets firstupdate_self_funded=True!
    tx_db = {
        fund_tx: mk_rpc_tx(
            fund_tx,
            95,
            [],
            [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": k_stat["spk"]}},
                {"n": 1, "value": 0.01, "scriptPubKey": {"hex": k_bind["spk"]}},
                {"n": 2, "value": 0.01, "scriptPubKey": {"hex": k_reg_own["spk"]}},
                {"n": 3, "value": 0.01, "scriptPubKey": {"hex": out_nn_reg}},
                {"n": 4, "value": 0.01, "scriptPubKey": {"hex": out_nn_b1}},
                {"n": 5, "value": 0.01, "scriptPubKey": {"hex": out_nn_b2}},
            ],
        ),
        reg_issuer_tx: mk_rpc_tx(
            reg_issuer_tx,
            96,
            [{"txid": fund_tx, "vout": 3, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_reg_own["pk33"]]}],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_reg}}],
            ver=0x7100,
        ),
        reg_issuer_u1_tx: mk_rpc_tx(
            reg_issuer_u1_tx,
            97,
            [{"txid": reg_issuer_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_reg_own["pk33"]]}],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_reg_u1}}],
            ver=0x7100,
        ),
        stat_tx: mk_rpc_tx(
            stat_tx,
            100,
            [{"txid": fund_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_stat["pk33"]]}],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": k_stat["spk"]}}],
        ),
        bind_tx: mk_rpc_tx(
            bind_tx,
            100,
            [{"txid": fund_tx, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_bind["pk33"]]}],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": k_bind["spk"]}}],
        ),
        orig_anc_tx: mk_rpc_tx(
            orig_anc_tx,
            101,
            [{"txid": fund_tx, "vout": 2, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_reg_own["pk33"]]}],
            [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": op_09}}],
        ),
        b1_fu_tx: mk_rpc_tx(
            b1_fu_tx,
            102,
            [{"txid": fund_tx, "vout": 4, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_b1["pk33"]]}],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_b1_fu}}],
            ver=0x7100,
        ),
        bind_0c_tx: mk_rpc_tx(
            bind_0c_tx,
            103,
            [{"txid": bind_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_bind["pk33"]]}],
            [{"n": 0, "value": 0.0, "scriptPubKey": {"hex": op_0c_init}}],
        ),
        b2_fu_tx: mk_rpc_tx(
            b2_fu_tx,
            110,
            [
                {
                    "txid": fund_tx,
                    "vout": 5,
                    "scriptSig": {"hex": ("47" + sig_der + "21" + k_b2["pk33"]) if use_p2pkh_b2 else ""},
                    "txinwitness": [] if use_p2pkh_b2 else [sig_der, k_b2["pk33"]],
                }
            ],
            [{"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_b2_fu}}],
            ver=0x7100,
        ),
        b2_offer_tx: mk_rpc_tx(
            b2_offer_tx,
            120,
            [
                {
                    "txid": b2_fu_tx,
                    "vout": 0,
                    "scriptSig": {"hex": ("47" + sig_der + "21" + k_b2["pk33"]) if use_p2pkh_b2 else ""},
                    "txinwitness": [] if use_p2pkh_b2 else [sig_der, k_b2["pk33"]],
                }
            ],
            [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_b2_offer}},
                {"n": 1, "value": 0.01, "scriptPubKey": {"hex": k_b2["spk"]}},
            ],
            ver=0x7100,
        ),
        b1_reb_tx: mk_rpc_tx(
            b1_reb_tx,
            130,
            [
                {"txid": b1_fu_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_b1["pk33"]]},
                {"txid": b2_offer_tx, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_b2["pk33"]]},
            ],
            [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_b1_reb}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": op_13}},
            ],
            ver=0x7100,
        ),
        b1_cancel_tx: mk_rpc_tx(
            b1_cancel_tx,
            135,
            [{"txid": b1_reb_tx, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_der, k_b1["pk33"]]}],
            [
                {"n": 0, "value": 0.01, "scriptPubKey": {"hex": out_b1_cancel}},
                {"n": 1, "value": 0.0, "scriptPubKey": {"hex": op_10}},
            ],
            ver=0x7100,
        ),
    }

    unspent_utxos = {
        (stat_tx, 0): {"bestblock": bhashes[tip_h], "confirmations": tip_h - 100 + 1, "value": 0.01, "scriptPubKey": {"hex": k_stat["spk"]}},
    }
    block_txs: dict[str, list[dict]] = {}
    for t in tx_db.values():
        block_txs.setdefault(t["blockhash"], []).append(t)

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {
                "chain": net,
                "blocks": tip_h,
                "headers": tip_h,
                "bestblockhash": bhashes[tip_h],
                "initialblockdownload": False,
                "mediantime": btimes[tip_h] - 60,
            }
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getblockhash":
            return bhashes[int(args[0])]
        if method == "getblockheader":
            bh = args[0]
            h = h_by_hash[bh]
            return {
                "hash": bh,
                "height": h,
                "time": btimes[h],
                "mediantime": btimes[h] - 60,
                "confirmations": tip_h - h + 1,
            }
        if method == "getblock":
            bh = args[0]
            h = h_by_hash[bh]
            return {
                "hash": bh,
                "height": h,
                "time": btimes[h],
                "mediantime": btimes[h] - 60,
                "confirmations": tip_h - h + 1,
                "tx": block_txs.get(bh, []),
            }
        if method == "getrawtransaction":
            txid = args[0]
            if txid in tx_db:
                return tx_db[txid]
            raise nca.NamecoinRPCError(-5, f"No such tx {txid}")
        if method == "gettxout":
            return unspent_utxos.get((args[0], int(args[1])))
        if method == "getrawmempool":
            return []
        if method == "name_history":
            nm = args[0]
            if nm == "id/registrar":
                return [{"txid": reg_issuer_tx, "vout": 0, "height": 96}, {"txid": reg_issuer_u1_tx, "vout": 0, "height": 97}]
            if nm == "id/b1":
                return [
                    {"txid": b1_fu_tx, "vout": 0, "height": 102},
                    {"txid": b1_reb_tx, "vout": 0, "height": 130},
                    {"txid": b1_cancel_tx, "vout": 0, "height": 135},
                ]
            if nm == "id/b2":
                return [{"txid": b2_fu_tx, "vout": 0, "height": 110}, {"txid": b2_offer_tx, "vout": 0, "height": 120}]
            return []
        raise AssertionError(f"unexpected RPC {method} {args}")

    obs = nca.ColdNamecoinObserver(
        mock_rpc,
        [("peer-a", mock_rpc)],
        network=net,
        clock_mode="operational",
        credible_utc_interval_fn=lambda: (now - 5, now + 5),
    )
    cv_raw = obs.build_chain_view(
        extra_names=["id/registrar", "id/b1"],
        extra_txids=[orig_anc_tx, bind_0c_tx, bind_tx, stat_tx],
        extra_outpoints=[(bind_tx, 0), (stat_tx, 0)],
    )
    ob = {
        "origin": orig_env,
        "origin_anchor_txid": orig_anc_tx,
        "name_binding": b1_bind_p,
        "name_binding_txid": bind_0c_tx,
    }
    st, err = v.verify_origin_and_status(ob, sv.ChainView(cv_raw))
    return st, err, cv_raw


def main() -> None:
    # --- EXPLOIT: Legacy P2PKH b2_reg -> ColdNamecoinObserver omits id/b2 from names while emitting
    #     txs[b2_fu], causing Tier1Verifier to brick B_1 permanently with ORIGIN_STATUS_INCOMPLETE!
    st_exp, err_exp, cv_exp = run_e2e_case(use_p2pkh_b2=True)
    assert "id/b2" not in cv_exp["names"], "ColdNamecoinObserver skipped discovering P2PKH id/b2!"
    assert st_exp is None and err_exp == "ORIGIN_STATUS_INCOMPLETE", (st_exp, err_exp)

    # --- NEGATIVE CONTROL: Same invalid 0x13 with SegWit b2_reg -> ColdNamecoinObserver discovers id/b2,
    #     Tier1Verifier cleanly aborts the invalid 0x13 and preserves B_1 alive!
    st_neg, err_neg, cv_neg = run_e2e_case(use_p2pkh_b2=False)
    assert "id/b2" in cv_neg["names"], "ColdNamecoinObserver discovers SegWit id/b2!"
    assert err_neg is None and st_neg is not None and st_neg["binding"]["name"] == "id/b1", (st_neg, err_neg)

    print("PASS F-02: Confirmed real end-to-end ColdNamecoinObserver + Tier1Verifier permanent B_1 bricking via P2PKH b2_reg 0x13 (ORIGIN_STATUS_INCOMPLETE) + SegWit negative control.")


if __name__ == "__main__":
    main()
