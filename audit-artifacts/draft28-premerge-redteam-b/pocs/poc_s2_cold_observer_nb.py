#!/usr/bin/env python3
"""Phase-2 Empirical Verification — NB-S2-01 End-to-End via ColdNamecoinObserver & H-S2-07 Part 3 Issuance Anchor Same-Height Rules."""
from __future__ import annotations

import copy
from typing import Any

from lib_s2_common import (
    dummy_der_sig_hex,
    make_base_chainview,
    make_funding_tx,
    make_key_policy,
    make_multisig_policy,
    validate_chainview_schema,
)
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def test_nb_s2_01_cold_observer_e2e() -> None:
    print("\n--- NB-S2-01 End-to-End via ColdNamecoinObserver.build_chain_view ---")
    genesis = "a" * 64
    base_time = 1700000000
    tip_h = 20

    # Build a forbidden single_use_1_of_2 policy (NOT a valid OwnerScriptPolicy!)
    iss_priv = sl.deterministic_privkey("nb01-e2e-iss")
    gr_priv = sl.deterministic_privkey("nb01-e2e-gr")
    su_pol = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {
            "issuer": sl.compressed_pubkey(iss_priv),
            "grantee": sl.compressed_pubkey(gr_priv),
        },
    }
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    assert su_ws is not None

    # Build a valid key OwnerScriptPolicy as honest control
    _, key_pol, key_spk = make_key_policy("nb01-e2e-ctrl")

    grant_priv = sl.deterministic_privkey("nb01-e2e-grant")
    grant_pk = sl.xonly_pubkey(grant_priv)

    name_bad = "id/nb01bad"
    name_good = "id/nb01good"
    val_b = sl.jcs_encode({"link": {"grant": grant_pk}})
    rand_b = b"\x33" * 16

    # Namecoin NAME_NEW -> NAME_FIRSTUPDATE (self-funded using su_pol!)
    # Note: NAME_NEW trailing spk == su_spk, NAME_FIRSTUPDATE spends NAME_NEW with single_use_1_of_2 witness (branch=1)!
    h20_bad = sl.hash160(rand_b + name_bad.encode())
    h20_good = sl.hash160(rand_b + name_good.encode())

    nn_bad_txid = "11" * 32
    fu_bad_txid = "12" * 32
    nn_good_txid = "21" * 32
    fu_good_txid = "22" * 32

    nn_bad_spk = sl.encode_name_output("NAME_NEW", su_spk, hash20=h20_bad).hex()
    fu_bad_spk = sl.encode_name_output("NAME_FIRSTUPDATE", su_spk, name=name_bad.encode(), rand=rand_b, value=val_b).hex()

    nn_good_spk = sl.encode_name_output("NAME_NEW", key_spk, hash20=h20_good).hex()
    fu_good_spk = sl.encode_name_output("NAME_FIRSTUPDATE", key_spk, name=name_good.encode(), rand=rand_b, value=val_b).hex()

    sig_hex = dummy_der_sig_hex("nb01-sig", 0x01)
    # Build mock RPC txs
    txs_rpc: dict[str, dict[str, Any]] = {
        nn_bad_txid: {
            "txid": nn_bad_txid,
            "version": 0x7100,
            "blockhash": f"{5:064x}",
            "confirmations": tip_h - 5 + 1,
            "vin": [{"txid": "01" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": nn_bad_spk}}],
        },
        fu_bad_txid: {
            "txid": fu_bad_txid,
            "version": 0x7100,
            "blockhash": f"{18:064x}",
            "confirmations": tip_h - 18 + 1,
            "vin": [
                {
                    "txid": nn_bad_txid,
                    "vout": 0,
                    "scriptSig": {"hex": ""},
                    "txinwitness": [sig_hex, "01", su_ws.hex()],
                }
            ],
            "vout": [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": fu_bad_spk}}],
        },
        nn_good_txid: {
            "txid": nn_good_txid,
            "version": 0x7100,
            "blockhash": f"{5:064x}",
            "confirmations": tip_h - 5 + 1,
            "vin": [{"txid": "02" * 32, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": []}],
            "vout": [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": nn_good_spk}}],
        },
        fu_good_txid: {
            "txid": fu_good_txid,
            "version": 0x7100,
            "blockhash": f"{18:064x}",
            "confirmations": tip_h - 18 + 1,
            "vin": [
                {
                    "txid": nn_good_txid,
                    "vout": 0,
                    "scriptSig": {"hex": ""},
                    "txinwitness": [sig_hex, key_pol["pk"]],
                }
            ],
            "vout": [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": fu_good_spk}}],
        },
    }

    def rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {
                "chain": "regtest",
                "blocks": tip_h,
                "headers": tip_h,
                "bestblockhash": f"{tip_h:064x}",
                "mediantime": base_time + tip_h * 10 - 50,
                "initialblockdownload": False,
            }
        if method == "getblockhash":
            h = int(args[0])
            return genesis if h == 0 else f"{h:064x}"
        if method == "getblockheader":
            bh = str(args[0])
            h = 0 if bh == genesis else int(bh, 16)
            return {
                "hash": bh,
                "height": h,
                "time": base_time + h * 10,
                "mediantime": base_time + max(0, h * 10 - 50),
                "confirmations": tip_h - h + 1,
            }
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": tip_h}}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = str(args[0])
            if tid in txs_rpc:
                return copy.deepcopy(txs_rpc[tid])
            raise RuntimeError("No such mempool or blockchain transaction")
        if method == "name_history":
            nm = str(args[0])
            if nm == name_bad:
                return [{"txid": fu_bad_txid, "vout": 0, "height": 18}]
            if nm == name_good:
                return [{"txid": fu_good_txid, "vout": 0, "height": 18}]
            raise RuntimeError("name not found")
        if method == "gettxout":
            return None
        raise RuntimeError(f"unexpected RPC {method}")

    obs = nca.ColdNamecoinObserver(
        rpc,
        [("peer-1", rpc)],
        network="regtest",
        clock_now_fn=lambda: base_time + tip_h * 10 + 5,
        allow_local_clock_for_testing=True,
    )
    # Pass a wire object carrying su_pol (e.g., an unrelated single-use grant seal) — _collect_wire_hints harvests it into policies_by_spk!
    wire_hint = {"revocation": {"seal": {"txid": "aa" * 32, "vout": 0, "script_policy": su_pol}}}
    cv = obs.build_chain_view(
        wire_objects=[wire_hint],
        extra_names=[name_bad, name_good],
        credible_utc_interval=(base_time + tip_h * 10 - 60, base_time + tip_h * 10 + 60),
    )
    validate_chainview_schema(cv)
    bad_u0 = cv["names"][name_bad]["updates"][0]
    print(f"  [NB-S2-01 E2E] ColdNamecoinObserver emitted owner_policy for {name_bad}: kind={bad_u0['owner_policy'].get('kind')}, template={bad_u0['owner_policy'].get('template')}, firstupdate_self_funded={bad_u0.get('firstupdate_self_funded')}")
    assert bad_u0["owner_policy"] == su_pol
    assert bad_u0["firstupdate_self_funded"] is True

    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=genesis,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    nrec_bad, nerr_bad = v.resolve_name(name_bad, sv.ChainView(cv), expected_owner_policy=su_pol, require_writer=True, require_history=True)
    rpol_bad, rerr_bad = v.resolve_role_policy(nrec_bad, "grant") if nrec_bad else (None, None)
    print(f"  [NB-S2-01 E2E] Tier1Verifier.resolve_name({name_bad}) -> err={nerr_bad}, role_policy={rpol_bad}, rerr={rerr_bad}")
    assert nerr_bad is None and rerr_bad is None and rpol_bad == {"m": 1, "pks": [grant_pk]}

    # Paired Honest Control: without wire_hint (so su_pol is NOT in policies_by_spk), ColdNamecoinObserver inspects NAME_NEW witness,
    # parse_p2wsh_owner_policy returns None -> marks owner_policy as unsupported_script -> Tier1Verifier refuses CHAIN_SCRIPT_UNSUPPORTED!
    cv_ctrl = obs.build_chain_view(
        wire_objects=[],
        extra_names=[name_bad, name_good],
        credible_utc_interval=(base_time + tip_h * 10 - 60, base_time + tip_h * 10 + 60),
    )
    validate_chainview_schema(cv_ctrl)
    ctrl_u0 = cv_ctrl["names"][name_bad]["updates"][0]
    _, nerr_ctrl = v.resolve_name(name_bad, sv.ChainView(cv_ctrl), expected_owner_policy=su_pol, require_writer=True, require_history=True)
    _, nerr_good = v.resolve_name(name_good, sv.ChainView(cv_ctrl), expected_owner_policy=key_pol, require_writer=True, require_history=True)
    print(f"  [NB-S2-01 E2E Control] without wire_hint: bad owner_policy.kind={ctrl_u0['owner_policy'].get('kind')} -> resolve_name={nerr_ctrl}; good key -> {nerr_good}")
    assert ctrl_u0["owner_policy"]["kind"] == "unsupported_script"
    assert nerr_ctrl == "CHAIN_SCRIPT_UNSUPPORTED"
    assert nerr_good is None


def test_h_s2_07_part3_issuance_anchor_same_height() -> None:
    print("\n--- H-S2-07 Part 3 (Remaining): Grant Anchor (seal_txid, seal_vout+2) at h_T==h_A ---")
    cv = make_base_chainview(network="regtest", tip_height=110, now=1700002000)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cv["genesis"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    _, pol_p, spk_p = make_key_policy("s207p3-owner")
    grant_priv = sl.deterministic_privkey("s207p3-grant")
    grant_pk = sl.xonly_pubkey(grant_priv)
    rcpt_priv = sl.deterministic_privkey("s207p3-rcpt")
    rcpt_pk = sl.xonly_pubkey(rcpt_priv)
    exec_priv = sl.deterministic_privkey("s207p3-exec")
    exec_pk = sl.xonly_pubkey(exec_priv)

    name = "id/s207p3"
    reg = {"txid": "51" * 32, "vout": 0}
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_p, name=name.encode(), rand=b"\x01" * 16, value=sl.jcs_encode({"link": {"grant": grant_pk}})).hex()
    cv["names"][name] = {
        "registration": reg,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": reg["txid"],
                "vout": 0,
                "confirmed_height": 100,
                "block_hash": f"{100:064x}",
                "output_script_hex": u0_spk,
                "owner_policy": pol_p,
                "firstupdate_self_funded": True,
            }
        ],
    }

    _, f_pol, f_spk = make_key_policy("s207p3-funder")
    _, seal_pol, seal_spk = make_key_policy("s207p3-seal")
    _, link_pol, link_spk = make_key_policy("s207p3-link")
    _, extra_pol, extra_spk = make_key_policy("s207p3-extra")

    fund_txid = "52" * 32
    seal_txid = "53" * 32
    anc_txid = "54" * 32

    make_funding_tx(
        cv,
        fund_txid,
        101,
        {
            "0": {"script_pubkey_hex": f_spk.hex(), "value_sat": 50000},
            "1": {"script_pubkey_hex": f_spk.hex(), "value_sat": 50000},
        },
    )
    # seal_tx confirmed at h_T = 102 with vout 0 (seal), vout 1 (linkage), vout 2 (extra same-height output!)
    make_funding_tx(
        cv,
        seal_txid,
        102,
        {
            "0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000},
            "1": {"script_pubkey_hex": link_spk.hex(), "value_sat": 10000},
            "2": {"script_pubkey_hex": extra_spk.hex(), "value_sat": 10000},
        },
        prev_txid=fund_txid,
        prev_vout=0,
        prev_pol=f_pol,
    )
    target_str = f"mailbox:{name}:inbox"
    gp = {
        "type": "seallink-grant/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "issuer": {
            "name": name,
            "registration": reg,
            "owner_policy": pol_p,
            "role_policy": {"m": 1, "pks": [grant_pk]},
        },
        "recipient": {"mode": "key", "key": rcpt_pk},
        "executor": {"name": name, "key": exec_pk},
        "capabilities": [{"action": "mail/list", "target": target_str}],
        "recent_block": f"{100:064x}",
        "not_before_height": 100,
        "not_after_height": 120,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        },
    }
    grant_env = sl.sign_envelope(gp, [grant_priv])
    gid = sl.object_id(gp)
    iss_dig = sl.signing_digest({
        "genesis": cv["genesis"],
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }).hex()
    op_01 = sl.encode_opreturn(0x01, iss_dig, loc_type=0x00).hex()

    # Case A (Honest control): anchor at h_A == 102 spends ONLY (seal_txid, 1) at h_T=102 + (fund_txid, 1) at h=101 -> ADMIT
    cv_ok = copy.deepcopy(cv)
    cv_ok["txs"][anc_txid] = {
        "confirmed_height": 102,
        "block_hash": f"{102:064x}",
        "block_time": cv["block_times"]["102"],
        "version": 2,
        "inputs": [
            sv.make_segwit_input(seal_txid, 1, witness_extra=[link_pol["pk"]], prevout_script_pubkey_hex=link_spk.hex()),
            sv.make_segwit_input(fund_txid, 1, witness_extra=[f_pol["pk"]], prevout_script_pubkey_hex=f_spk.hex()),
        ],
        "outputs": {"0": {"script_pubkey_hex": op_01, "value_sat": 0}},
    }
    inv_pl = {
        "type": "seallink-invocation/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "executor": {"name": name, "key": exec_pk},
        "action": "mail/list",
        "target": target_str,
        "arguments": {"folder": "inbox", "page": 0},
        "proof_path": [{"grant_id": gid, "issuance_txid": anc_txid}],
        "nonce": "61" * 32,
        "iat": cv["now"] - 10,
        "exp": cv["now"] + 300,
    }
    inv_env = sl.sign_envelope(inv_pl, [rcpt_priv])
    ecfg = {
        "name": name,
        "key": exec_pk,
        "self_hosted": True,
        "pin": {"name": name, "registration": reg, "owner_policy": pol_p},
        "mailbox_bindings": {target_str: {"name": name, "registration": reg, "owner_policy": pol_p}},
    }
    j_ok = sv.FencedJournal("71" * 32, chain_scope=("regtest", cv["genesis"]), enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r_ok = v.admit_and_reserve(inv_env, {"grants": [grant_env]}, sv.ChainView(cv_ok), j_ok, ecfg)
    print(f"  [Control] Anchor at h_A=102 spending (seal_txid, 1)@102 + (fund, 1)@101: {r_ok.verdict}")
    assert r_ok.verdict == "ADMIT"

    # Case B (Defended): anchor at h_A == 102 ALSO spends (seal_txid, 2) at h_T == 102 -> CHAIN_TX_CONSTRUCTION!
    cv_v2 = copy.deepcopy(cv_ok)
    cv_v2["txs"][anc_txid]["inputs"].append(
        sv.make_segwit_input(seal_txid, 2, witness_extra=[extra_pol["pk"]], prevout_script_pubkey_hex=extra_spk.hex())
    )
    validate_chainview_schema(cv_v2)
    j_v2 = sv.FencedJournal("72" * 32, chain_scope=("regtest", cv["genesis"]), enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r_v2 = v.admit_and_reserve(inv_env, {"grants": [grant_env]}, sv.ChainView(cv_v2), j_v2, ecfg)
    print(f"  [Defended] Anchor at h_A=102 ALSO spending (seal_txid, seal_vout+2)@102: {r_v2.verdict} {r_v2.refusal_code}")
    assert r_v2.verdict == "REFUSE" and r_v2.refusal_code == "CHAIN_TX_CONSTRUCTION"


if __name__ == "__main__":
    test_nb_s2_01_cold_observer_e2e()
    test_h_s2_07_part3_issuance_anchor_same_height()
    print("\nALL s2_t5_nb_and_remaining.py assertions PASSED!")
