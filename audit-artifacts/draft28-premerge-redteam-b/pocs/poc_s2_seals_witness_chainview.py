#!/usr/bin/env python3
"""Phase-2 Empirical Verification — Seals, Cold Observer 256-block DoS, Witness Profile W, & ChainView Cross-Fields (H-S2-06, H-S2-07, H-S2-11)."""
from __future__ import annotations

import copy
import struct
from typing import Any

from lib_s2_common import (
    dummy_der_sig_hex,
    make_base_chainview,
    make_funding_tx,
    make_key_policy,
    validate_chainview_schema,
)
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def _make_journal(network: str = "regtest", genesis: str = "aa" * 32) -> sv.FencedJournal:
    return sv.FencedJournal("12" * 32, chain_scope=(network, genesis), enabled_modules=sv.ALL_OPTIONAL_MODULES)


# ============================================================================
# H-S2-06 Part 1: ColdNamecoinObserver >256-block stale head_checkpoint DoS & LOG_COMPROMISED masking
# ============================================================================
def test_h_s2_06_part1_cold_observer() -> None:
    print("\n--- H-S2-06 Part 1: Past-256-block CHAIN_UNHEALTHY cross-notary DoS & LOG_COMPROMISED masking ---")
    genesis = "aa" * 32
    tip_h = 300
    now_t = 1700010000
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=genesis,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    # Set up 3 notaries (N1, N2, N3) + 1 untrusted notary (U_evil)
    art_id = {"scheme": "sha256", "digest": "44" * 32}
    target_id = sl.artifact_target_id(art_id)

    def _make_notary_log(label: str, cp_height: int, *, spent_at_height: int | None = None, claims_verdict: str = "pass", corrupt_denials_root: bool = False):
        _, own_pol, own_spk = make_key_policy(f"{label}-owner")
        not_priv = sl.deterministic_privkey(f"{label}-notary")
        not_pk = sl.xonly_pubkey(not_priv)
        _, ls_pol, ls_spk = make_key_policy(f"{label}-logseal")
        _, nxt_pol, nxt_spk = make_key_policy(f"{label}-nextseal")
        name = f"id/{label}"
        reg_txid = sl.sha256(f"{label}-reg".encode()).hex()
        reg = {"txid": reg_txid, "vout": 0}
        val_b = sl.jcs_encode({"link": {"notary": not_pk}})
        name_out_hex = sl.encode_name_output("NAME_FIRSTUPDATE", own_spk, name=name.encode(), rand=b"\x01" * 16, value=val_b).hex()

        gen_txid = sl.sha256(f"{label}-gen".encode()).hex()
        gen_op = {"txid": gen_txid, "vout": 0}
        log_id = sl.compute_log_id("regtest", genesis, "notary", name, reg, gen_op)

        act_payload = {
            "type": "seallink-notary/1",
            "network": "regtest",
            "genesis": genesis,
            "lifecycle": "log_tracked",
            "log_id": log_id,
            "act_kind": "artifact-notarization",
            "target_sha256": target_id,
            "notary": {"name": name, "registration": reg, "owner_policy": own_pol, "role_policy": {"m": 1, "pks": [not_pk]}},
            "tip_height": cp_height - 1,
            "tip_hash": f"{cp_height - 1:064x}",
            "attested_at": now_t - 500,
            "details": {
                "kind": "artifact-notarization",
                "artifact_identity": art_id,
                "claims": [{"claim_id": "relux/build-reproducible", "verdict": claims_verdict}],
            },
        }
        act_env = sl.sign_envelope(act_payload, [not_priv])
        act_id = sl.object_id(act_payload)
        entry_dig = sl.log_entry_digest(0x01, sl.content_addr(act_env))
        batch_root, bproofs = sl.build_merkle_tree([entry_dig])
        d_root = sl.smt_root({})
        if corrupt_denials_root:
            d_root = sl.smt_root({f"target:{target_id}|*": "99" * 32})
        cp_pl: dict[str, Any] = {
            "type": "seallink-log-checkpoint/1",
            "network": "regtest",
            "genesis": genesis,
            "log_id": log_id,
            "role": "notary",
            "issuer": {"name": name, "registration": reg, "owner_policy": own_pol, "role_policy": {"m": 1, "pks": [not_pk]}},
            "genesis_seal_outpoint": gen_op,
            "prev_log_outpoint": gen_op,
            "seq": 1,
            "batch_count": 1,
            "cumulative_entries_count": 1,
            "batch_root": batch_root,
            "denials_root": d_root,
            "checkpoints_root": sl.rfc9162_mth([]).hex(),
            "terminal": False,
            "next_log_vout": 1,
            "next_log_policy": nxt_pol,
        }
        cp_env = sl.sign_envelope(cp_pl, [not_priv])
        cp_caddr = sl.content_addr(cp_env)
        cp_opret = sl.encode_opreturn(0x14, cp_caddr, loc_type=0x00).hex()
        cp_txid = sl.sha256(f"{label}-cp1".encode()).hex()
        sp_txid = sl.sha256(f"{label}-spend".encode()).hex() if spent_at_height is not None else None
        entry = {
            "notary_act": act_env,
            "checkpoint": cp_env,
            "checkpoint_txid": cp_txid,
            "batch_proof": bproofs[entry_dig],
            "head_checkpoint": cp_env,
            "head_checkpoint_txid": cp_txid,
            "act_smt_proof": sl.smt_prove({}, f"act:{act_id}|*"),
            "target_smt_proof": sl.smt_prove({}, f"target:{target_id}|*"),
        }
        return {
            "label": label,
            "name": name,
            "reg": reg,
            "reg_txid": reg_txid,
            "name_out_hex": name_out_hex,
            "own_pol": own_pol,
            "log_id": log_id,
            "gen_txid": gen_txid,
            "ls_pol": ls_pol,
            "ls_spk": ls_spk.hex(),
            "nxt_pol": nxt_pol,
            "nxt_spk": nxt_spk.hex(),
            "cp_txid": cp_txid,
            "cp_opret": cp_opret,
            "cp_height": cp_height,
            "spent_at_height": spent_at_height,
            "sp_txid": sp_txid,
            "entry": entry,
        }

    # N1 stale head at h=10, spent at h=280 (> 10 + 256 = 266!)
    n1_stale = _make_notary_log("n1", cp_height=10, spent_at_height=280)
    # N2 & N3 fresh heads at h=295, unspent!
    n2_ok = _make_notary_log("n2", cp_height=295, spent_at_height=None)
    n3_ok = _make_notary_log("n3", cp_height=295, spent_at_height=None)
    # Untrusted third-party notary U_evil with stale head at h=10, spent at h=280!
    u_evil = _make_notary_log("uevil", cp_height=10, spent_at_height=280)

    def _run_cold_observer(notaries_data: list[dict[str, Any]], ticket_entries: list[dict[str, Any]], policy_notaries: list[dict[str, Any]], journal: sv.FencedJournal | None = None):
        # Build mock read-only Namecoin JSON-RPC backend
        bhashes = {h: (genesis if h == 0 else f"{h:064x}") for h in range(0, tip_h + 1)}
        btimes = {h: now_t - (tip_h - h) * 10 - 60 for h in range(0, tip_h + 1)}
        txs_rpc: dict[str, dict[str, Any]] = {}
        utxos: dict[tuple[str, int], dict[str, Any]] = {}
        name_hists: dict[str, list[dict[str, Any]]] = {}
        block_txs: dict[int, list[dict[str, Any]]] = {h: [] for h in range(0, tip_h + 1)}

        _, fund_pol, fund_spk = make_key_policy("rpc-funder")
        fund_txid = "ee" * 32
        txs_rpc[fund_txid] = {
            "txid": fund_txid, "version": 2, "blockhash": bhashes[1], "confirmations": tip_h,
            "vin": [], "vout": [{"n": 0, "value_sat": 10_000_000, "scriptPubKey": {"hex": fund_spk.hex()}}],
        }
        sig_hex = dummy_der_sig_hex("rpc")

        for nd in notaries_data:
            # OP_NAME_NEW + OP_NAME_FIRSTUPDATE (self-funded), unexpired at cp_height and tip_h!
            reg_h = max(5, nd["cp_height"] - 5)
            nn_h = reg_h - 3
            gen_h = reg_h + 1
            nn_txid = sl.sha256(f"{nd['label']}-nn".encode()).hex()
            nn_spk = sl.encode_name_output("NAME_NEW", sl.compile_script_policy(nd["own_pol"])[0], hash20=sl.hash160(b"\x01" * 16 + nd["name"].encode())).hex()
            txs_rpc[nn_txid] = {
                "txid": nn_txid, "version": 0x7100, "blockhash": bhashes[nn_h], "confirmations": tip_h - nn_h + 1,
                "vin": [{"txid": fund_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_hex, fund_pol["pk"]]}],
                "vout": [{"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": nn_spk}}],
            }
            txs_rpc[nd["reg_txid"]] = {
                "txid": nd["reg_txid"], "version": 0x7100, "blockhash": bhashes[reg_h], "confirmations": tip_h - reg_h + 1,
                "vin": [{"txid": nn_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_hex, nd["own_pol"]["pk"]]}],
                "vout": [{"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": nd["name_out_hex"]}}],
            }
            name_hists[nd["name"]] = [{"txid": nd["reg_txid"], "vout": 0, "height": reg_h}]
            # Genesis seal tx at gen_h
            txs_rpc[nd["gen_txid"]] = {
                "txid": nd["gen_txid"], "version": 2, "blockhash": bhashes[gen_h], "confirmations": tip_h - gen_h + 1,
                "vin": [{"txid": fund_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_hex, fund_pol["pk"]]}],
                "vout": [{"n": 0, "value_sat": 10000, "scriptPubKey": {"hex": nd["ls_spk"]}}],
            }
            # Checkpoint tx at cp_height
            cp_tx_rpc = {
                "txid": nd["cp_txid"], "version": 2, "blockhash": bhashes[nd["cp_height"]], "confirmations": tip_h - nd["cp_height"] + 1,
                "vin": [{"txid": nd["gen_txid"], "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_hex, nd["ls_pol"]["pk"]]}],
                "vout": [
                    {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": nd["cp_opret"]}},
                    {"n": 1, "value_sat": 10000, "scriptPubKey": {"hex": nd["nxt_spk"]}},
                ],
            }
            txs_rpc[nd["cp_txid"]] = cp_tx_rpc
            block_txs[nd["cp_height"]].append(cp_tx_rpc)
            if nd["spent_at_height"] is None:
                utxos[(nd["cp_txid"], 1)] = {"confirmations": tip_h - nd["cp_height"] + 1, "scriptPubKey": {"hex": nd["nxt_spk"]}}
            else:
                sp_tx_rpc = {
                    "txid": nd["sp_txid"], "version": 2, "blockhash": bhashes[nd["spent_at_height"]], "confirmations": tip_h - nd["spent_at_height"] + 1,
                    "vin": [{"txid": nd["cp_txid"], "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [sig_hex, nd["nxt_pol"]["pk"]]}],
                    "vout": [{"n": 0, "value_sat": 9000, "scriptPubKey": {"hex": fund_spk.hex()}}],
                }
                txs_rpc[nd["sp_txid"]] = sp_tx_rpc
                block_txs[nd["spent_at_height"]].append(sp_tx_rpc)

        def read_rpc(method: str, *args: Any) -> Any:
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": bhashes[tip_h], "initialblockdownload": False, "mediantime": btimes[tip_h]}
            if method == "getblockhash":
                return bhashes[int(args[0])]
            if method == "getblockheader":
                bh = args[0]
                h = next(k for k, val in bhashes.items() if val == bh)
                return {"hash": bh, "height": h, "time": btimes[h], "mediantime": btimes[h]}
            if method == "getindexinfo":
                return {"txindex": {"synced": True, "best_block_height": tip_h}}
            if method == "getrawmempool":
                return []
            if method == "gettxout":
                return utxos.get((args[0], int(args[1])))
            if method == "gettxspendingprevout":
                return []
            if method == "getrawtransaction":
                tx = txs_rpc.get(args[0])
                if tx is None:
                    raise RuntimeError('RPC error code: -5 "No such mempool or blockchain transaction"')
                return copy.deepcopy(tx)
            if method == "getblock":
                bh = args[0]
                h = next(k for k, val in bhashes.items() if val == bh)
                return {"hash": bh, "height": h, "tx": copy.deepcopy(block_txs[h])}
            if method == "name_history":
                if args[0] not in name_hists:
                    raise RuntimeError("name not found")
                return copy.deepcopy(name_hists[args[0]])
            raise RuntimeError(f"unexpected RPC {method} {args}")

        def peer_rpc(method: str, *args: Any) -> Any:
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": bhashes[tip_h]}
            if method == "getblockhash":
                return bhashes[int(args[0])]
            raise RuntimeError(f"unexpected peer RPC {method}")

        obs = nca.ColdNamecoinObserver(
            read_rpc,
            [("peer-1", peer_rpc)],
            network="regtest",
            clock_mode="regtest_deterministic",
            clock_now_fn=lambda: now_t,
            allow_local_clock_for_testing=True,
        )
        ticket = {
            "type": "seallink-ticket/1",
            "network": "regtest",
            "genesis": genesis,
            "artifact_identity": art_id,
            "target_sha256": target_id,
            "notarizations": ticket_entries,
        }
        policy = {
            "mode": "standard",
            "trusted_notaries": policy_notaries,
            "quorum_m": 2,
            "required_claims": ["relux/build-reproducible"],
            "allow_reinstatement": False,
        }
        cv_dict = obs.build_chain_view(wire_objects=[ticket])
        res = v.verify_artifact_ticket(ticket, policy, sv.ChainView(cv_dict), journal=journal)
        return cv_dict, res

    pol_3 = [
        {"notary_pin": {"name": n1_stale["name"], "registration": n1_stale["reg"]}, "log_id": n1_stale["log_id"]},
        {"notary_pin": {"name": n2_ok["name"], "registration": n2_ok["reg"]}, "log_id": n2_ok["log_id"]},
        {"notary_pin": {"name": n3_ok["name"], "registration": n3_ok["reg"]}, "log_id": n3_ok["log_id"]},
    ]
    # 1a. Honest 2-of-3 control (N2 + N3 only, no stale N1) -> ADMIT!
    cv_ok, r_ok = _run_cold_observer([n2_ok, n3_ok], [n2_ok["entry"], n3_ok["entry"]], pol_3)
    print(f"  [Honest Control] 2-of-3 standard with N2+N3: node_reachable={cv_ok['node_reachable']}, verdict={r_ok.verdict}")
    assert cv_ok["node_reachable"] is True and r_ok.verdict == "ADMIT", f"Honest control failed: {r_ok}"

    # 1b. EXPLOIT A: Adding stale N1 (head spent >256 blocks after creation) DoSes 2-of-3 standard admission with CHAIN_UNHEALTHY!
    cv_dos1, r_dos1 = _run_cold_observer([n1_stale, n2_ok, n3_ok], [n1_stale["entry"], n2_ok["entry"], n3_ok["entry"]], pol_3)
    print(f"  [EXPLOIT A] 2-of-3 standard with stale N1 + healthy N2,N3: node_reachable={cv_dos1['node_reachable']}, verdict={r_dos1.verdict} {r_dos1.refusal_code}")
    assert cv_dos1["node_reachable"] is False and r_dos1.verdict == "REFUSE" and r_dos1.refusal_code == "CHAIN_UNHEALTHY"

    # 1c. EXPLOIT B: Appending an UNTRUSTED third-party notary entry (U_evil, NOT in policy!) with stale head DoSes the ENTIRE ticket with CHAIN_UNHEALTHY!
    cv_untr, r_untr = _run_cold_observer([u_evil, n2_ok, n3_ok], [u_evil["entry"], n2_ok["entry"], n3_ok["entry"]], pol_3)
    print(f"  [EXPLOIT B] UNTRUSTED third-party notary U_evil + healthy N2,N3: node_reachable={cv_untr['node_reachable']}, verdict={r_untr.verdict} {r_untr.refusal_code}")
    assert cv_untr["node_reachable"] is False and r_untr.verdict == "REFUSE" and r_untr.refusal_code == "CHAIN_UNHEALTHY"

    # 1d. EXPLOIT C: Stale N1 / U_evil MASKS durable LOG_COMPROMISED on N2!
    j_comp = _make_journal(genesis=genesis)
    j_comp.record_closure(
        {"log_id": n2_ok["log_id"], "role": "notary", "subject_kind": "log"},
        "LOG_COMPROMISED",
        observed_at=now_t - 10,
        observed_height=tip_h,
    )
    _, r_mask_ctrl = _run_cold_observer([n2_ok, n3_ok], [n2_ok["entry"], n3_ok["entry"]], pol_3, journal=j_comp)
    _, r_masked = _run_cold_observer([u_evil, n2_ok, n3_ok], [u_evil["entry"], n2_ok["entry"], n3_ok["entry"]], pol_3, journal=j_comp)
    print(f"  [EXPLOIT C] N2 LOG_COMPROMISED control={r_mask_ctrl.refusal_code}; with U_evil={r_masked.refusal_code} (MASKED!)")
    assert r_mask_ctrl.refusal_code == "LOG_COMPROMISED"
    assert r_masked.refusal_code == "CHAIN_UNHEALTHY"


# ============================================================================
# H-S2-06 Parts 2 & 3: evaluate_seal unauthenticated spent_by_txid & evaluate_single_use_seal orphan closure!
# ============================================================================
def test_h_s2_06_parts2_3_seals() -> None:
    print("\n--- H-S2-06 Parts 2 & 3: evaluate_seal / evaluate_single_use_seal closing precedence & unauthenticated spent_by_txid ---")
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)

    # --- Part 3: §6.1 evaluate_seal writes permanent SEAL_SPENT closure on UNAUTHENTICATED spent_by_txid! ---
    _, seal_pol, seal_spk = make_key_policy("s206-rev-seal")
    seal_txid = "11" * 32
    make_funding_tx(cv, seal_txid, 10, {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    seal = {"txid": seal_txid, "vout": 0, "script_policy": seal_pol}

    # Control: unspent confirmed seal -> unspent, 0 closures
    j0 = _make_journal(genesis=cv["genesis"])
    st0, err0, jw0 = v.evaluate_seal(seal, sv.ChainView(cv), journal=j0, subject_id="aa" * 32)
    assert st0 == "unspent" and err0 is None and len(j0.entries) == 0

    # Control: absent_from_utxo on script-mismatched creation tx -> SEAL_UNAVAILABLE, 0 closures
    cv_badspk = copy.deepcopy(cv)
    cv_badspk["txs"][seal_txid]["outputs"]["0"]["script_pubkey_hex"] = "0014" + "00" * 20
    cv_badspk["txs"][seal_txid]["outputs"]["0"]["absent_from_utxo"] = True
    validate_chainview_schema(cv_badspk)
    j_badspk = _make_journal(genesis=cv["genesis"])
    st_bs, err_bs, _ = v.evaluate_seal(seal, sv.ChainView(cv_badspk), journal=j_badspk, subject_id="aa" * 32)
    print(f"  [Part 3 Control] absent_from_utxo on script-mismatched creation tx: {st_bs}, {err_bs}, entries={len(j_badspk.entries)}")
    assert st_bs == "unavailable" and err_bs == "SEAL_UNAVAILABLE" and len(j_badspk.entries) == 0

    # EXPLOIT 3a: spent_by_txid points to MISSING tx (not in chain.txs!) -> writes PERMANENT SEAL_SPENT closure!
    cv_miss = copy.deepcopy(cv)
    cv_miss["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = "de" * 32
    validate_chainview_schema(cv_miss)
    j_miss = _make_journal(genesis=cv["genesis"])
    st_m, err_m, jw_m = v.evaluate_seal(seal, sv.ChainView(cv_miss), journal=j_miss, subject_id="aa" * 32)
    print(f"  [Part 3 EXPLOIT a] spent_by_txid -> MISSING tx: {st_m}, {err_m}, journal_entries={len(j_miss.entries)}")
    assert st_m == "revoked" and err_m == "SEAL_SPENT" and len(j_miss.entries) == 1

    # EXPLOIT 3b: spent_by_txid points to ORPHAN tx (not in blocks, not in_mempool) that does NOT even spend seal!
    cv_orph = copy.deepcopy(cv)
    orph_txid = "be" * 32
    cv_orph["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = orph_txid
    cv_orph["txs"][orph_txid] = {
        "confirmed_height": 15,
        "block_hash": "99" * 32,  # NOT in cv["blocks"] -> ORPHAN!
        "inputs": [{"prev_txid": "88" * 32, "prev_vout": 7}],  # Does NOT spend seal!
        "outputs": {},
    }
    validate_chainview_schema(cv_orph)
    j_orph = _make_journal(genesis=cv["genesis"])
    st_o, err_o, _ = v.evaluate_seal(seal, sv.ChainView(cv_orph), journal=j_orph, subject_id="aa" * 32)
    print(f"  [Part 3 EXPLOIT b] spent_by_txid -> ORPHAN non-spending tx: {st_o}, {err_o}, journal_entries={len(j_orph.entries)}")
    assert st_o == "revoked" and err_o == "SEAL_SPENT" and len(j_orph.entries) == 1

    # --- Part 2: single_use_1_of_2 ---
    _, iss_pol, _ = make_key_policy("s206-su-iss")
    _, gr_pol, _ = make_key_policy("s206-su-gr")
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": iss_pol["pk"], "grantee": gr_pol["pk"]}}
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    assert su_ws is not None
    su_txid = "22" * 32
    make_funding_tx(cv, su_txid, 10, {"0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 10000}})
    su_seal = {"txid": su_txid, "vout": 0, "script_policy": su_pol}
    inv_ca = "55" * 32
    op_11 = sl.encode_opreturn(0x11, inv_ca, loc_type=0x00).hex()

    # 2a. Bare absent_from_utxo -> non-closing SEAL_UNAVAILABLE, 0 closures
    cv_su_abs = copy.deepcopy(cv)
    cv_su_abs["txs"][su_txid]["outputs"]["0"]["absent_from_utxo"] = True
    validate_chainview_schema(cv_su_abs)
    j_su_abs = _make_journal(genesis=cv["genesis"])
    st_sa, err_sa, _ = v.evaluate_single_use_seal(su_seal, None, inv_ca, 1, sv.ChainView(cv_su_abs), journal=j_su_abs, grant_id="77" * 32)
    print(f"  [Part 2 Control a] single_use absent_from_utxo: {st_sa}, {err_sa}, entries={len(j_su_abs.entries)}")
    assert st_sa == "unavailable" and err_sa == "SEAL_UNAVAILABLE" and len(j_su_abs.entries) == 0

    # 2b. Branch-0 with non-Profile-W (0x81) on seal input + valid 0x11 -> SEAL_UNAVAILABLE (0 closures)
    cv_su_81 = copy.deepcopy(cv)
    sp_81 = "33" * 32
    cv_su_81["txs"][su_txid]["outputs"]["0"]["spent_by_txid"] = sp_81
    cv_su_81["txs"][sp_81] = {
        "confirmed_height": 12,
        "block_hash": f"{12:064x}",
        "inputs": [{"prev_txid": su_txid, "prev_vout": 0, "script_sig_hex": "", "witness": [dummy_der_sig_hex("su81", 0x81), "", su_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": op_11, "value_sat": 0}},
    }
    validate_chainview_schema(cv_su_81)
    j_su_81 = _make_journal(genesis=cv["genesis"])
    st_81, err_81, _ = v.evaluate_single_use_seal(su_seal, sp_81, inv_ca, 1, sv.ChainView(cv_su_81), journal=j_su_81, grant_id="77" * 32)
    print(f"  [Part 2b] single_use branch-0 0x81 on seal input + valid 0x11: {st_81}, {err_81}, entries={len(j_su_81.entries)}")
    assert st_81 == "unavailable" and err_81 == "SEAL_UNAVAILABLE" and len(j_su_81.entries) == 0

    # 2c. Branch-0 with valid 0x01 on seal input + malformed 0x11 (value_sat=546) -> closing SEAL_SPENT!
    cv_su_546 = copy.deepcopy(cv)
    sp_546 = "34" * 32
    cv_su_546["txs"][su_txid]["outputs"]["0"]["spent_by_txid"] = sp_546
    cv_su_546["txs"][sp_546] = {
        "confirmed_height": 12,
        "block_hash": f"{12:064x}",
        "inputs": [{"prev_txid": su_txid, "prev_vout": 0, "script_sig_hex": "", "witness": [dummy_der_sig_hex("su01", 0x01), "", su_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": op_11, "value_sat": 546}},
    }
    validate_chainview_schema(cv_su_546)
    j_su_546 = _make_journal(genesis=cv["genesis"])
    st_546, err_546, _ = v.evaluate_single_use_seal(su_seal, sp_546, inv_ca, 1, sv.ChainView(cv_su_546), journal=j_su_546, grant_id="77" * 32)
    print(f"  [Part 2c] single_use branch-0 malformed 0x11 (value_sat=546): {st_546}, {err_546}, entries={len(j_su_546.entries)}")
    assert st_546 == "revoked" and err_546 == "SEAL_SPENT" and len(j_su_546.entries) == 1

    # 2d. EXPLOIT: ORPHAN spend_tx (block_hash NOT in blocks, NOT in_mempool!) on branch 1 writes PERMANENT SEAL_SPENT closure in evaluate_single_use_seal!
    cv_su_orph = copy.deepcopy(cv)
    sp_orph = "35" * 32
    cv_su_orph["txs"][su_txid]["outputs"]["0"]["spent_by_txid"] = sp_orph
    cv_su_orph["txs"][sp_orph] = {
        "confirmed_height": 12,
        "block_hash": "99" * 32,  # ORPHAN! NOT in cv["blocks"], in_mempool absent!
        "inputs": [{"prev_txid": su_txid, "prev_vout": 0, "script_sig_hex": "", "witness": [dummy_der_sig_hex("su_iss", 0x01), "01", su_ws.hex()]}],
        "outputs": {},
    }
    validate_chainview_schema(cv_su_orph)
    j_su_orph = _make_journal(genesis=cv["genesis"])
    st_so, err_so, _ = v.evaluate_single_use_seal(su_seal, sp_orph, inv_ca, 1, sv.ChainView(cv_su_orph), journal=j_su_orph, grant_id="77" * 32)
    print(f"  [Part 2d EXPLOIT] single_use ORPHAN spend_tx writes permanent closure: {st_so}, {err_so}, entries={len(j_su_orph.entries)}")
    assert st_so == "revoked" and err_so == "SEAL_SPENT" and len(j_su_orph.entries) == 1


# ============================================================================
# H-S2-07: Witness Profile W edge cases
# ============================================================================
def test_h_s2_07_witness_w() -> None:
    print("\n--- H-S2-07: Witness Profile W edge cases ---")
    cv = make_base_chainview(network="regtest", tip_height=100, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    _, seal_pol, seal_spk = make_key_policy("s207-seal")
    _, p_pol, p_spk = make_key_policy("s207-parent")

    # 1. CNameScript prevout: parent version omitted vs version==0x7100
    name_spk = sl.encode_name_output("NAME_UPDATE", p_spk, name=b"id/s207", value=b"{}").hex()
    cv_ver_omit = copy.deepcopy(cv)
    make_funding_tx(cv_ver_omit, "a1" * 32, 10, {"0": {"script_pubkey_hex": name_spk, "value_sat": 10000}})
    cv_ver_omit["txs"]["a1" * 32].pop("version")  # version omitted!
    make_funding_tx(cv_ver_omit, "a2" * 32, 12, {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}}, prev_txid="a1" * 32, prev_vout=0, prev_pol=p_pol)
    validate_chainview_schema(cv_ver_omit)
    st_vo, err_vo, _ = v.evaluate_seal({"txid": "a2" * 32, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_ver_omit))
    cv_ver_ok = copy.deepcopy(cv_ver_omit)
    cv_ver_ok["txs"]["a1" * 32]["version"] = 0x7100
    validate_chainview_schema(cv_ver_ok)
    st_vok, err_vok, _ = v.evaluate_seal({"txid": "a2" * 32, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_ver_ok))
    print(f"  [1] CNameScript prevout: version omitted -> {err_vo}; version=0x7100 -> {st_vok} ({err_vok})")
    assert err_vo == "CHAIN_TX_CONSTRUCTION" and st_vok == "unspent"

    # 2a. EXPLOIT: guardian_slot_pending CSV branch at h_tx == prev_h + D - 1 with sequence=D PASSES Witness Profile W!
    _, d_pol, _ = make_key_policy("s207-disp")
    _, c_pol, _ = make_key_policy("s207-chal")
    _, g_pol, _ = make_key_policy("s207-guard")
    D = 144
    gsp_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": D,
        "keys": {"disposer": d_pol["pk"], "challenger": c_pol["pk"], "guardian": g_pol["pk"]},
    }
    gsp_spk, gsp_ws = sl.compile_script_policy(gsp_pol)
    assert gsp_ws is not None
    cv_csv = copy.deepcopy(cv)
    cv_csv = make_base_chainview(network="regtest", tip_height=200, now=1700001000)
    make_funding_tx(cv_csv, "b1" * 32, 10, {"0": {"script_pubkey_hex": gsp_spk.hex(), "value_sat": 10000}})
    # Spend at h_tx = 10 + 144 - 1 = 153 (< 10 + 144 = 154, BIP-68 consensus-INVALID!) with sequence=144!
    cv_csv["txs"]["b2" * 32] = {
        "confirmed_height": 153,  # prev_h + D - 1 !
        "block_hash": f"{153:064x}",
        "version": 2,
        "inputs": [{
            "prev_txid": "b1" * 32,
            "prev_vout": 0,
            "script_sig_hex": "",
            "sequence": D,
            "witness": [dummy_der_sig_hex("csv"), "", "", gsp_ws.hex()],
        }],
        "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}},
    }
    validate_chainview_schema(cv_csv)
    st_csv, err_csv, _ = v.evaluate_seal({"txid": "b2" * 32, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_csv))
    # Paired negative control: sequence = D - 1 (143) -> rejected CHAIN_TX_CONSTRUCTION!
    cv_csv_badseq = copy.deepcopy(cv_csv)
    cv_csv_badseq["txs"]["b2" * 32]["inputs"][0]["sequence"] = D - 1
    st_csb, err_csb, _ = v.evaluate_seal({"txid": "b2" * 32, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_csv_badseq))
    print(f"  [2a EXPLOIT] guardian_slot_pending CSV at h_tx=prev_h+D-1 (153<154) seq=D: {st_csv} ({err_csv}); control seq=D-1: {err_csb}")
    assert st_csv == "unspent" and err_csv is None and err_csb == "CHAIN_TX_CONSTRUCTION"

    # 2b. Minimal CScriptNum boundaries: 1, 16, 17, 127, 128, 32767, 32768, 65535
    for d_val in (1, 16, 17, 127, 128, 32767, 32768, 65535):
        gp_d = {**gsp_pol, "delay_blocks": d_val}
        _, ws_d = sl.compile_script_policy(gp_d)
        assert ws_d is not None
        parsed_d = sl.parse_p2wsh_supported_template(ws_d)
        assert parsed_d is not None and parsed_d["delay_blocks"] == d_val, f"CScriptNum failed for D={d_val}"
    print("  [2b] Minimal CScriptNum round-trip for D in {1,16,17,127,128,32767,32768,65535}: ALL OK")

    # 3a. EXPLOIT: Self-spend cycle prev_txid == txid PASSES Witness Profile W!
    cv_self = copy.deepcopy(cv)
    self_txid = "c1" * 32
    cv_self["txs"][self_txid] = {
        "confirmed_height": 15,
        "block_hash": f"{15:064x}",
        "version": 2,
        "inputs": [sv.make_segwit_input(self_txid, 0, witness_extra=[seal_pol["pk"]], prevout_script_pubkey_hex=seal_spk.hex())],
        "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}},
    }
    validate_chainview_schema(cv_self)
    st_self, err_self, _ = v.evaluate_seal({"txid": self_txid, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_self))
    # Paired control: future parent prev_h (16) > h_tx (15) -> rejected CHAIN_TX_CONSTRUCTION!
    cv_fut = copy.deepcopy(cv)
    make_funding_tx(cv_fut, "c2" * 32, 16, {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    make_funding_tx(cv_fut, "c3" * 32, 15, {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}}, prev_txid="c2" * 32, prev_vout=0, prev_pol=seal_pol)
    st_fut, err_fut, _ = v.evaluate_seal({"txid": "c3" * 32, "vout": 0, "script_policy": seal_pol}, sv.ChainView(cv_fut))
    print(f"  [3a EXPLOIT] Self-spend cycle prev_txid==txid: {st_self} ({err_self}); control prev_h>h_tx: {err_fut}")
    assert st_self == "unspent" and err_self is None and err_fut == "CHAIN_TX_CONSTRUCTION"

    # 4. CastToBool negative zero ("80", "0080" -> FALSE branch 0; "8000" -> TRUE branch 1) on single_use_1_of_2
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": d_pol["pk"], "grantee": g_pol["pk"]}}
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    assert su_ws is not None
    inv_ca = "66" * 32
    op_11 = sl.encode_opreturn(0x11, inv_ca, loc_type=0x00).hex()
    for sel_hex, exp_state, exp_err in [("80", "ready_once", None), ("0080", "ready_once", None), ("8000", "revoked", "SEAL_SPENT")]:
        cv_ctb = copy.deepcopy(cv)
        make_funding_tx(cv_ctb, "d1" * 32, 10, {"0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 10000, "spent_by_txid": "d2" * 32}})
        cv_ctb["txs"]["d2" * 32] = {
            "confirmed_height": 12,
            "block_hash": f"{12:064x}",
            "inputs": [{"prev_txid": "d1" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": [dummy_der_sig_hex("ctb"), sel_hex, su_ws.hex()]}],
            "outputs": {"0": {"script_pubkey_hex": op_11, "value_sat": 0}},
        }
        validate_chainview_schema(cv_ctb)
        st_c, err_c, _ = v.evaluate_single_use_seal({"txid": "d1" * 32, "vout": 0, "script_policy": su_pol}, "d2" * 32, inv_ca, 1, sv.ChainView(cv_ctb))
        print(f"  [4] CastToBool selector='{sel_hex}': {st_c} ({err_c})")
        assert st_c == exp_state and err_c == exp_err

    # 5. P2WSH off-curve 33B pk, unsorted keys, 02X/03X dup x-coord, n=16, >520-byte selector
    off_curve = "02" + "00" * 32
    pk_a = d_pol["pk"]
    pk_a_neg = ("03" if pk_a.startswith("02") else "02") + pk_a[2:]
    pk_b = g_pol["pk"]
    lo, hi = sorted([pk_a, pk_b])
    assert sl.parse_p2wsh_supported_template(b"\x21" + bytes.fromhex(off_curve) + b"\xac") is None
    assert sl.parse_p2wsh_supported_template(b"\x51\x21" + bytes.fromhex(hi) + b"\x21" + bytes.fromhex(lo) + b"\x52\xae") is None
    assert sl.parse_p2wsh_supported_template(b"\x51\x21" + bytes.fromhex(min(pk_a, pk_a_neg)) + b"\x21" + bytes.fromhex(max(pk_a, pk_a_neg)) + b"\x52\xae") is None
    pks16 = sorted(make_key_policy(f"ms16-{i}")[1]["pk"] for i in range(16))
    ws16 = b"\x51" + b"".join(b"\x21" + bytes.fromhex(p) for p in pks16) + b"\x60\xae"
    assert sl.parse_p2wsh_supported_template(ws16) is None
    assert sl.parse_selector_bool("01" * 521) is None
    assert sl.parse_selector_bool("01" * 520) is True
    print("  [5] P2WSH off-curve / unsorted / 02X-03X dup / n=16 / >520B selector: ALL REJECTED cleanly")


# ============================================================================
# H-S2-11: ChainView cross-field integrity checks
# ============================================================================
def test_h_s2_11_chainview() -> None:
    print("\n--- H-S2-11: ChainView cross-field integrity checks ---")
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    assert v.check_chain_observation(sv.ChainView(cv)) is None  # Honest control

    # (1) block_times[str(tip_height)] != tip_median_time_past (monotonic block_times, tip_mtp strictly higher by 100s) -> NOT CAUGHT!
    cv1 = copy.deepcopy(cv)
    cv1["tip_median_time_past"] = cv1["block_times"][str(cv1["tip_height"])] + 100
    validate_chainview_schema(cv1)
    e1 = v.check_chain_observation(sv.ChainView(cv1))
    print(f"  [1 DEFECT] block_times[tip] < tip_median_time_past: check_chain_observation -> {e1}")
    assert e1 is None

    # (2) block_times key > tip_height -> DEFENDED (CHAIN_OBSERVATION_VOID)
    cv2 = copy.deepcopy(cv)
    cv2["block_times"]["21"] = cv2["tip_median_time_past"]
    validate_chainview_schema(cv2)
    e2 = v.check_chain_observation(sv.ChainView(cv2))
    print(f"  [2 Control] block_times['21'] > tip(20): {e2}")
    assert e2 == "CHAIN_OBSERVATION_VOID"

    # (3) tx.block_time != block_times[str(confirmed_height)] AND retrograde tx.block_time -> NOT CAUGHT!
    cv3 = copy.deepcopy(cv)
    cv3["txs"]["11" * 32] = {"confirmed_height": 10, "block_hash": f"{10:064x}", "block_time": 1700000500, "outputs": {}}
    cv3["txs"]["22" * 32] = {"confirmed_height": 15, "block_hash": f"{15:064x}", "block_time": 100, "outputs": {}}  # retrograde & != block_times["15"]!
    validate_chainview_schema(cv3)
    e3 = v.check_chain_observation(sv.ChainView(cv3))
    print(f"  [3 DEFECT] tx.block_time != block_times[h] & retrograde (100 < 1700000500): {e3}")
    assert e3 is None

    # (4) Lagging healthy peer (height=10 < tip_height=20) claiming hash_at_tip == tip_hash -> NOT CAUGHT!
    cv4 = copy.deepcopy(cv)
    cv4["comparison_peers"] = [{"id": "lag-peer", "healthy": True, "height": 10, "hash_at_tip": cv4["tip_hash"]}]
    validate_chainview_schema(cv4)
    e4 = v.check_chain_observation(sv.ChainView(cv4))
    print(f"  [4 DEFECT] Healthy peer height(10)<tip(20) claiming hash_at_tip==tip_hash: {e4}")
    assert e4 is None

    # (5) rebracket_tip.clock_watermark > rebracket_tip.now -> DEFENDED (CHAIN_CLOCK_ERROR)
    cv5 = copy.deepcopy(cv)
    cv5["rebracket_tip"] = {"hash": cv5["tip_hash"], "height": 20, "now": cv5["now"] + 10, "clock_watermark": cv5["now"] + 20}
    validate_chainview_schema(cv5)
    e5 = v.check_chain_observation(sv.ChainView(cv5))
    print(f"  [5 Control] rebracket_tip.clock_watermark > rebracket_tip.now: {e5}")
    assert e5 == "CHAIN_CLOCK_ERROR"

    # (6) observation_bracket pre_effect_start != pre_effect_end with consistent: True -> NOT CAUGHT!
    cv6 = copy.deepcopy(cv)
    cv6["observation_bracket"]["pre_effect_rechecked"] = True
    cv6["observation_bracket"]["pre_effect_start"] = {"hash": cv6["tip_hash"], "height": 20}
    cv6["observation_bracket"]["pre_effect_end"] = {"hash": "99" * 32, "height": 21}
    validate_chainview_schema(cv6)
    e6 = v.check_chain_observation(sv.ChainView(cv6))
    print(f"  [6 DEFECT] pre_effect_start != pre_effect_end with consistent=True: {e6}")
    assert e6 is None

    # (7) blocks omitting tip_hash (blocks={}) -> NOT CAUGHT!
    cv7 = copy.deepcopy(cv)
    cv7["blocks"] = {}
    validate_chainview_schema(cv7)
    e7 = v.check_chain_observation(sv.ChainView(cv7))
    print(f"  [7 DEFECT] blocks={{}} omitting tip_hash: {e7}")
    assert e7 is None


if __name__ == "__main__":
    test_h_s2_06_part1_cold_observer()
    test_h_s2_06_parts2_3_seals()
    test_h_s2_07_witness_w()
    test_h_s2_11_chainview()
    print("\nALL s2_t3_seals_witness_chainview.py assertions PASSED!")
