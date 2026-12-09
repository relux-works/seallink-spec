#!/usr/bin/env python3
"""PoC for P2-S3-02 (Class I — HIGH Second-Order Code Exploit):
`verify_migration(..., mode="activate")` (`tools/seallink_verifier.py:20704-20705`)
Passes `journal=None` WITH `persist_halted_only=True`, Disabling Durable `guardian_slot`
`SEAL_SPENT` Persistence and Enabling Revoked-Guardian Resurrection After Mempool Eviction!

Proves LIVE against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Ward holder `id/ward-h` has active Guardian Slot 1 (`G_1`), which is HALTED IN MEMPOOL
     (`act_tx:1` spent in mempool by disposer/guardian).
  2. Call #1 (`verify_migration(..., mode="activate")` with authentic `holder_assent` signed by
     revoked `G_1`):
     - Hits L20704-20705: `self.verify_ward_approvals(ha_res, wstate_h, chain, journal=None, ..., persist_halted_only=True)`!
     - Because `journal=None`, L9236 (`if journal is not None`) skips persisting `_pending_slot_closure`!
     - Returns `REFUSE / GUARDIAN_INACTIVE` with **`journal.pos == 0`** (ZERO closures persisted!).
  3. Mempool halt tx is evicted (or 1-block reorged) before mining.
  4. Call #2 (`verify_migration(..., mode="activate")` on the SAME `FencedJournal`):
     - Revoked guardian `G_1` **RESURRECTS** and **ADMITS unauthorized service migration
       (`migration-applied`)**!
  5. Negative Control: Identical mempool-halted `G_1` evaluated via `verify_statement`
     (L16185, which properly passes `journal=journal, persist_halted_only=True`) persists durable
     `SEAL_SPENT` (`journal.pos == 1`) on Call #1 and stays REFUSED (`GUARDIAN_INACTIVE`) after eviction!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-p2-s3-02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-p2-s3-02:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fk = _kp("funder")
    ftx = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, k_bs, k_ss = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward-h"), _kp("bs"), _kp("ss")
    kg1_o, kg1_gr, kg1_s = _kp("g1-o"), _kp("g1-gr"), _kp("g1-s")
    k_src_o, k_src_r, k_dst_o, k_dst_r = _kp("src-o"), _kp("src-r"), _kp("dst-o"), _kp("dst-r")

    ch: dict[str, Any] = {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(748000), "block_time": btimes["748000"], "confirmed_height": 748000, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1_000_000}}}},
    }

    def w_in(ptx: str = ftx, pv: int = 0, ki: dict[str, Any] = fk) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {"block_hash": _bh(h), "block_time": btimes[str(h)], "confirmed_height": h, "inputs": inputs if inputs is not None else [w_in()], "outputs": outs}

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> None:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name("id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, 748000, 748100)

    s_reg, d_reg, w_reg = {"txid": _h32("src-fu"), "vout": 0}, {"txid": _h32("dst-fu"), "vout": 0}, {"txid": _h32("wh-fu"), "vout": 0}
    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": s_reg}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": d_reg}
    h_pin = {"name": "id/ward-h", "owner_policy": kw_o["owner_pol"], "registration": w_reg}
    s_man = {"network": "main", "owner": "id/src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.com/sl", "receipt_key": k_src_r["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("stls")}, "type": "seallink-manifest/1"}
    d_man = {"network": "main", "owner": "id/dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.com/sl", "receipt_key": k_dst_r["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("dtls")}, "type": "seallink-manifest/1"}
    h_man = {"network": "main", "owner": "id/ward-h", "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    add_name("id/src", s_reg, k_src_o["owner_pol"], {"m": {"h": sl.content_addr(s_man), "s": 1}}, 748000, 748100)
    add_name("id/dst", d_reg, k_dst_o["owner_pol"], {"m": {"h": sl.content_addr(d_man), "s": 1}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bs, ss, ros, vac, rs = _h32("bs"), _h32("ss"), _h32("ros"), _h32("vac"), _h32("rs")
    add_tx(bs, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ss, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    for t in (ros, vac, rs):
        add_tx(t, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    ds1 = _h32("ds1")
    q1 = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs, "vout": 0},
        "claims": {"intended_name": "id/ward-h", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1},
            "revision": 1, "revision_size": 1, "roster_seal": {"script_policy": vac_pol, "txid": ros, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(ds1, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rs, "vout": 0}},
        "network": "main", "origin_class": "agent", "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss, "vout": 0}, "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    oatx = _h32("oatx")
    add_tx(oatx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/ward-h", "network": "main", "origin_id": oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    btx = _h32("btx")
    ch["txs"][bs]["outputs"]["0"]["spent_by_txid"] = btx
    add_tx(btx, 748500, {}, inputs=[w_in(bs, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward-h", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}, "m": {"h": sl.content_addr(h_man), "s": 1}}, 748400, 748600)

    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk_b, act_ws = sl.compile_script_policy(act_pol)
    assert act_ws is not None
    g1_rec_p = {"activation_mode": "initial", "active_policy": act_pol, "active_vout": 1, "genesis": GENESIS, "guardian": g1_pin, "issuer": iss_role_pin, "network": "main", "origin_id": oid, "prev_outpoint": {"txid": vac, "vout": 0}, "revision": 1, "slot": 1, "term": {"mode": "indefinite"}, "type": "seallink-guardian/1"}
    g1_rec_e = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_a_e = sl.sign_envelope({"expires_at": btimes["748700"] + 3600, "genesis": GENESIS, "issued_at": btimes["748700"] - 60, "network": "main", "nonce": _h32("ga1"), "party_id": "g1", "party_name": "id/g1", "party_role": "guardian", "target_id": sl.object_id(g1_rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1"}, [kg1_gr["sk"]])
    act_tx = _h32("act1")
    ch["txs"][vac]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(act_tx, 748700, {"1": {"script_pubkey_hex": act_spk_b.hex(), "value_sat": 1000}}, inputs=[{"prev_txid": vac, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opret=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_e)).hex())

    ob = {
        "guardian_assents": [g1_a_e], "guardian_records": [g1_rec_e],
        "initial_guardian_disclosures": {"1": {"salt_hex": ds1}},
        "name_binding": w_bnd, "name_binding_txid": btx, "origin": orig_env, "origin_anchor_txid": oatx,
    }

    # Build valid ward migration activation bundle
    mid = _h32("mig-ward")
    inv_d = {"holder_name": "id/ward-h", "items": [], "label": "inbox", "migration_id": mid, "service_type": "mail"}
    inv_sha = sl.sha256(sl.jcs_encode(inv_d)).hex()
    mig_p = {
        "dest_executor": dst_pin, "genesis": GENESIS, "holder": h_pin, "inventory_sha256": inv_sha,
        "issued_at": now - 60, "journal_commitment": _h32("jcom"), "journal_pos": 1,
        "label": "inbox", "migration_id": mid, "network": "main", "outstanding_exposure": [],
        "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
    f_stmt_env = sl.sign_envelope({
        "genesis": GENESIS, "issuer": src_pin, "network": "main",
        "not_after": now + 3600, "not_before": now - 60, "seq": 1, "statement_kind": "migration-fence",
        "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1},
        "type": "seallink-statement/1",
    }, [k_src_r["sk"]])
    d_stmt_env = sl.sign_envelope({
        "genesis": GENESIS, "issuer": dst_pin, "network": "main",
        "not_after": now + 3600, "not_before": now - 60, "seq": 1, "statement_kind": "migration-accept",
        "subject": {"fencing_statement_id": sl.object_id(f_stmt_env["payload"]), "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }, [k_dst_r["sk"]])
    ha_p = {
        "expires_at": now + 3600, "genesis": GENESIS,
        "guardian_context": {"event_class": "custody_change", "origin_id": oid, "revision": 1, "ward_name": "id/ward-h"},
        "issued_at": now - 60, "network": "main", "nonce": _h32("ha-n"),
        "party_id": "holder", "party_name": "id/ward-h", "party_role": "holder",
        "target_id": sl.object_id(mig_p), "target_type": "seallink-migration/1", "type": "seallink-assent/1",
    }
    ha_env = {
        "guardian_approvals": [
            {"guardian_name": "id/g1", "revision": 1, "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(ha_p, 1, "id/g1"), kg1_gr["sk"])}]}, "slot": 1}
        ],
        "payload": ha_p,
    }
    eb_act = {"dest_accept_stmt": d_stmt_env, "fencing_statement": f_stmt_env, "holder_assent": ha_env, "inventory": inv_d, "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1}
    mans = {"id/src": s_man, "id/dst": d_man, "id/ward-h": h_man}

    # Mempool halt on active slot 1!
    ch_halted = copy.deepcopy(ch)
    halt_tx = _h32("g1-halt-mp")
    ch_halted["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_halted["txs"][halt_tx] = {
        "in_mempool": True,
        "inputs": [{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, act_ws.hex()]}],
        "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
    }

    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    j_mig = FencedJournal(_h32("j-mig"), chain_scope=("main", GENESIS))

    # Call #1: Mempool halt visible! Authentic ward holder_assent signed by halted G_1 ->
    # L20704-20705 passes `journal=None, persist_halted_only=True` -> refuses GUARDIAN_INACTIVE with 0 closures persisted!
    r1 = v.verify_migration(mig_env, eb_act, j_mig, ChainView(ch_halted), mans, mode="activate", local_executor_pin=dst_pin, origin_bundle=ob)
    assert r1.verdict == "REFUSE" and r1.refusal_code == "GUARDIAN_INACTIVE", r1
    assert j_mig.pos == 0, f"expected 0 closures written (bug at L20705!), got {j_mig.pos}"

    # Call #2: Mempool halt evicted (back to unspent ch) -> SAME FencedJournal RESURRECTS revoked G_1 and ADMITS migration!
    r2 = v.verify_migration(mig_env, eb_act, j_mig, ChainView(ch), mans, mode="activate", local_executor_pin=dst_pin, origin_bundle=ob)
    assert r2.verdict == "ADMIT", r2
    print("[EXPLOIT CONFIRMED] verify_migration L20704-20705 passes journal=None with persist_halted_only=True -> Call #1 refused GUARDIAN_INACTIVE with 0 closures; after mempool eviction, revoked G_1 RESURRECTS and ADMITS unauthorized migration!")

    # Negative Control: verify_statement L16185 passes journal=journal with persist_halted_only=True -> persists SEAL_SPENT and stays REFUSED!
    peer_pin = {"name": "id/peer", "owner_policy": fk["owner_pol"], "registration": {"txid": _h32("pfu"), "vout": 0}}
    st_p = {
        "genesis": GENESIS, "guardian_context": {"event_class": "contract_assent", "origin_id": oid, "revision": 1, "ward_name": "id/ward-h"},
        "issuer": h_pin, "network": "main", "not_after": now + 3600, "not_before": now - 60, "seq": 1,
        "statement_kind": "identity-link", "subject": {"peer": peer_pin, "relation": "contact"}, "type": "seallink-statement/1",
    }
    st_e = {"guardian_approvals": [{"guardian_name": "id/g1", "revision": 1, "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(sl.guardian_approval_digest(st_p, 1, "id/g1"), kg1_gr["sk"])}]}, "slot": 1}], "payload": st_p}
    j_st = FencedJournal(_h32("j-st"), chain_scope=("main", GENESIS))
    rs1 = v.verify_statement(st_e, ChainView(ch_halted), journal=j_st, origin_bundle=ob)
    assert rs1.verdict == "REFUSE" and rs1.refusal_code == "GUARDIAN_INACTIVE" and j_st.pos == 1, (rs1, j_st.pos)
    rs2 = v.verify_statement(st_e, ChainView(ch), journal=j_st, origin_bundle=ob)
    assert rs2.verdict == "REFUSE" and rs2.refusal_code == "GUARDIAN_INACTIVE", rs2
    print("[PASS] Negative control: verify_statement (L16185 journal=journal) persists SEAL_SPENT (pos==1) and blocks resurrection after eviction!")
    print("ALL P2-S3-02 ASSERTIONS PASSED (Class I — HIGH).")


if __name__ == "__main__":
    main()
