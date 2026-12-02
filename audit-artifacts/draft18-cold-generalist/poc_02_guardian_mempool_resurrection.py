#!/usr/bin/env python3
"""PoC 02 (HIGH): Guardian Mempool / Shallow Halt Resurrection (SL-ARCH-003 & SPEC-04 §3.4 Violation).

Demonstrates against unmodified tools/seallink_verifier.py (commit 4522c4ba):
  - SPEC-04 §3.4 (L127): "First observation in mempool permanently terminates that guardian's
    authority (GUARDIAN_INACTIVE on ward actions; SEAL_SPENT on direct seal check)... only
    non-vacant burns or unconfirmed mempool halts record permanent outpoint closure."
  - SL-ARCH-003 (SPEC-00 L51): Monotonic revocation; no mempool eviction or chain reorg can
    ever resurrect previously observed seal spend authority.
  - Yet D18-B07 (tools/seallink_verifier.py:6479-6488) returns state="halt_pending" with ZERO
    journal closure on lawful active->vacant spends at depth 0 (mempool) or 0 < depth < operator_min_depth.
  - When that mempool halt tx is evicted/dropped (or shallow block reorged), the halted guardian
    RESURRECTS back to state="active" and regains full ward signing authority on the SAME FencedJournal!
"""

from __future__ import annotations

import copy
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import ALL_OPTIONAL_MODULES, ChainView, FencedJournal, Tier1Verifier, make_name_history, make_segwit_input

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"poc02:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def run_poc() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    bt = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = kp("funder")
    fund_txid = h32("fund-tx")
    ch: dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": bt,
        "names": {},
        "name_registrations": {},
        "txs": {
            fund_txid: {
                "block_hash": bh(tip_h - 2500),
                "block_time": bt[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000000}},
            }
        },
    }

    def w_in(prev_txid: str = fund_txid, prev_vout: int = 0, ki: dict = fund_k) -> dict:
        return make_segwit_input(prev_txid, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"])

    def add_tx(txid: str, h: int, outputs: dict, *, inputs: list | None = None, opreturn_hex: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opreturn_hex is not None:
            idx = str(max([int(k) for k in outs.keys()], default=-1) + 1)
            outs[idx] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
        tx: dict = {
            "block_hash": bh(h),
            "block_time": bt[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": outs,
        }
        if opreturn_hex is not None:
            tx["opreturn_hex"] = opreturn_hex
        ch["txs"][txid] = tx

    def add_name(name: str, reg: dict, owner_pol: dict, val: dict, first_h: int, upd_h: int) -> None:
        rec = make_name_history(name, reg, owner_pol, val, first_height=first_h, update_height=upd_h)
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = bh(uh)
                u["block_time"] = bt[str(uh)]
        ch["names"][name] = rec
        ch["name_registrations"][name] = [rec]

    sig_hex = "3044" + "0220" + "11" * 32 + "0220" + "22" * 32 + "01"
    k_io, k_ic = kp("io"), kp("ic")
    k_bs, k_ss = kp("bs"), kp("ss")
    kd, ka, kc = kp("disp"), kp("arb"), kp("chal")
    kg1_o, kg1_gr, kg1_s, kw_o = kp("g1-o"), kp("g1-gr"), kp("g1-s"), kp("ward-o")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": k_io["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [k_ic["xonly"]]}}
    add_name("id/reg", iss_reg, k_io["owner_pol"], {"link": {"cred": k_ic["xonly"]}}, 748000, 748100)

    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name("id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk, _ = sl.compile_script_policy(act_pol)

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = h32("bs"), h32("ss"), h32("ros"), h32("vac"), h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["spk"], "value_sat": 1000}})
    add_tx(ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}})

    disc_salt = h32("g1-salt")
    q_one = {"num": 1, "den": 1, "min": 1}
    w_orig_p = {
        "type": "seallink-origin/1", "network": "main", "genesis": GENESIS, "origin_class": "agent",
        "issuer": iss_role_pin, "request_sha256": h32("w-req"), "subject_initial_key": kw_o["xonly"],
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "binding_seal": {"txid": bseal_tx, "vout": 0, "script_policy": k_bs["owner_pol"]},
        "status_seal": {"txid": sseal_tx, "vout": 0, "script_policy": k_ss["owner_pol"]},
        "name_recovery": {"mode": "dual_party_delayed", "disposer_pk": kd["pk33"], "arbiter_pk": ka["pk33"], "delay_blocks": 144, "recovery_seal": {"txid": rseal_tx, "vout": 0, "script_policy": vac_pol}},
        "guardian_policy": {
            "revision": 1, "revision_size": 1, "disposer_pk": kd["pk33"], "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"],
            "roster_seal": {"txid": ros_tx, "vout": 0, "script_policy": vac_pol},
            "appointment_delay_blocks": 144,
            "quorums": {"routine_read": q_one, "effect_grant": q_one, "contract_assent": q_one, "custody_change": q_one},
            "slots": [{"slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}, "initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin)}],
        },
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [k_ic["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = h32("w-atx")
    add_tx(w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
    w_bnd = {"type": "seallink-name-binding/1", "network": "main", "genesis": GENESIS, "origin_id": w_oid, "seq": 1, "binding_mode": "initial", "name": "id/ward1", "registration": w_reg, "owner_policy": kw_o["owner_pol"]}
    w_bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(w_bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd)).hex())
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, 748400, 748600)

    g1_rec_p = {
        "type": "seallink-guardian/1", "network": "main", "genesis": GENESIS, "activation_mode": "initial",
        "origin_id": w_oid, "issuer": iss_role_pin, "slot": 1, "revision": 1, "guardian": g1_pin,
        "prev_outpoint": {"txid": vac_tx, "vout": 0}, "active_vout": 1, "active_policy": act_pol, "term": {"mode": "indefinite"},
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [k_ic["sk"]])
    g1_assent_p = {
        "type": "seallink-assent/1", "network": "main", "genesis": GENESIS,
        "target_type": "seallink-guardian/1", "target_id": sl.object_id(g1_rec_p),
        "party_role": "guardian", "party_id": "g1", "party_name": "id/g1",
        "nonce": h32("g1-assent-n"), "issued_at": bt["748700"] - 60, "expires_at": bt["748700"] + 3600,
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = h32("g1-act-tx")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        act_tx, 748700, {"1": {"script_pubkey_hex": act_spk.hex(), "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )

    ob_g = {
        "origin": w_orig_env, "origin_anchor_txid": w_atx,
        "name_binding": w_bnd, "name_binding_txid": w_bind_tx,
        "guardian_records": [g1_rec_env], "guardian_assents": [g1_assent_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
    }

    v = Tier1Verifier(operator_min_depth=6, trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    journal = FencedJournal(h32("j-halt"), chain_scope=("main", GENESIS))

    # Step 1: Observe Disposer's lawful active -> vacant emergency halt in mempool!
    ch_mempool = copy.deepcopy(ch)
    halt_tx = h32("halt-mempool-tx")
    ch_mempool["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_mempool["txs"][halt_tx] = {"in_mempool": True, "outputs": {"0": {"script_pubkey_hex": vac_spk.hex(), "value_sat": 1000}}}

    st1, err1 = v.verify_origin_and_status(ob_g, ChainView(ch_mempool), journal=journal)
    print(f"Step 1 (mempool halt observed): slot_1_state={st1['slots'][1]['state']}, journal_closures={len(journal.closures)}, err={err1}")
    assert err1 is None and st1["slots"][1]["state"] == "halt_pending"
    assert len(journal.closures) == 0

    # Step 2: Mempool halt tx is evicted / dropped before confirmation (SAME FencedJournal!)
    ch_evicted = copy.deepcopy(ch)
    st2, err2 = v.verify_origin_and_status(ob_g, ChainView(ch_evicted), journal=journal)
    print(f"Step 2 (after mempool eviction, SAME FencedJournal): slot_1_state={st2['slots'][1]['state']}, err={err2}")
    assert err2 is None and st2["slots"][1]["state"] == "active"

    # Step 3: Resurrected guardian signs a ward identity-link statement -> verifier ADMITS it!
    stmt_p = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/ward1", "registration": w_reg, "owner_policy": kw_o["owner_pol"]},
        "statement_kind": "identity-link",
        "subject": {"relation": "contact", "peer": g1_pin},
        "guardian_context": {"ward_name": "id/ward1", "origin_id": w_oid, "revision": 1, "event_class": "contract_assent"},
        "seq": 1, "not_before": bt[str(tip_h)] - 60, "not_after": bt[str(tip_h)] + 3600,
    }
    dig = sl.guardian_approval_digest(stmt_p, 1, "id/g1")
    g_appr = {
        "slot": 1,
        "revision": 1,
        "guardian_name": "id/g1",
        "signatures": {
            "policy": {"m": 1, "pks": [kg1_gr["xonly"]]},
            "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(dig, kg1_gr["sk"])}],
        },
    }
    stmt_env = {"payload": stmt_p, "guardian_approvals": [g_appr]}

    res_stmt = v.verify_statement(stmt_env, ChainView(ch_evicted), journal=journal, origin_bundle=ob_g)
    print(f"Step 3 (resurrected guardian signs ward identity-link statement): verdict={res_stmt.verdict}, refusal={res_stmt.refusal_code}")
    assert res_stmt.verdict == "ADMIT", f"Expected ADMIT on resurrected guardian, got {res_stmt}"

    print("\nPOC 02 CONFIRMED: Evicted mempool guardian halt RESURRECTS active guardian authority (violates SL-ARCH-003 & SPEC-04 §3.4)!")


if __name__ == "__main__":
    run_poc()
