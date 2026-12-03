#!/usr/bin/env python3
"""PoC B-03 (BLOCKER): Durable `halted` Guardian Resurrection (D19-DEC-4):
  (a) 0x0f `retain_active` slot renumbering (Slot 2 -> Slot 1) misses slot-keyed closure -> resurrects evicted halted guardian;
  (b) Confirmed depth-1 clean active -> vacant spend writes ZERO journal closures -> 1-block reorg resurrects revoked guardian;
  (c) `absent_from_utxo` on active slot marks contested_burned without persisting SEAL_SPENT -> reorg resurrects guardian.

Refs:
  - tools/seallink_verifier.py:367-368, 6993-7065, 7144-7192
  - schemas/invocation.schema.json:482-486

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def main() -> int:
    # ------------------------------------------------------------------
    # Part (a): 0x0f slot renumbering (Slot 1 -> Slot 2) resurrects halted guardian!
    # ------------------------------------------------------------------
    v6 = sv.Tier1Verifier(operator_min_depth=6, require_jsonschema=True)
    of = rm._base_origin_fixture()
    gp = of["origin_bundle"]["origin"]["payload"]["guardian_policy"]
    vac_pol = {"keys": sl.canonical_branch_pair(gp["disposer_pk"], gp["arbiter_pk"]), "kind": "branch", "template": "both_of_2"}
    s1_vac = gp["slots"][0]["vacant_utxo"]
    g1_tx = of["chain"]["txs"][s1_vac["txid"]]["outputs"][str(s1_vac["vout"])]["spent_by_txid"]
    g1_act_pol = of["origin_bundle"]["guardian_records"][0]["payload"]["active_policy"]
    tip_h = int(of["chain"]["tip_height"])

    # Step 1: Disposer broadcasts mempool halt spending Slot 1's active outpoint (g1_tx, 0)
    halt_tx = rm._h32("poc-b03-halt-s1")
    ch_halt = copy.deepcopy(of["chain"])
    ch_halt["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = halt_tx
    ch_halt["txs"][halt_tx] = {
        "in_mempool": True,
        "inputs": [rm.make_policy_input(g1_tx, 0, g1_act_pol)],
        "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(vac_pol)[0].hex()}},
    }
    j_a = sv.FencedJournal(rm._h32("poc-b03-ja"), chain_scope=("main", rm.GENESIS_MAIN))
    v6.trusted_origin_issuer_pins = of["trusted_origin_issuer_pins"]

    st1, err1 = v6.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_halt)), journal=j_a)
    assert err1 is None and st1["slots"][1]["state"] == "halted", (st1, err1)
    assert len(j_a.closures) == 1

    # Negative control: Evicting mempool halt WITHOUT 0x0f renumbering keeps Slot 1 halted!
    ch_evict = copy.deepcopy(of["chain"])
    st_neg, err_neg = v6.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_evict)), journal=j_a)
    assert err_neg is None and st_neg["slots"][1]["state"] == "halted", (st_neg, err_neg)
    print(f"[NEG-A] Same-slot eviction stays halted: slot1={st_neg['slots'][1]['state']} (closures={list(j_a.closures.keys())})")

    # Positive control A: 0x0f Revision 2 renumbers Slot 1 -> Slot 2 (retain_active) while keeping Slot 2's vacant UTXO as Slot 1
    r_seal_tx = gp["roster_seal"]["txid"]
    r_seal_pol = gp["roster_seal"]["script_policy"]
    r_spk = sl.compile_script_policy(r_seal_pol)[0].hex()
    g1_id = sl.object_id(of["origin_bundle"]["guardian_records"][0]["payload"])
    roster_2_p = {
        "type": "seallink-guardian-roster/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "origin_id": of["_origin_id"],
        "issuer": of["origin_bundle"]["origin"]["payload"]["issuer"],
        "prev_revision": 1,
        "revision": 2,
        "revision_size": 2,
        "disposer_pk": gp["disposer_pk"],
        "arbiter_pk": gp["arbiter_pk"],
        "challenger_pk": gp["challenger_pk"],
        "prev_roster_outpoint": {"txid": r_seal_tx, "vout": 0},
        "next_roster_vout": 0,
        "next_roster_policy": r_seal_pol,
        "effective_delay_blocks": gp["appointment_delay_blocks"],
        "slots": [
            {"slot": 1, "action": "retain_vacant", "vacant_outpoint": gp["slots"][1]["vacant_utxo"]},
            {"slot": 2, "action": "retain_active", "active_outpoint": {"txid": g1_tx, "vout": 0}, "guardian_id": g1_id},
        ],
        "quorums": copy.deepcopy(gp["quorums"]),
    }
    roster_2_env = sl.sign_envelope(roster_2_p, [of["_keys"]["reg_cred"]["sk"]])
    r2_tx = rm._h32("poc-b03-0x0f-rev2")
    ch_r2 = copy.deepcopy(ch_evict)
    ch_r2["txs"][r_seal_tx]["outputs"]["0"]["spent_by_txid"] = r2_tx
    ch_r2["txs"][r2_tx] = {
        "confirmed_height": tip_h - 10,  # depth >= 6
        "inputs": [rm.make_policy_input(r_seal_tx, 0, r_seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(roster_2_env)).hex(),
        "outputs": {"0": {"script_pubkey_hex": r_spk}},
    }
    eff_tip = (tip_h - 10) + int(gp["appointment_delay_blocks"]) + 10
    rm.sync_chain_tip(ch_r2, height=eff_tip)
    ob_r2 = copy.deepcopy(of["origin_bundle"])
    ob_r2["roster_records"] = [roster_2_env]

    st_pos_a, err_pos_a = v6.verify_origin_and_status(ob_r2, sv.ChainView(rm.normalize_chain_fixture(ch_r2)), journal=j_a)
    assert err_pos_a is None and st_pos_a["slots"][2]["state"] == "active", (st_pos_a, err_pos_a)
    print(f"[POS-A] 0x0f Slot 1->2 renumbering RESURRECTED halted guardian: slot2={st_pos_a['slots'][2]['state']} (same aop {g1_tx[:12]}...)")

    # ------------------------------------------------------------------
    # Part (b): Depth-1 confirmed clean active -> vacant spend writes ZERO closures -> 1-block reorg resurrects!
    # ------------------------------------------------------------------
    v1 = sv.Tier1Verifier(operator_min_depth=1, require_jsonschema=True)
    v1.trusted_origin_issuer_pins = of["trusted_origin_issuer_pins"]
    j_b = sv.FencedJournal(rm._h32("poc-b03-jb"), chain_scope=("main", rm.GENESIS_MAIN))

    ch_conf1 = copy.deepcopy(of["chain"])
    halt_c_tx = rm._h32("poc-b03-halt-conf1")
    ch_conf1["txs"][g1_tx]["outputs"]["0"]["spent_by_txid"] = halt_c_tx
    ch_conf1["txs"][halt_c_tx] = {
        "confirmed_height": tip_h,  # depth == 1 >= operator_min_depth(1)
        "inputs": [rm.make_policy_input(g1_tx, 0, g1_act_pol)],
        "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(vac_pol)[0].hex()}},
    }
    st_b1, err_b1 = v1.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_conf1)), journal=j_b)
    assert err_b1 is None and st_b1["slots"][1]["state"] == "vacant", (st_b1, err_b1)
    assert len(j_b.closures) == 0, f"Expected 0 closures written on depth-1 vacant spend, got {j_b.closures}"

    # 1-block reorg drops halt_c_tx -> Slot 1 resurrects as active!
    st_b2, err_b2 = v1.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(of["chain"]))), journal=j_b)
    assert err_b2 is None and st_b2["slots"][1]["state"] == "active", (st_b2, err_b2)
    print(f"[POS-B] Depth-1 confirmed active->vacant wrote 0 closures -> 1-block reorg RESURRECTED slot1={st_b2['slots'][1]['state']}")

    # ------------------------------------------------------------------
    # Part (c): absent_from_utxo marks contested_burned without writing SEAL_SPENT -> reorg resurrects!
    # ------------------------------------------------------------------
    j_c = sv.FencedJournal(rm._h32("poc-b03-jc"), chain_scope=("main", rm.GENESIS_MAIN))
    ch_abs = copy.deepcopy(of["chain"])
    ch_abs["txs"][g1_tx]["outputs"]["0"]["absent_from_utxo"] = True
    st_c1, err_c1 = v1.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(ch_abs)), journal=j_c)
    assert err_c1 is None and st_c1["slots"][1]["state"] == "contested_burned", (st_c1, err_c1)
    assert len(j_c.closures) == 0
    st_c2, err_c2 = v1.verify_origin_and_status(of["origin_bundle"], sv.ChainView(rm.normalize_chain_fixture(copy.deepcopy(of["chain"]))), journal=j_c)
    assert err_c2 is None and st_c2["slots"][1]["state"] == "active", (st_c2, err_c2)
    print(f"[POS-C] absent_from_utxo wrote 0 closures -> reorg RESURRECTED slot1={st_c2['slots'][1]['state']}")

    print("PASS: B-03 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
