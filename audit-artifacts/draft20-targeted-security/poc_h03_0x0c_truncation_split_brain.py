"""PoC 3: Mainnet-reachable split-brain (ADMIT B_2 vs ADMIT superseded B_1) when 0x0c target lineage
is truncated between h_r and h_promo (h_r < first_error_height <= h_promo).

Root cause: _promote_pending_rec (tools/seallink_verifier.py:6336) checks _binding_history_ok_until(cand_nrec_0c, h_r)
instead of h_promo, then checks expiry at h_promo (line 6370) against truncated cand_upds_promo and aborts 0x0c as
aborted_rec_invalid, admitting superseded B_1!
"""
from __future__ import annotations

import sys
from pathlib import Path
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import copy
from _harness_s2 import (
    GENESIS_MAIN,
    add_confirmed_tx,
    add_name_lineage,
    append_name_update,
    assert_chainview_schema_valid,
    bh,
    build_autonomous_origin_env,
    h32,
    kp,
    sl,
    spend_input_for_policy,
    sv,
)


def main():
    # Mainnet D = 36000, valid name_recovery.delay_blocks = 40000 (schema allows 144..525600!)
    # Sparse block map to keep PoC super fast while remaining 100% schema-valid!
    tip_h = 741000
    h_origin = 700000
    h_fu1 = 700010
    h_bind = 700020
    h_fu2 = 700030
    h_r = 700040
    delay = 40000
    h_promo = h_r + delay  # 740040 (> h_fu2 + 36000 = 736030!)
    h_renew = 720000       # renewal keeping both B_1 and B_2 alive past 736030!

    env = build_autonomous_origin_env(
        tag="p3",
        tip_h=tip_h,
        min_h=h_origin - 60,
        h_origin=h_origin,
        h_fu=h_fu1,
        h_bind=h_bind,
        recovery_delay=delay,
        with_recovery=True,
        with_ward=False,
    )
    cv = env["cv"]
    # Renew issuer and B_1 at h_renew so both remain live at tip_h
    append_name_update(cv, cv["names"]["id/p3-iss"], "id/p3-iss", h32("p3-iss-ren"), h_renew, env["k_iss_own"]["owner_pol"], {"link": {"cred": env["k_iss_cred"]["xpk"]}})
    append_name_update(cv, cv["names"]["id/p3-b1"], "id/p3-b1", h32("p3-b1-ren"), h_renew, env["k_b1"]["owner_pol"], {"link": {"origin": env["oid"], "grant": env["k_b1_grant"]["xpk"]}})

    # Clean recovery target B_2 registered at h_fu2 = 700030, renewed at h_renew = 720000 (live at h_promo = 740040 & tip_h = 741000!)
    k_b2 = kp("p3-b2")
    b2_reg_tx = h32("p3-b2-reg")
    add_name_lineage(
        cv, "id/p3-b2", b2_reg_tx, k_b2["owner_pol"], {"link": {"origin": env["oid"]}},
        first_h=h_fu2, upd_h=h_renew,
    )
    b2_obj = {
        "type": "seallink-name-binding/1",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "origin_id": env["oid"],
        "seq": 2,
        "binding_mode": "recovery",
        "name": "id/p3-b2",
        "registration": {"txid": b2_reg_tx, "vout": 0},
        "owner_policy": k_b2["owner_pol"],
        "supersedes_binding_id": env["b1_id"],
        "next_recovery_vout": 1,
        "next_recovery_policy": env["both_pol"],
    }
    b2_id = sl.object_id(b2_obj)
    rec_tx = h32("p3-rec-0c")
    cv["txs"][env["rseal_tx"]]["outputs"]["0"]["spent_by_txid"] = rec_tx
    add_confirmed_tx(
        cv, rec_tx, h_r,
        {"1": {"script_pubkey_hex": env["both_spk"].hex(), "value_sat": 1000}},
        inputs=[spend_input_for_policy(cv, env["rseal_tx"], 0, env["both_pol"])],
        opreturn_hex=sl.encode_opreturn(0x0C, b2_id, reg_txid_hex=b2_reg_tx, reg_vout=0).hex(),
    )
    ob = copy.deepcopy(env["ob"])
    ob["recovery_bindings"] = [b2_obj]
    v = env["v"]

    # --- VERIFIER A (complete history): promotes B_2 and rejects B_1! ---
    assert_chainview_schema_valid(cv)
    st_a, err_a = v.verify_origin_and_status(ob, sv.ChainView(cv))
    assert err_a is None and st_a is not None
    assert st_a["binding"]["name"] == "id/p3-b2" and st_a["binding"]["seq"] == 2
    assert v.verify_origin_and_status(ob, sv.ChainView(cv), assert_binding_id=env["b1_id"]) == (None, "ORIGIN_BINDING_INVALID")
    print(f"[VERIFIER A (FULL HISTORY)] Promotes B_2 cleanly: active={st_a['binding']['name']}, seq={st_a['binding']['seq']}; superseded B_1 -> ORIGIN_BINDING_INVALID")

    # --- NEGATIVE CONTROL: B_2 truncated at first_error_height <= h_r (700035) -> fails closed ORIGIN_STATUS_INCOMPLETE ---
    cv_neg = copy.deepcopy(cv)
    cv_neg["names"]["id/p3-b2"]["updates"] = cv_neg["names"]["id/p3-b2"]["updates"][:1]
    cv_neg["names"]["id/p3-b2"]["history_truncated"] = True
    cv_neg["names"]["id/p3-b2"]["first_error_height"] = h_r - 5  # <= h_r
    assert_chainview_schema_valid(cv_neg)
    st_neg, err_neg = v.verify_origin_and_status(ob, sv.ChainView(cv_neg))
    assert st_neg is None and err_neg == "ORIGIN_STATUS_INCOMPLETE", f"Neg failed: {(st_neg, err_neg)}"
    print(f"[NEGATIVE CONTROL PASS] Truncated at first_error_height={h_r - 5} <= h_r -> fails closed: {(st_neg, err_neg)}")

    # --- POSITIVE EXPLOIT (VERIFIER B): B_2 truncated at first_error_height = h_renew (720000, h_r < 720000 <= h_promo)! ---
    cv_b = copy.deepcopy(cv)
    cv_b["names"]["id/p3-b2"]["updates"] = cv_b["names"]["id/p3-b2"]["updates"][:1]  # renewal at 720000 missing due to truncation!
    cv_b["names"]["id/p3-b2"]["history_truncated"] = True
    cv_b["names"]["id/p3-b2"]["first_error_height"] = h_renew  # h_r (700040) < 720000 <= h_promo (740040)
    assert_chainview_schema_valid(cv_b)
    st_b, err_b = v.verify_origin_and_status(ob, sv.ChainView(cv_b))
    assert err_b is None and st_b is not None, f"Expected split-brain admission of B_1, got {(st_b, err_b)}"
    assert st_b["binding"]["name"] == "id/p3-b1" and st_b["binding"]["seq"] == 1
    assert st_b["recovery_events"][-1]["outcome"] == "aborted_rec_invalid"
    print(f"[POSITIVE EXPLOIT CONFIRMED — MAINNET SPLIT-BRAIN] Verifier B (B_2 truncated at h={h_renew} in (h_r, h_promo]) aborts 0x0c as aborted_rec_invalid and ADMITS SUPERSEDED B_1: active={st_b['binding']['name']}, seq={st_b['binding']['seq']}")
    print("ALL POC_03 ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
