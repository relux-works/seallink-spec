#!/usr/bin/env python3
"""PoC H-04 (HIGH): Sticky State-4 Deferred `majority_opening_missing` Fails OPEN on `0x10`
State-3 Lockout -> Permanent Cross-Verifier Binding Split-Brain (`B_1` vs `B_2`) (D19-DEC-3C).

When calendar majority T arrives, 0x10 cancellations at h_10 >= T are normatively locked out so
disposer+arbiter can execute 0x0c emancipation onto B_2. If an attacker withholds opened_majority_unix
and later triggers capacity/1 handover on B_1, _check_0x10_at_h evaluates locked_by_maj=False (fail-OPEN!)
and skips majority_opening_missing once is_autonomous=True!
  - Verifier A (with majority opening) rejects 0x10 -> promotes B_2 (id/ward-b2, autonomous);
  - Verifier B (without majority opening) accepts 0x10 -> admits B_1 (id/child-leo, autonomous).

Refs:
  - tools/seallink_verifier.py:5437-5439, 5476-5477, 5691-5713, 6569-6597
  - spec/SPEC-04-origin-and-guardianship.md:193, 208, 214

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
    v = sv.Tier1Verifier(require_jsonschema=True)
    of = rm._base_origin_fixture()
    v.trusted_origin_issuer_pins = of["trusted_origin_issuer_pins"]

    # Base fixture has majority_unix T; set block times so:
    #   h_maj = 749100 has block_time >= T (calendar majority reached -> State 3!)
    #   h_0c  = 749110: 0x0c recovery to id/ward-b2 (deadline = 749110 + delay)
    #   h_10  = 749120: hostile guardian broadcasts 0x10(B_2) at block_time > T (MUST be locked out!)
    #   h_cap = 749300: capacity/1 confirms naming adult_pk on B_1, followed by handover + self-update on B_1
    maj_t = int(of["origin_bundle"]["opened_majority_unix"])
    oid = of["_origin_id"]
    op_p = of["origin_bundle"]["origin"]["payload"]
    rec_seal = op_p["name_recovery"]["recovery_seal"]
    rec_pol = rec_seal["script_policy"]
    rec_spk = sl.compile_script_policy(rec_pol)[0].hex()
    b1_obj = of["origin_bundle"]["name_binding"]
    b1_name = b1_obj["name"]

    # Create clean B_2 for 0x0c emancipation owned by adult_p1 (also named in capacity/1!)
    adult_p1 = {"kind": "key", "pk": rm._kp("poc-h04-adult-b1")["comp"]}
    b2_pol = copy.deepcopy(adult_p1)
    b2_reg = {"txid": rm._h32("poc-h04-b2-reg"), "vout": 0}
    b2_obj = {
        "type": "seallink-name-binding/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "origin_id": oid,
        "seq": 2,
        "binding_mode": "recovery",
        "supersedes_binding_id": sl.object_id(b1_obj),
        "name": "id/ward-b2",
        "registration": b2_reg,
        "owner_policy": b2_pol,
        "next_recovery_vout": 0,
        "next_recovery_policy": rec_pol,
    }
    b2_id = sl.object_id(b2_obj)

    ch = copy.deepcopy(of["chain"])
    # Ensure tip_height and credible_utc_interval are well past maj_t + recovery delay
    delay_d = int(op_p["name_recovery"]["delay_blocks"])
    h_0c = 749110
    h_10 = 749120
    h_cap = h_0c + delay_d + 50
    tip_h = h_cap + 50

    ch["names"]["id/ward-b2"] = sv.make_name_history(
        "id/ward-b2", b2_reg, b2_pol, {"link": {"origin": oid}}, first_height=749050, update_height=h_cap + 2
    )
    ch["names"]["id/ward-b2"]["updates"][-1]["block_time"] = maj_t + 5200
    # Add block timestamps for deadline height (h_0c + delay_d) so last_recovery_promo_time >= maj_t
    ch.setdefault("block_times", {})
    ch["block_times"][str(h_0c + delay_d)] = maj_t + 3000
    ch["block_times"][str(h_0c)] = maj_t + 600
    ch["block_times"][str(h_10)] = maj_t + 1200
    ch["block_times"][str(h_cap)] = maj_t + 5000
    ch["block_times"][str(h_cap + 2)] = maj_t + 5200
    ch["block_times"][str(h_cap + 4)] = maj_t + 5400

    # 0x0c tx at h_0c
    tx_0c = rm._h32("poc-h04-0x0c")
    ch["txs"][rec_seal["txid"]]["outputs"][str(rec_seal["vout"])]["spent_by_txid"] = tx_0c
    ch["txs"][tx_0c] = {
        "confirmed_height": h_0c,
        "block_time": maj_t + 600,
        "inputs": [rm.make_policy_input(rec_seal["txid"], rec_seal["vout"], rec_pol)],
        "opreturn_hex": sl.encode_opreturn(0x0C, b2_id).hex(),
        "outputs": {"0": {"script_pubkey_hex": rec_spk}},
    }

    # Hostile 0x10 cancellation on B_1 at h_10 (strictly AFTER calendar majority T!)
    b1_upds = ch["names"][b1_name]["updates"]
    prev_b1 = b1_upds[-1]
    tx_10 = rm._h32("poc-h04-0x10")
    op10_hex = sl.encode_opreturn(0x10, b2_id).hex()
    b1_upds.append({
        "confirmed_height": h_10,
        "block_time": maj_t + 1200,  # > maj_t => normatively LOCKED OUT!
        "op": "NAME_UPDATE",
        "opreturn_hex": op10_hex,
        "output_script_hex": prev_b1["output_script_hex"],
        "owner_policy": prev_b1["owner_policy"],
        "prev_input": {"sighash_bytes": [0x01], "txid": prev_b1["txid"], "vout": 0, "witness_policy": prev_b1["owner_policy"]},
        "txid": tx_10,
        "vout": 0,
    })
    ch["txs"][tx_10] = {"confirmed_height": h_10, "block_time": maj_t + 1200, "opreturn_hex": op10_hex, "outputs": {}}

    # Later capacity/1 at h_cap + handover on B_1 to adult_p1
    st_seal = op_p["status_seal"]
    st_pol = st_seal["script_policy"]
    cap_env = sl.sign_envelope({
        "type": "seallink-capacity/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "origin_id": oid,
        "issuer": op_p["issuer"],
        "status_prev_outpoint": {"txid": st_seal["txid"], "vout": st_seal["vout"]},
        "next_status_vout": 0,
        "next_status_policy": st_pol,
        "subject_new_owner_policy": adult_p1,
        "basis_sha256": rm._h32("poc-h04-cap-basis"),
        "issued_at": maj_t + 5000,
    }, [of["_keys"]["reg_cred"]["sk"]])
    tx_cap = rm._h32("poc-h04-cap-tx")
    ch["txs"][st_seal["txid"]]["outputs"][str(st_seal["vout"])]["spent_by_txid"] = tx_cap
    ch["txs"][tx_cap] = {
        "confirmed_height": h_cap,
        "block_time": maj_t + 5000,
        "inputs": [rm.make_policy_input(st_seal["txid"], st_seal["vout"], st_pol)],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
        "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(st_pol)[0].hex()}},
    }

    val_b1 = sl.jcs_encode({"link": {"origin": oid}})
    sp_a1 = sl.compile_script_policy(adult_p1)[0]
    tx_ho1, tx_ho2 = rm._h32("poc-h04-ho1"), rm._h32("poc-h04-ho2")
    b1_upds.extend([
        {
            "confirmed_height": h_cap + 2, "block_time": maj_t + 5200, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp_a1, name=b1_name.encode(), value=val_b1).hex(),
            "owner_policy": adult_p1,
            "prev_input": {"sighash_bytes": [0x01], "txid": tx_10, "vout": 0, "witness_policy": prev_b1["owner_policy"]},
            "txid": tx_ho1, "vout": 0,
        },
        {
            "confirmed_height": h_cap + 4, "block_time": maj_t + 5400, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", sp_a1, name=b1_name.encode(), value=val_b1).hex(),
            "owner_policy": adult_p1,
            "prev_input": {"sighash_bytes": [0x01], "txid": tx_ho1, "vout": 0, "witness_policy": adult_p1},
            "txid": tx_ho2, "vout": 0,
        },
    ])

    rm.sync_chain_tip(ch, height=tip_h)
    ch["now"] = maj_t + 20000
    ch["tip_header_time"] = maj_t + 20000
    ch["tip_median_time_past"] = maj_t + 19000
    ch["credible_utc_interval"] = [maj_t + 19900, maj_t + 20100]
    ch_view = sv.ChainView(rm.normalize_chain_fixture(ch))

    # Verifier A (Negative control / honest): receives opened_majority_unix + majority_salt_hex
    ob_a = copy.deepcopy(of["origin_bundle"])
    ob_a["recovery_bindings"] = [b2_obj]
    ob_a["capacity_record"] = cap_env
    st_a, err_a = v.verify_origin_and_status(ob_a, ch_view)
    assert err_a is None and st_a["capacity"] == "autonomous" and st_a["effective_binding"]["name"] == "id/ward-b2", (st_a, err_a)
    print(f"[NEG] Verifier A (with majority opening) rejects locked-out 0x10 -> active={st_a['effective_binding']['name']} ({st_a['capacity']})")

    # Verifier B (Positive control / split-brain): attacker omits opened_majority_unix + majority_salt_hex!
    ob_b = copy.deepcopy(ob_a)
    ob_b.pop("opened_majority_unix", None)
    ob_b.pop("majority_salt_hex", None)
    st_b, err_b = v.verify_origin_and_status(ob_b, ch_view)
    assert err_b is None and st_b["capacity"] == "autonomous" and st_b["effective_binding"]["name"] == b1_name, (st_b, err_b)
    print(f"[POS] Verifier B (omitting majority opening) FAILED OPEN on 0x10 -> SPLIT-BRAIN active={st_b['effective_binding']['name']} ({st_b['capacity']})")

    assert st_a["effective_binding"]["name"] != st_b["effective_binding"]["name"]
    print("PASS: H-04 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
