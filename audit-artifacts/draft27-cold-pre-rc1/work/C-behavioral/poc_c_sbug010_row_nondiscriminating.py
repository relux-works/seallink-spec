"""C-SBUG010-ROW: the only SBUG-010 row does not exercise the cap-before-b2_reg ordering it claims to pin.

Row d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit (S1, origin_status, ADMIT_AUTONOMOUS): after 16 cancelled
0x13+0x10 cycles, the 17th 0x13 references a b2_reg absent from names[]/txs[] -- but its tx13 has ONLY the B_1 name
input, i.e. ZERO T_offer consent inputs, so SPEC-04:245 check (iv) already makes it inert (and the reference pre-scan
skips it for lack of any non-B_1 input) regardless of the (i) >= 16 cap (SPEC-04:242).

Variants (fresh interpreters):
  reference          : row as published
  cap_disabled       : both `rebind_attempts_on_active < 16` gates forced True (cap removed entirely)
  cap_after_b2reg    : (same as cap_disabled for this row - the 17th never reaches b2_reg)
CONFIRMED iff the row still ADMITs with the cap removed (row cannot detect a missing/misordered cap).
Also builds a discriminating variant: 17th 0x13 WITH a qualifying T_offer consent input on a fresh target name
id/alice-v3 whose history is truncated (history_truncated=true): reference stays ADMIT_AUTONOMOUS (cap first, (i)),
a cap-less / cap-after-b2_reg implementation fails closed ORIGIN_STATUS_INCOMPLETE per (iv)/(vi) -- i.e. what a
pinning row needs.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

CAP_OFF = [
    ("""                and pending_reb is None
                and rebind_attempts_on_active < 16
            ):""", """                and pending_reb is None
                and True
            ):"""),
    ("""                    and not awaiting_activation
                    and rebind_attempts_on_active < 16
                    and not _has_in_range(cur_fwd_hs, 0, H)""", """                    and not awaiting_activation
                    and True
                    and not _has_in_range(cur_fwd_hs, 0, H)"""),
]
RID = "d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit"


def discriminating(case: dict) -> dict:
    """17th 0x13 consented by a real T_offer on a NEW target name id/alice-v3 whose history is truncated."""
    import build_refusal_matrix as rm
    import seallink_ref as sl
    import seallink_verifier as sv

    c = copy.deepcopy(case)
    ch = c["inputs"]["chain"]
    b1u = ch["names"]["id/alice-v1"]["updates"]
    u17 = b1u[-1]
    t13 = ch["txs"][u17["txid"]]
    h13 = int(u17["confirmed_height"])
    b2_pol = ch["names"]["id/alice-v2"]["updates"][0]["owner_policy"]
    spk_pol = sl.compile_script_policy(b2_pol)[0]
    reg3 = {"txid": sl.sha256(b"c-sbug010-v3-reg").hex(), "vout": 0}
    upd3 = sl.sha256(b"c-sbug010-v3-upd1").hex()
    nh = sv.make_name_history("id/alice-v3", reg3, b2_pol, {}, first_height=749405, update_height=749406, update_txid=upd3, firstupdate_self_funded=True)
    ch["names"]["id/alice-v3"] = nh
    fund = sl.sha256(b"c-sbug010-v3-fund").hex()
    ch["txs"][reg3["txid"]] = {
        "confirmed_height": 749405,
        "inputs": [rm.make_policy_input(fund, 0, b2_pol)],
        "outputs": {"0": {"script_pubkey_hex": nh["updates"][0]["output_script_hex"], "spent_by_txid": upd3, "value_sat": 1000000}},
    }
    ch["txs"][upd3] = {
        "confirmed_height": 749406,
        "inputs": [{**rm.make_policy_input(reg3["txid"], 0, b2_pol), "prevout_script_pubkey_hex": nh["updates"][0]["output_script_hex"]}],
        "outputs": {"0": {"script_pubkey_hex": nh["updates"][1]["output_script_hex"], "value_sat": 1000000}},
    }
    toff = sl.sha256(b"c-sbug010-v3-toff").hex()
    h_off = h13 - 1
    s_off = sl.encode_name_output("NAME_UPDATE", spk_pol, name=b"id/alice-v3", value=b"{}").hex()
    nh["updates"].append({
        "confirmed_height": h_off, "op": "NAME_UPDATE", "output_script_hex": s_off, "owner_policy": b2_pol,
        "prev_input": {"sighash_bytes": [1], "txid": upd3, "vout": 0, "witness_policy": b2_pol}, "txid": toff, "vout": 0,
    })
    ch["txs"][upd3]["outputs"]["0"]["spent_by_txid"] = toff
    ch["txs"][toff] = {
        "confirmed_height": h_off,
        "version": 0x7100,
        "inputs": [{**rm.make_policy_input(upd3, 0, b2_pol), "prevout_script_pubkey_hex": nh["updates"][1]["output_script_hex"]}],
        "outputs": {"0": {"script_pubkey_hex": s_off, "value_sat": 1000000}, "1": {"script_pubkey_hex": spk_pol.hex(), "spent_by_txid": u17["txid"], "value_sat": 10000}},
    }
    op13 = sl.encode_opreturn(0x13, sl.sha256(b"c-sbug010-b3id").hex(), b2_reg_txid_hex=reg3["txid"], b2_reg_vout=0, delay_blocks=144).hex()
    u17["opreturn_hex"] = op13
    t13["outputs"]["0"]["script_pubkey_hex"] = op13
    t13["inputs"].append(rm.make_policy_input(toff, 1, b2_pol))
    nh["history_truncated"] = True
    rm.normalize_chain_fixture(ch)
    return c


if __name__ == "__main__":
    if "--variant" in sys.argv:
        var = sys.argv[sys.argv.index("--variant") + 1]
        if var == "cap_disabled":
            C.install_mutant(CAP_OFF)
        row = C.load_case(RID, 1)
        out = {"row": list(C.run(row)), "discriminating": list(C.run(discriminating(row)))}
        print("VARIANT_JSON " + json.dumps(out))
        sys.exit(0)
    res = C.run_variants(os.path.abspath(__file__), ["reference", "cap_disabled"])
    for k, v in res.items():
        print(f"{k:13s} {v}")
    ref, off = res["reference"], res["cap_disabled"]
    ok = ref["row"] == ["ADMIT_AUTONOMOUS", None] and off["row"] == ["ADMIT_AUTONOMOUS", None]
    print("published row distinguishes cap removal:", ref["row"] != off["row"])
    print("discriminating variant distinguishes cap removal:", ref["discriminating"] != off["discriminating"])
    C.result(ok)
