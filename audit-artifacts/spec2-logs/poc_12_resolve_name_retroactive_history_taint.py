"""PoC-12 (HIGH): resolve_name hist_origins scan validates JCS on ALL updates BEFORE checking authorship or at_height — non-SIGHASH_ALL updates, registrar FIRSTUPDATEs, post-transfer non-JCS DNS values, or future 0x15 v2 values retroactively destroy historical eternal & log_tracked credentials/notary acts/releases!"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    verifier = H.make_verifier()

    # Scenario A: Subject earns an eternal diploma at h_anchor = 749200.
    # Later at h = 749300, subject transfers their name to a buyer (or writes a non-JCS Namecoin DNS value
    # like '{"ip": "1.2.3.4"}' with whitespace, OR upgrades with a future 0x15 forward-only frame + v2 >520B value).
    # SPEC-05 §4.1 & SPEC-02 §5.2 guarantee eternal diplomas at h_anchor < 749300 survive both transfer & future frames!
    chain_d = H.make_chain(tip_height=750000)
    issuer = H.register_actor(chain_d, "id/univ", "univ-own", {"cred": H.kp("univ-cred")})
    buyer_pol = {"kind": "key", "pk": H.kp("buyer-own")["comp"]}
    subj = H.register_actor(
        chain_d,
        "id/alice-grad",
        "alice-own",
        {"grant": H.kp("alice-grant")},
        first_height=749000,
        update_height=749010,
        extra_updates=[{
            "txid": H.h32("alice-transfer-dns"),
            "confirmed_height": 749300,
            "owner_policy": buyer_pol,
            # Ordinary valid Namecoin DNS JSON with whitespace (non-JCS!) written AFTER transfer
            "value": '{"ip": "1.2.3.4"}',
            "sighash_bytes": [0x01],
        }],
    )

    cred = H.make_credential(
        issuer,
        {"mode": "name", "name_pin": subj["name_pin"]},
        lifecycle="eternal",
    )
    anchor_tx = H.h32("diploma-0x09")
    opret = sl.encode_opreturn(0x09, sl.content_addr(cred)).hex()
    chain_d["txs"][anchor_tx] = {
        "block_hash": H.add_block(chain_d, 749200),
        "confirmed_height": 749200,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": opret, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": opret, "value_sat": 0}},
    }

    res_a = verifier.verify_credential(cred, anchor_tx, sv.ChainView(chain_d), journal=H.make_journal("p12-a"))
    print("Scenario A (eternal diploma at h=749200 after post-transfer non-JCS DNS at h=749300):", res_a)
    assert res_a.verdict == "REFUSE" and res_a.refusal_code == "NAME_VALUE_INVALID"

    # Scenario B: Issuer's log_tracked credential anchored at h=749200, followed by a NON-SIGHASH_ALL update
    # at h=749300 carrying non-JCS value (or a future 0x15 forward-only frame + v2 >520B value at h=749300).
    # SPEC-02 §3.3 / §5.2 say non-SIGHASH_ALL updates are inert and clean SIGHASH_ALL self-updates restore writer_verified,
    # and future 0x15 updates strictly NEVER retroactively invalidate h_anchor < h_frame!
    chain_d2 = H.make_chain(tip_height=750000)
    iss_k = H.kp("iss2-cred")
    iss2 = H.register_actor(
        chain_d2,
        "id/iss2",
        "iss2-own",
        {"cred": iss_k},
        first_height=749000,
        update_height=749010,
        extra_updates=[
            {
                "txid": H.h32("iss2-non-sighash-all"),
                "confirmed_height": 749250,
                "value": "not-json-non-sighash-all",
                "sighash_bytes": [0x81],  # SIGHASH_ALL|ANYONECANPAY (non-owner-authored!)
            },
            {
                "txid": H.h32("iss2-clean-recovery"),
                "confirmed_height": 749260,
                "value": {"link": {"cred": iss_k["xonly"]}},
                "sighash_bytes": [0x01],  # Clean SIGHASH_ALL self-update!
            },
        ],
    )
    cred2 = H.make_credential(iss2, {"key": H.kp("s2")["xonly"], "mode": "key"}, lifecycle="eternal")
    tx2 = H.h32("cred2-0x09")
    op2 = sl.encode_opreturn(0x09, sl.content_addr(cred2)).hex()
    chain_d2["txs"][tx2] = {
        "block_hash": H.add_block(chain_d2, 749200),
        "confirmed_height": 749200,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": op2, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op2, "value_sat": 0}},
    }
    res_b_hist = verifier.verify_credential(cred2, tx2, sv.ChainView(chain_d2), journal=H.make_journal("p12-b1"))
    print("Scenario B1 (historical eternal cred at h=749200 tainted by later non-SIGHASH_ALL update at h=749250):", res_b_hist)
    assert res_b_hist.verdict == "REFUSE" and res_b_hist.refusal_code == "NAME_VALUE_INVALID"

    # Even LIVE resolution after the clean SIGHASH_ALL recovery update at h=749260 is permanently bricked!
    _, res_b_live_err = verifier.resolve_name("id/iss2", sv.ChainView(chain_d2), expected_owner_policy=iss2["owner_policy"], expected_registration=iss2["registration"])
    print("Scenario B2 (live resolve_name after clean SIGHASH_ALL self-update at h=749260):", res_b_live_err)
    assert res_b_live_err == "NAME_VALUE_INVALID"

    # Scenario C: Registrar-funded OP_NAME_FIRSTUPDATE (firstupdate_self_funded=False) with non-JCS placeholder
    # followed by clean owner-authored SIGHASH_ALL OP_NAME_UPDATE -> permanently bricked!
    chain_d3 = H.make_chain(tip_height=750000)
    iss3_k = H.kp("iss3-cred")
    iss3 = H.register_actor(
        chain_d3,
        "id/iss3",
        "iss3-own",
        {"cred": iss3_k},
        first_height=749000,
        update_height=749010,
        firstupdate_self_funded=False,
        initial_value_override='{"registrar": "placeholder"}',  # Non-JCS (has space) written by registrar!
        extra_updates=[{
            "txid": H.h32("iss3-owner-clean"),
            "confirmed_height": 749020,
            "value": {"link": {"cred": iss3_k["xonly"]}},
            "sighash_bytes": [0x01],
        }],
    )
    # Fix updates[1] (created by make_name_history with same initial_value_override) to be clean JCS
    clean_spk, _ = sl.compile_script_policy(iss3["owner_policy"])
    clean_val = sl.jcs_encode({"link": {"cred": iss3_k["xonly"]}})
    iss3["lineage"]["updates"][1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", clean_spk, name=b"id/iss3", value=clean_val).hex()
    _, res_c_err = verifier.resolve_name("id/iss3", sv.ChainView(chain_d3), expected_owner_policy=iss3["owner_policy"], expected_registration=iss3["registration"])
    print("Scenario C (registrar non-JCS FIRSTUPDATE followed by clean owner SIGHASH_ALL UPDATE):", res_c_err)
    assert res_c_err == "NAME_VALUE_INVALID"

    print("POC-12 CONFIRMED: resolve_name retroactively breaks eternal/log_tracked history and bricks names on non-JCS future/non-SIGHASH_ALL/registrar updates!")


if __name__ == "__main__":
    main()
