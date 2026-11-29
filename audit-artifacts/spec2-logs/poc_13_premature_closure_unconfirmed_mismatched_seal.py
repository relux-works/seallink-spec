"""PoC-13 (HIGH): verify_credential and verify_notary_act write permanent CRED_REVOKED_FOR_CAUSE closures to FencedJournal BEFORE checking that the revocable seal creation tx is confirmed and matches ScriptPolicy (violating SPEC-02 §6.1)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _helpers as H
import seallink_ref as sl
import seallink_verifier as sv


def main() -> None:
    chain_d = H.make_chain(tip_height=750000)
    actor = H.register_actor(
        chain_d, "id/rev-actor", "ra-own",
        {"cred": H.kp("ra-cred"), "notary": H.kp("ra-notary")},
    )
    verifier = H.make_verifier()

    # Case 1: Revocable credential whose revocation_seal creation tx is UNCONFIRMED (mempool)
    # and whose output script does NOT even match seal.script_policy!
    # Per SPEC-02 §6.1, unconfirmed or script-mismatched seal MUST return SEAL_UNAVAILABLE with ZERO closure!
    expected_seal_pol = {"kind": "key", "pk": H.kp("cred-seal-key")["comp"]}
    wrong_script_pol = {"kind": "key", "pk": H.kp("attacker-wrong-key")["comp"]}
    seal_tx = H.h32("unconfirmed-mismatched-cred-seal")
    spend_tx = H.h32("mempool-0x0a-spend")
    chain_d["txs"][seal_tx] = {
        "confirmed_height": None,  # UNCONFIRMED!
        "in_mempool": True,
        "inputs": [],
        "outputs": {
            "0": {
                "script_pubkey_hex": H.spk_hex(wrong_script_pol),  # MISMATCHED SCRIPT!
                "spent_by_txid": spend_tx,
            }
        },
    }
    chain_d["txs"][spend_tx] = {
        "confirmed_height": None,
        "in_mempool": True,
        "inputs": [{"prev_txid": seal_tx, "prev_vout": 0}],
        "opreturns": [{"script_pubkey_hex": sl.encode_opreturn(0x0a, H.h32("bogus-cause")).hex(), "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x0a, H.h32("bogus-cause")).hex(), "value_sat": 0}},
    }

    cred = H.make_credential(
        actor, {"key": H.kp("s13")["xonly"], "mode": "key"},
        lifecycle="revocable",
        revocation_seal={"script_policy": expected_seal_pol, "txid": seal_tx, "vout": 0},
    )
    cred_anchor = H.h32("cred13-0x09")
    op09 = sl.encode_opreturn(0x09, sl.content_addr(cred)).hex()
    chain_d["txs"][cred_anchor] = {
        "block_hash": H.add_block(chain_d, 749200),
        "confirmed_height": 749200,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": op09, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op09, "value_sat": 0}},
    }

    j_cred = H.make_journal("poc13-cred")
    r_cred = verifier.verify_credential(cred, cred_anchor, sv.ChainView(chain_d), journal=j_cred)
    cred_id = sl.object_id(cred["payload"])
    print("verify_credential on UNCONFIRMED + SCRIPT-MISMATCHED seal with 0x0a spend:", r_cred)
    assert r_cred.verdict == "REFUSE" and r_cred.refusal_code == "CRED_REVOKED_FOR_CAUSE"
    assert j_cred.lookup_closure({"subject_id": cred_id, "subject_kind": "credential"}) is not None

    # Case 2: Same bug in verify_notary_act with 0x05 spend on an UNCONFIRMED + SCRIPT-MISMATCHED notary_seal!
    n_seal_tx = H.h32("unconfirmed-mismatched-notary-seal")
    n_spend_tx = H.h32("mempool-0x05-spend")
    chain_d["txs"][n_seal_tx] = {
        "confirmed_height": None,  # UNCONFIRMED!
        "in_mempool": True,
        "inputs": [],
        "outputs": {
            "0": {
                "script_pubkey_hex": H.spk_hex(wrong_script_pol),  # MISMATCHED SCRIPT!
                "spent_by_txid": n_spend_tx,
            }
        },
    }
    chain_d["txs"][n_spend_tx] = {
        "confirmed_height": None,
        "in_mempool": True,
        "inputs": [{"prev_txid": n_seal_tx, "prev_vout": 0}],
        "opreturns": [{"script_pubkey_hex": sl.encode_opreturn(0x05, H.h32("bogus-notary-cause")).hex(), "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x05, H.h32("bogus-notary-cause")).hex(), "value_sat": 0}},
    }
    act = H.make_notary_act(
        actor, artifact_digest=H.h32("art13"),
        claims=[{"claim_id": "audit/safe", "verdict": "pass"}],
        lifecycle="revocable",
        notary_seal={"script_policy": expected_seal_pol, "txid": n_seal_tx, "vout": 0},
    )
    act_anchor = H.h32("act13-0x04")
    op04 = sl.encode_opreturn(0x04, sl.content_addr(act)).hex()
    chain_d["txs"][act_anchor] = {
        "block_hash": H.add_block(chain_d, 749200),
        "confirmed_height": 749200,
        "inputs": [],
        "opreturns": [{"script_pubkey_hex": op04, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op04, "value_sat": 0}},
    }
    j_not = H.make_journal("poc13-notary")
    r_not = verifier.verify_notary_act(act, act_anchor, sv.ChainView(chain_d), journal=j_not)
    act_id = sl.object_id(act["payload"])
    print("verify_notary_act on UNCONFIRMED + SCRIPT-MISMATCHED seal with 0x05 spend:", r_not)
    assert r_not.verdict == "REFUSE" and r_not.refusal_code == "CRED_REVOKED_FOR_CAUSE"
    assert j_not.lookup_closure({"subject_id": act_id, "subject_kind": "credential"}) is not None

    print("POC-13 CONFIRMED: Both verify_credential and verify_notary_act permanently closed unconfirmed/script-mismatched seals in FencedJournal!")


if __name__ == "__main__":
    main()
