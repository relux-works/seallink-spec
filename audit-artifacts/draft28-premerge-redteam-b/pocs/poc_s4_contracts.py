#!/usr/bin/env python3
"""Phase-2 Surface S4 Part 1: Contracts (H-S4-01, H-S4-02, H-S4-11, H-S4-12, NB-S4-01, NB-S4-02).

Pure PUBLIC API tests against unmodified $WT with strict Draft 2020-12 jsonschema active.
Zero private _helper() calls, zero monkey-patching.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from lib_s4_common import (
    WT, sl, sv, NET, GEN, DER_SIG_ALL, DER_SIG_NONE,
    H, make_key, make_base_chain, encode_name_spk, make_opret, sign_bip340,
    add_name_history, add_tx, make_w_input,
)


def make_contract(parties: list[dict], *, seal: dict | None = None, moderation: dict | None = None,
                  arbiter_signing_policy: dict | None = None, not_before_height: int = 10,
                  salt_label: str = "csalt") -> dict:
    clause = {"title": "Terms", "text": "Agreed terms."}
    c_commit = sl.clause_commit(H("cl-salt"), clause)
    c = {
        "type": "seallink-contract/1",
        "network": NET,
        "genesis": GEN,
        "profile": "mail/v1",
        "contract_salt": H(salt_label),
        "parties": parties,
        "window": {"not_before_height": not_before_height},
        "clause_commitments": [c_commit],
    }
    if seal is not None:
        c["seal"] = seal
    if moderation is not None:
        c["moderation"] = moderation
    if arbiter_signing_policy is not None:
        c["arbiter_signing_policy"] = arbiter_signing_policy
    return c


def make_assent(contract: dict, party: dict, signer_k: dict, issued_at: int, *,
                party_name: str | None = None, nonce_label: str = "n1") -> dict:
    p = {
        "type": "seallink-assent/1",
        "network": contract["network"],
        "genesis": contract["genesis"],
        "target_type": "seallink-contract/1",
        "target_id": sl.object_id(contract),
        "party_id": party["party_id"],
        "party_role": party["role"],
        "issued_at": issued_at,
        "expires_at": issued_at + 3600,
        "nonce": H(nonce_label),
    }
    if party_name is not None:
        p["party_name"] = party_name
    return sign_bip340(p, signer_k)


def make_verdict(contract: dict, mod_k: dict, tip_h: int, *, grant_id: str | None = None, ordinal: int = 1) -> dict:
    vp = {
        "type": "seallink-verdict/1",
        "network": contract["network"],
        "genesis": contract["genesis"],
        "contract_id": sl.object_id(contract),
        "grant_id": grant_id or H("grant-1"),
        "ordinal": ordinal,
        "rules_sha256": contract["moderation"]["rules_sha256"],
        "violated_rule": "rule-1",
        "request_salted_sha256": H("req-1"),
        "response_salted_sha256": H("resp-1"),
        "tip_height": tip_h,
    }
    return sign_bip340(vp, mod_k)


def make_termination(contract: dict, branch: str, signer_k: dict, *, reason: str = "end") -> dict:
    tp = {
        "type": "seallink-termination/1",
        "network": contract["network"],
        "genesis": contract["genesis"],
        "contract_id": sl.object_id(contract),
        "termination_branch": branch,
        "reason": reason,
        "issued_at": 1795219000,
    }
    return sign_bip340(tp, signer_k)


def test_h_s4_01():
    print("\n=== TEST H-S4-01: h_formation Split-Brain & C-S4-01 ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=6, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)

    k_a_own = make_key("s401-a-own")
    k_a_grant = make_key("s401-a-grant")
    k_a_not_clean = make_key("s401-a-not-clean")
    k_b_own = make_key("s401-b-own")
    k_b_grant = make_key("s401-b-grant")
    k_mod = make_key("s401-mod")
    k_seal_a = make_key("s401-seal-a")
    k_seal_b = make_key("s401-seal-b")
    k_seal_arb = make_key("s401-seal-arb")
    k_fund = make_key("s401-fund")

    # Party A starts clean at h=10 (link.notary = k_a_not_clean), then at h=60 sets link.notary = k_mod!
    reg_a = add_name_history(ch, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_a_not_clean["xpk"]}}},
        {"h": 60, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_mod["xpk"]}}},
    ])
    reg_b = add_name_history(ch, "id/bob", [
        {"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}},
    ])

    a_s, b_s = sorted([k_seal_a["cpk"], k_seal_b["cpk"]])
    seal_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_s, "b": b_s, "arbiter": k_seal_arb["cpk"]}}
    seal_spk, _ = sl.compile_script_policy(seal_pol)
    seal_txid = H("s401-seal-tx")
    add_tx(ch, seal_txid, h=50, inputs=[make_w_input(H("f1"), 0, k_fund)],
           outputs={"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})

    parties = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_a, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_b, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    contract = make_contract(
        parties,
        seal={"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        moderation={"rules_sha256": H("rules"), "moderator_key": k_mod["xpk"], "moderator_kind": "agent"},
        arbiter_signing_policy=k_mod["bip340_pol"],
        not_before_height=10,
    )
    cid = sl.object_id(contract)

    tx_07 = H("s401-0x07-h75")
    add_tx(ch, tx_07, h=75, inputs=[make_w_input(H("f2"), 0, k_a_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid), "value_sat": 0}})

    verdict = make_verdict(contract, k_mod, tip_h=100)
    term_arb = make_termination(contract, "arbiter", k_mod)

    # Part 1 (Evasion): With 0x07 -> REFUSE WIRE_SIGNATURE; omitting 0x07 -> ADMIT!
    r_ctrl_v = v.verify_verdict(verdict, contract, sv.ChainView(ch), contract_anchor_txid=tx_07)
    r_evade_v = v.verify_verdict(verdict, contract, sv.ChainView(ch), contract_anchor_txid=None)
    r_ctrl_t = v.verify_termination(term_arb, contract, sv.ChainView(ch), contract_anchor_txid=tx_07)
    r_evade_t = v.verify_termination(term_arb, contract, sv.ChainView(ch), contract_anchor_txid=None)
    print(f"  Part 1 Verdict   with 0x07={r_ctrl_v.verdict}/{r_ctrl_v.refusal_code}, omitting 0x07={r_evade_v.verdict}/{r_evade_v.refusal_code}")
    print(f"  Part 1 ArbTerm   with 0x07={r_ctrl_t.verdict}/{r_ctrl_t.refusal_code}, omitting 0x07={r_evade_t.verdict}/{r_evade_t.refusal_code}")
    assert r_ctrl_v.verdict == "REFUSE" and r_ctrl_v.refusal_code == "WIRE_SIGNATURE"
    assert r_evade_v.verdict == "ADMIT"
    assert r_ctrl_t.verdict == "REFUSE" and r_ctrl_t.refusal_code == "WIRE_SIGNATURE"
    assert r_evade_t.verdict == "ADMIT"

    # Part 2 (Honest Moderator/Arbiter Griefing via duplicate late 0x07):
    ch2 = make_base_chain(tip_h=200)
    reg_a2 = add_name_history(ch2, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_a_not_clean["xpk"]}}},
        {"h": 150, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_mod["xpk"]}}},
    ])
    reg_b2 = add_name_history(ch2, "id/bob", [
        {"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}},
    ])
    add_tx(ch2, seal_txid, h=50, inputs=[make_w_input(H("f1"), 0, k_fund)],
           outputs={"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    parties2 = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_a2, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_b2, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    contract2 = make_contract(
        parties2,
        seal={"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        moderation={"rules_sha256": H("rules"), "moderator_key": k_mod["xpk"], "moderator_kind": "agent"},
        arbiter_signing_policy=k_mod["bip340_pol"],
        not_before_height=10,
    )
    cid2 = sl.object_id(contract2)
    tx_07_early = H("s401-0x07-early-h100")
    add_tx(ch2, tx_07_early, h=100, inputs=[make_w_input(H("f3"), 0, k_b_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid2), "value_sat": 0}})
    tx_07_late = H("s401-0x07-late-h155")
    add_tx(ch2, tx_07_late, h=155, inputs=[make_w_input(H("f4"), 0, k_a_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid2), "value_sat": 0}})

    verdict2 = make_verdict(contract2, k_mod, tip_h=160)
    r_honest = v.verify_verdict(verdict2, contract2, sv.ChainView(ch2), contract_anchor_txid=tx_07_early)
    r_griefed = v.verify_verdict(verdict2, contract2, sv.ChainView(ch2), contract_anchor_txid=tx_07_late)
    print(f"  Part 2 Griefing  early 0x07={r_honest.verdict}, duplicate late 0x07={r_griefed.verdict}/{r_griefed.refusal_code}")
    assert r_honest.verdict == "ADMIT"
    assert r_griefed.verdict == "REFUSE" and r_griefed.refusal_code == "WIRE_SIGNATURE"

    # Part 3 (Multi-Party Assent Gap): Alice holds link.notary == k_mod at h_assent_A=50, rotates away at h=60; Bob assents at h=70; 0x07 at h=75.
    ch3 = make_base_chain(tip_h=200)
    reg_a3 = add_name_history(ch3, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_mod["xpk"]}}},
        {"h": 60, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_a_not_clean["xpk"]}}},
    ])
    reg_b3 = add_name_history(ch3, "id/bob", [
        {"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}},
    ])
    add_tx(ch3, seal_txid, h=40, inputs=[make_w_input(H("f1"), 0, k_fund)],
           outputs={"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    parties3 = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_a3, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_b3, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    contract3 = make_contract(
        parties3,
        seal={"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        moderation={"rules_sha256": H("rules"), "moderator_key": k_mod["xpk"], "moderator_kind": "agent"},
        not_before_height=10,
    )
    cid3 = sl.object_id(contract3)
    tx_07_3 = H("s401-p3-0x07")
    add_tx(ch3, tx_07_3, h=75, inputs=[make_w_input(H("f5"), 0, k_a_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid3), "value_sat": 0}})
    bt75 = ch3["block_times"]["75"]
    assent_a = make_assent(contract3, parties3[0], k_a_grant, bt75 - 100, party_name="id/alice", nonce_label="na3")
    assent_b = make_assent(contract3, parties3[1], k_b_grant, bt75 - 100, party_name="id/bob", nonce_label="nb3")
    tx_aa = H("s401-p3-aa")
    tx_ab = H("s401-p3-ab")
    add_tx(ch3, tx_aa, h=50, inputs=[make_w_input(H("f6"), 0, k_a_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x01, sl.content_addr(assent_a)), "value_sat": 0}})
    add_tx(ch3, tx_ab, h=70, inputs=[make_w_input(H("f7"), 0, k_b_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x01, sl.content_addr(assent_b)), "value_sat": 0}})
    r_p3 = v.verify_contract_assents(
        contract3, [assent_a, assent_b], None, sv.ChainView(ch3),
        contract_anchor_txid=tx_07_3, assent_anchors={"alice": tx_aa, "bob": tx_ab}
    )
    ch3_ctrl = copy.deepcopy(ch3)
    ch3_ctrl["txs"][tx_ab]["confirmed_height"] = 50
    ch3_ctrl["txs"][tx_ab]["block_hash"] = H("blk-50")
    ch3_ctrl["txs"][tx_ab]["block_time"] = ch3_ctrl["block_times"]["50"]
    r_p3_ctrl = v.verify_contract_assents(
        contract3, [assent_a, assent_b], None, sv.ChainView(ch3_ctrl),
        contract_anchor_txid=tx_07_3, assent_anchors={"alice": tx_aa, "bob": tx_ab}
    )
    print(f"  Part 3 AssentGap hA=50,hB=70={r_p3.verdict}, control hA=50,hB=50={r_p3_ctrl.verdict}/{r_p3_ctrl.refusal_code}")
    assert r_p3.verdict == "ADMIT"
    assert r_p3_ctrl.verdict == "REFUSE" and r_p3_ctrl.refusal_code == "WIRE_SIGNATURE"

    # Part 4 (C-S4-01): Shallow and non-W 0x07 return CHAIN_FRAME_INVALID (contradicting SPEC-05:43)
    tx_07_shallow = H("s401-0x07-shallow")
    add_tx(ch3, tx_07_shallow, h=200, inputs=[make_w_input(H("f8"), 0, k_a_own)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid3), "value_sat": 0}})
    tx_07_nonw = H("s401-0x07-nonw")
    add_tx(ch3, tx_07_nonw, h=75, inputs=[make_w_input(H("f9"), 0, k_a_own, sig=DER_SIG_NONE)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x07, cid3), "value_sat": 0}})
    r_sh = v.verify_assent(assent_a, contract3, None, sv.ChainView(ch3), contract_anchor_txid=tx_07_shallow, assent_anchor_txid=tx_aa)
    r_nw = v.verify_assent(assent_a, contract3, None, sv.ChainView(ch3), contract_anchor_txid=tx_07_nonw, assent_anchor_txid=tx_aa)
    print(f"  Part 4 C-S4-01   shallow 0x07={r_sh.refusal_code}, non-W 0x07={r_nw.refusal_code}")
    assert r_sh.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_nw.refusal_code == "CHAIN_FRAME_INVALID"


def test_h_s4_02():
    print("\n=== TEST H-S4-02: arbiter_or_both Neutrality & not_before_height == 0 ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_a_own = make_key("s402-a-own")
    k_a_grant = make_key("s402-a-grant")
    k_b_own = make_key("s402-b-own")
    k_b_grant = make_key("s402-b-grant")
    k_seal_a = make_key("s402-seal-a")
    k_seal_b = make_key("s402-seal-b")
    k_arb = make_key("s402-arb")
    k_fund = make_key("s402-fund")

    reg_a = add_name_history(ch, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_arb["xpk"]}}},
    ])
    reg_b = add_name_history(ch, "id/bob", [
        {"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}},
    ])
    a_s, b_s = sorted([k_seal_a["cpk"], k_seal_b["cpk"]])
    seal_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_s, "b": b_s, "arbiter": k_arb["cpk"]}}
    seal_spk, seal_ws = sl.compile_script_policy(seal_pol)
    seal_txid = H("s402-seal")
    add_tx(ch, seal_txid, h=50, inputs=[make_w_input(H("s402-f"), 0, k_fund)],
           outputs={"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000}})
    parties = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_a, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_b, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    contract = make_contract(
        parties,
        seal={"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        not_before_height=0,
    )
    ok_w, w_obj = v.verify_wire_bytes(sl.jcs_encode(contract), expected_type="seallink-contract/1")
    print(f"  Wire Step 8 (nb=0, arbiter_or_both, no mod/arb_pol): ok={ok_w}")
    assert ok_w is True

    now = ch["now"]
    aa = make_assent(contract, parties[0], k_a_grant, now - 100, party_name="id/alice", nonce_label="s402-na")
    ab = make_assent(contract, parties[1], k_b_grant, now - 100, party_name="id/bob", nonce_label="s402-nb")
    r_ca = v.verify_contract_assents(contract, [aa, ab], None, sv.ChainView(ch))
    print(f"  verify_contract_assents (biased seal.keys.arbiter): {r_ca.verdict}/{r_ca.refusal_code}")
    assert r_ca.verdict == "REFUSE" and r_ca.refusal_code == "WIRE_SIGNATURE"

    term_bt = make_termination(contract, "both_together", k_a_grant)
    sp_txid = H("s402-0x08")
    ch_sp = copy.deepcopy(ch)
    ch_sp["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = sp_txid
    add_tx(ch_sp, sp_txid, h=80,
           inputs=[{"prev_txid": seal_txid, "prev_vout": 0, "prevout_script_pubkey_hex": seal_spk.hex(),
                    "script_sig_hex": "", "witness": ["", DER_SIG_ALL, DER_SIG_ALL, "01", seal_ws.hex()]}],
           outputs={"0": {"script_pubkey_hex": make_opret(0x08, sl.signing_digest(term_bt["payload"]).hex()), "value_sat": 0}})
    r_tb = v.verify_termination(term_bt, contract, sv.ChainView(ch_sp), spend_txid=sp_txid)
    print(f"  verify_termination(both_together, biased seal.keys.arbiter): {r_tb.verdict}/{r_tb.refusal_code}")
    assert r_tb.verdict == "REFUSE" and r_tb.refusal_code == "WIRE_SIGNATURE"

    k_arb_clean = make_key("s402-arb-clean")
    seal_pol_clean = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a_s, "b": b_s, "arbiter": k_arb_clean["cpk"]}}
    contract_clean = make_contract(
        parties,
        seal={"txid": H("unconfirmed-seal"), "vout": 0, "script_policy": seal_pol_clean},
        not_before_height=0,
    )
    aa_c = make_assent(contract_clean, parties[0], k_a_grant, now - 100, party_name="id/alice", nonce_label="s402-nac")
    ab_c = make_assent(contract_clean, parties[1], k_b_grant, now - 100, party_name="id/bob", nonce_label="s402-nbc")
    r_nb0 = v.verify_contract_assents(contract_clean, [aa_c, ab_c], None, sv.ChainView(ch))
    # Control: with not_before_height=10 and unconfirmed seal, clean arbiter_or_both ADMITS!
    contract_clean_nb10 = make_contract(
        parties,
        seal={"txid": H("unconfirmed-seal"), "vout": 0, "script_policy": seal_pol_clean},
        not_before_height=10,
    )
    aa_c10 = make_assent(contract_clean_nb10, parties[0], k_a_grant, now - 100, party_name="id/alice", nonce_label="s402-nac10")
    ab_c10 = make_assent(contract_clean_nb10, parties[1], k_b_grant, now - 100, party_name="id/bob", nonce_label="s402-nbc10")
    r_nb10 = v.verify_contract_assents(contract_clean_nb10, [aa_c10, ab_c10], None, sv.ChainView(ch))
    print(f"  nb=0 + unconfirmed seal={r_nb0.verdict}/{r_nb0.refusal_code}, control nb=10={r_nb10.verdict}")
    assert r_nb0.verdict == "REFUSE" and r_nb0.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_nb10.verdict == "ADMIT"


def test_h_s4_12():
    print("\n=== TEST H-S4-12: 0x08 Closure Conflict, Non-W Spend, Historical Ward 0x08, & Verdict D28-FORK-1 ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=6, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_a_own = make_key("s412-a-own")
    k_a_grant = make_key("s412-a-grant")
    k_b_own = make_key("s412-b-own")
    k_b_grant = make_key("s412-b-grant")
    k_seal = make_key("s412-seal")
    k_fund = make_key("s412-fund")

    reg_a = add_name_history(ch, "id/alice", [{"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"]}}}])
    reg_b = add_name_history(ch, "id/bob", [{"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}}])
    seal_txid = H("s412-seal-tx")
    add_tx(ch, seal_txid, h=20, inputs=[make_w_input(H("s412-f"), 0, k_fund)],
           outputs={"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 10000}})
    parties = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_a, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_b, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    contract = make_contract(parties, seal={"txid": seal_txid, "vout": 0, "script_policy": k_seal["owner_pol"]}, not_before_height=10)
    term = make_termination(contract, "issuer_only", k_a_grant)
    tdig = sl.signing_digest(term["payload"]).hex()

    # Part 1a (C-S4-04): Mempool 0x08 writes durable contract closure while returning CHAIN_DEPTH_INSUFFICIENT (registry: creates_closure=False)
    ref_reg = json.loads((WT / "registry/refusal-codes.json").read_text())
    cdi_entry = next(x for x in ref_reg["codes"] if x["code"] == "CHAIN_DEPTH_INSUFFICIENT")
    assert cdi_entry["creates_closure"] is False

    ch_mem = copy.deepcopy(ch)
    sp_mem = H("s412-0x08-mem")
    ch_mem["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = sp_mem
    add_tx(ch_mem, sp_mem, h=None, in_mempool=True,
           inputs=[make_w_input(seal_txid, 0, k_seal)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x08, tdig), "value_sat": 0}})
    j_mem = sv.FencedJournal(H("j-s412-mem"), chain_scope=(NET, GEN))
    r_mem = v.verify_termination(term, contract, sv.ChainView(ch_mem), spend_txid=sp_mem, journal=j_mem)
    print(f"  Part 1a Mempool 0x08: {r_mem.verdict}/{r_mem.refusal_code}, closures={len(j_mem.closures)}, registry creates_closure={cdi_entry['creates_closure']}")
    assert r_mem.verdict == "REFUSE" and r_mem.refusal_code == "CHAIN_DEPTH_INSUFFICIENT"
    assert len(j_mem.closures) == 1

    ch_conf = copy.deepcopy(ch)
    ch_conf["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = sp_mem
    add_tx(ch_conf, sp_mem, h=190,
           inputs=[make_w_input(seal_txid, 0, k_seal)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x08, tdig), "value_sat": 0}})
    r_retry = v.verify_termination(term, contract, sv.ChainView(ch_conf), spend_txid=sp_mem, journal=j_mem)
    print(f"  Part 1a Confirmed retry: {r_retry.verdict}")
    assert r_retry.verdict == "ADMIT"

    # Part 1b: Confirmed bad-0x08 / non-W contract.seal spend leaves 0 closures in verify_termination
    ch_bad08 = copy.deepcopy(ch)
    sp_bad08 = H("s412-bad08")
    ch_bad08["txs"][seal_txid]["outputs"]["0"]["spent_by_txid"] = sp_bad08
    add_tx(ch_bad08, sp_bad08, h=190,
           inputs=[make_w_input(seal_txid, 0, k_seal)],
           outputs={"0": {"script_pubkey_hex": make_opret(0x08, H("wrong-digest")), "value_sat": 0}})
    j_bad08 = sv.FencedJournal(H("j-s412-bad08"), chain_scope=(NET, GEN))
    r_bad08 = v.verify_termination(term, contract, sv.ChainView(ch_bad08), spend_txid=sp_bad08, journal=j_bad08)
    print(f"  Part 1b Bad-0x08 confirmed spend: {r_bad08.verdict}/{r_bad08.refusal_code}, closures={len(j_bad08.closures)}")
    assert r_bad08.verdict == "REFUSE" and r_bad08.refusal_code == "CHAIN_FRAME_INVALID" and len(j_bad08.closures) == 0

    # Part 2 (CONFIRMED CLASS I BUG): Historical confirmed WARD 0x08 fails after post-spend_h guardian link.grant rotation!
    ward_cases = json.loads((WT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())["cases"]
    w_case = None
    for c in ward_cases:
        if c.get("runner") == "termination" and c.get("expected_verdict") == "ADMIT":
            inp = c.get("inputs", {})
            if "guardian_approvals" in inp.get("termination", {}):
                w_case = c
                break
    assert w_case is not None, "Need a passing ward termination vector"
    winp = copy.deepcopy(w_case["inputs"])
    w_ch = winp["chain"]
    w_contract = winp["contract"]
    w_ob = winp["origin_bundle"]
    w_ob_map = winp.get("origin_bundles_by_oid")
    w_pins = winp.get("trusted_origin_issuer_pins")
    w_term = winp["termination"]
    w_v = sv.Tier1Verifier(w_ch["network"], w_ch["genesis"], operator_min_depth=1,
                           trusted_origin_issuer_pins=w_pins, enforce_schemas=True, require_jsonschema=True)
    w_tip = w_ch["tip_height"]
    w_seal = w_contract["seal"]
    w_sp_txid = winp.get("spend_txid")
    if w_sp_txid is None:
        w_sp_txid = H("ward-0x08-spend")
        s_pol = w_seal["script_policy"]
        s_spk, s_ws = sl.compile_script_policy(s_pol)
        if s_pol["kind"] == "key":
            s_wit = [DER_SIG_ALL, s_pol["pk"]]
        elif s_pol["kind"] == "branch" and s_pol["template"] == "either_of_2":
            s_wit = ["", DER_SIG_ALL, s_ws.hex()]
        else:
            raise AssertionError(f"Unexpected seal policy: {s_pol}")
        if w_seal["txid"] not in w_ch["txs"]:
            k_wf = make_key("wf-seal-create")
            w_ch["txs"][w_seal["txid"]] = {
                "version": 2,
                "confirmed_height": w_tip,
                "block_hash": w_ch["tip_hash"],
                "block_time": w_ch["tip_median_time_past"],
                "inputs": [make_w_input(H("wf-prev"), 0, k_wf)],
                "outputs": {str(w_seal["vout"]): {"script_pubkey_hex": s_spk.hex(), "value_sat": 10000}},
            }
        w_ch["txs"][w_seal["txid"]]["outputs"][str(w_seal["vout"])]["spent_by_txid"] = w_sp_txid
        w_ch["txs"][w_sp_txid] = {
            "version": 2,
            "confirmed_height": w_tip,
            "block_hash": w_ch["tip_hash"],
            "block_time": w_ch["tip_median_time_past"],
            "inputs": [{
                "prev_txid": w_seal["txid"], "prev_vout": w_seal["vout"],
                "prevout_script_pubkey_hex": s_spk.hex(), "script_sig_hex": "", "witness": s_wit,
            }],
            "outputs": {"0": {"script_pubkey_hex": make_opret(0x08, sl.signing_digest(w_term["payload"]).hex()), "value_sat": 0}},
        }
    r_ward_ctrl = w_v.verify_termination(
        w_term, w_contract, sv.ChainView(w_ch), spend_txid=w_sp_txid,
        origin_bundle=w_ob, origin_bundles_by_oid=w_ob_map
    )
    print(f"  Part 2 Ward 0x08 control (at spend_h={w_tip}): {r_ward_ctrl.verdict}/{r_ward_ctrl.refusal_code}")
    assert r_ward_ctrl.verdict == "ADMIT"

    w_ch_post = copy.deepcopy(w_ch)
    for dh in range(1, 6):
        nh = w_tip + dh
        nbh = H(f"wpost-blk-{nh}")
        w_ch_post["blocks"][nbh] = nh
        if "block_times" in w_ch_post:
            w_ch_post["block_times"][str(nh)] = w_ch_post["tip_median_time_past"] + dh * 600
    new_tip = w_tip + 5
    new_tip_hash = H(f"wpost-blk-{new_tip}")
    new_tip_bt = w_ch_post["tip_median_time_past"] + 5 * 600
    w_ch_post["tip_height"] = new_tip
    w_ch_post["best_header_height"] = new_tip
    w_ch_post["tip_hash"] = new_tip_hash
    w_ch_post["tip_header_time"] = new_tip_bt + 5
    w_ch_post["tip_median_time_past"] = new_tip_bt
    w_ch_post["now"] = new_tip_bt + 20
    w_ch_post["tip_first_sight"] = w_ch_post["now"] - 10
    w_ch_post["clock_watermark"] = w_ch_post["now"] - 20
    w_ch_post["observation_bracket"] = {
        "consistent": True,
        "start": {"height": new_tip, "hash": new_tip_hash},
        "end": {"height": new_tip, "hash": new_tip_hash},
    }
    w_ch_post["comparison_peers"] = [
        {"id": "peer-1", "healthy": True, "height": new_tip, "hash_at_tip": new_tip_hash}
    ]
    ga0 = w_term["guardian_approvals"][0]
    g_name = ga0["guardian_name"]
    g_rec = w_ch_post["names"][g_name]
    last_u = g_rec["updates"][-1]
    k_g_new = make_key("ward-g-rot-new")
    rot_h = w_tip + 3
    rot_txid = H("ward-g-rot-tx")
    rot_val = sl.jcs_encode({"link": {"grant": k_g_new["xpk"]}})
    rot_spk = encode_name_spk("NAME_UPDATE", g_name, rot_val, last_u["owner_policy"])
    rot_bh = H(f"wpost-blk-{rot_h}")
    rot_bt = w_ch_post["tip_median_time_past"] - 2 * 600
    op_g = last_u["owner_policy"]
    g_wit = [DER_SIG_ALL, op_g["pk"]] if op_g["kind"] == "key" else ["", *[DER_SIG_ALL] * op_g["m"], sl.compile_script_policy(op_g)[1].hex()]
    g_rec["updates"].append({
        "op": "NAME_UPDATE", "txid": rot_txid, "vout": 0, "confirmed_height": rot_h,
        "block_hash": rot_bh, "block_time": rot_bt, "output_script_hex": rot_spk,
        "owner_policy": copy.deepcopy(op_g),
        "prev_input": {"txid": last_u["txid"], "vout": last_u["vout"], "sighash_bytes": [1], "witness_policy": copy.deepcopy(op_g)},
    })
    w_ch_post["txs"][rot_txid] = {
        "version": 0x7100, "confirmed_height": rot_h, "block_hash": rot_bh, "block_time": rot_bt,
        "inputs": [{"prev_txid": last_u["txid"], "prev_vout": last_u["vout"],
                    "prevout_script_pubkey_hex": last_u["output_script_hex"], "script_sig_hex": "", "witness": g_wit}],
        "outputs": {"0": {"script_pubkey_hex": rot_spk, "value_sat": 1000000}},
    }
    r_ward_hist = w_v.verify_termination(
        w_term, w_contract, sv.ChainView(w_ch_post), spend_txid=w_sp_txid,
        origin_bundle=w_ob, origin_bundles_by_oid=w_ob_map
    )
    print(f"  Part 2 Ward 0x08 AFTER post-spend_h guardian rotation (rot_h={rot_h} > spend_h={w_tip}): {r_ward_hist.verdict}/{r_ward_hist.refusal_code}")
    assert r_ward_hist.verdict == "REFUSE" and r_ward_hist.refusal_code == "GUARDIAN_INACTIVE"

    # Part 3 (C-S4-02): verify_verdict implements D28-FORK-1 (link.notary & dormant link.notary missing manifest), contradicting SPEC-05:92!
    k_mod = make_key("s412-mod")
    ch_v = make_base_chain(tip_h=200)
    reg_av = add_name_history(ch_v, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": k_mod["xpk"]}}},
    ])
    reg_bv = add_name_history(ch_v, "id/bob", [{"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}}])
    pv = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_av, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_bv, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    cv = make_contract(pv, moderation={"rules_sha256": H("r12"), "moderator_key": k_mod["xpk"], "moderator_kind": "agent"}, not_before_height=10)
    verd = make_verdict(cv, k_mod, tip_h=100)
    r_verd_notary = v.verify_verdict(verd, cv, sv.ChainView(ch_v))
    print(f"  Part 3 verify_verdict (party link.notary == mod_key): {r_verd_notary.verdict}/{r_verd_notary.refusal_code}")
    assert r_verd_notary.verdict == "REFUSE" and r_verd_notary.refusal_code == "WIRE_SIGNATURE"

    k_other = make_key("s412-other")
    dormant_p = hashlib.sha256(sl.jcs_encode(k_other["bip340_pol"])).hexdigest()
    ch_vd = make_base_chain(tip_h=200)
    reg_avd = add_name_history(ch_vd, "id/alice", [
        {"h": 10, "owner_k": k_a_own, "val": {"link": {"grant": k_a_grant["xpk"], "notary": {"p": dormant_p}}}},
    ])
    reg_bvd = add_name_history(ch_vd, "id/bob", [{"h": 10, "owner_k": k_b_own, "val": {"link": {"grant": k_b_grant["xpk"]}}}])
    pvd = [
        {"party_id": "alice", "role": "issuer", "name_pin": {"name": "id/alice", "registration": reg_avd, "owner_policy": k_a_own["owner_pol"]}, "signing_policy": k_a_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": {"name": "id/bob", "registration": reg_bvd, "owner_policy": k_b_own["owner_pol"]}, "signing_policy": k_b_grant["bip340_pol"]},
    ]
    cvd = make_contract(pvd, moderation={"rules_sha256": H("r12d"), "moderator_key": k_mod["xpk"], "moderator_kind": "agent"}, not_before_height=10)
    verdd = make_verdict(cvd, k_mod, tip_h=100)
    r_vd_nom = v.verify_verdict(verdd, cvd, sv.ChainView(ch_vd))
    print(f"  Part 3 verify_verdict (dormant link.notary, missing manifest): {r_vd_nom.verdict}/{r_vd_nom.refusal_code}")
    assert r_vd_nom.verdict == "REFUSE" and r_vd_nom.refusal_code == "WIRE_SIGNATURE"


def test_h_s4_11_and_nb_s4_01_02():
    print("\n=== TEST H-S4-11, NB-S4-01 (cold-rot+0x13), NB-S4-02 (0x13 neutrality bypass) ===")
    v1 = json.loads((WT / "vectors/security-conformance-01-wire-identity-origin.json").read_text())["cases"]
    v2 = json.loads((WT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())["cases"]
    reb_case = None
    for c in v2 + v1:
        inp = c.get("inputs", {})
        ob = inp.get("origin_bundle")
        if isinstance(ob, dict) and ob.get("voluntary_rebind_bindings") and c.get("expected_verdict") == "ADMIT":
            if inp.get("chain") and inp.get("trusted_origin_issuer_pins"):
                ch_t = inp["chain"]
                vt = sv.Tier1Verifier(ch_t["network"], ch_t["genesis"], operator_min_depth=1,
                                      trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"],
                                      enforce_schemas=True, require_jsonschema=True)
                st, err = vt.verify_origin_and_status(ob, sv.ChainView(ch_t))
                if err is None and st and any(ev.get("outcome") == "promoted" for ev in st.get("voluntary_rebind_events", [])):
                    reb_case = c
                    break
    assert reb_case is not None, "Need a promoted 0x13 vector"
    print(f"  Using promoted 0x13 fixture: {reb_case['id']}")
    rinp = copy.deepcopy(reb_case["inputs"])
    ch = rinp["chain"]
    ob = rinp["origin_bundle"]
    pins = rinp["trusted_origin_issuer_pins"]
    v = sv.Tier1Verifier(ch["network"], ch["genesis"], operator_min_depth=1,
                         trusted_origin_issuer_pins=pins, enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(ob, sv.ChainView(ch))
    assert err is None and st["capacity"] == "autonomous"
    b1_obj = ob["name_binding"]
    b2_obj = st["effective_binding"]
    b1_name, b2_name = b1_obj["name"], b2_obj["name"]
    print(f"  Origin {st['origin_id'][:12]}..: B_1={b1_name} -> B_2={b2_name}")

    b1_rec, b2_rec = ch["names"][b1_name], ch["names"][b2_name]
    k_b1_grant = make_key("s411-b1-grant")
    k_b2_grant = make_key("s411-b2-grant")
    k_bob_own = make_key("s411-bob-own")
    k_bob_grant = make_key("s411-bob-grant")
    k_seal = make_key("s411-seal")
    k_fund = make_key("s411-fund")

    ch_w = copy.deepcopy(ch)
    tip_h = ch_w["tip_height"]

    def bh_at(h):
        for k, val in ch_w["blocks"].items():
            if val == h:
                return k
        bh = H(f"s411-blk-{h}")
        ch_w["blocks"][bh] = h
        return bh

    def bt_at(h):
        return ch_w.get("block_times", {}).get(str(h), ch_w["tip_median_time_past"])

    h_early = b1_rec["updates"][0]["confirmed_height"]
    last_b2 = b2_rec["updates"][-1]
    b2_op = last_b2["owner_policy"]
    b2_wit = [DER_SIG_ALL, b2_op["pk"]] if b2_op["kind"] == "key" else ["", *[DER_SIG_ALL] * b2_op["m"], sl.compile_script_policy(b2_op)[1].hex()]
    b2_upd_tx = H("s411-b2-upd")
    b2_val_bytes = sl.jcs_encode({"link": {"grant": k_b2_grant["xpk"], "origin": st["origin_id"]}})
    b2_spk = encode_name_spk("NAME_UPDATE", b2_name, b2_val_bytes, b2_op)
    ch_w["names"][b2_name]["updates"].append({
        "op": "NAME_UPDATE", "txid": b2_upd_tx, "vout": 0, "confirmed_height": tip_h,
        "block_hash": ch_w["tip_hash"], "block_time": ch_w["tip_median_time_past"],
        "output_script_hex": b2_spk, "owner_policy": copy.deepcopy(b2_op),
        "prev_input": {"txid": last_b2["txid"], "vout": last_b2["vout"], "sighash_bytes": [1], "witness_policy": copy.deepcopy(b2_op)},
    })
    ch_w["txs"][b2_upd_tx] = {
        "version": 0x7100, "confirmed_height": tip_h, "block_hash": ch_w["tip_hash"],
        "block_time": ch_w["tip_median_time_past"],
        "inputs": [{"prev_txid": last_b2["txid"], "prev_vout": last_b2["vout"],
                    "prevout_script_pubkey_hex": last_b2["output_script_hex"], "script_sig_hex": "", "witness": b2_wit}],
        "outputs": {"0": {"script_pubkey_hex": b2_spk, "value_sat": 1000000}},
    }

    bob_tx = H("s411-bob-fu")
    bob_spk = encode_name_spk("NAME_FIRSTUPDATE", "id/bob-s411", sl.jcs_encode({"link": {"grant": k_bob_grant["xpk"]}}),
                              k_bob_own["owner_pol"], rand_hex=H("r-bob")[:40])
    ch_w["names"]["id/bob-s411"] = {
        "registration": {"txid": bob_tx, "vout": 0},
        "updates": [{
            "op": "NAME_FIRSTUPDATE", "txid": bob_tx, "vout": 0, "confirmed_height": h_early,
            "block_hash": bh_at(h_early), "block_time": bt_at(h_early),
            "output_script_hex": bob_spk, "owner_policy": k_bob_own["owner_pol"], "firstupdate_self_funded": True,
        }],
    }
    ch_w["txs"][bob_tx] = {
        "version": 0x7100, "confirmed_height": h_early, "block_hash": bh_at(h_early),
        "block_time": bt_at(h_early),
        "inputs": [make_w_input(H("bob-nn"), 0, k_bob_own)],
        "outputs": {"0": {"script_pubkey_hex": bob_spk, "value_sat": 1000000}},
    }
    seal_tx = H("s411-seal-tx")
    ch_w["txs"][seal_tx] = {
        "version": 2, "confirmed_height": h_early, "block_hash": bh_at(h_early),
        "block_time": bt_at(h_early),
        "inputs": [make_w_input(H("s411-f"), 0, k_fund)],
        "outputs": {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 10000}},
    }

    b1_pin = {"name": b1_name, "registration": b1_obj["registration"], "owner_policy": b1_obj["owner_policy"]}
    bob_pin = {"name": "id/bob-s411", "registration": {"txid": bob_tx, "vout": 0}, "owner_policy": k_bob_own["owner_pol"]}
    parties_11 = [
        {"party_id": "alice", "role": "issuer", "name_pin": b1_pin, "signing_policy": k_b1_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": bob_pin, "signing_policy": k_bob_grant["bip340_pol"]},
    ]
    c11 = {
        "type": "seallink-contract/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "profile": "mail/v1", "contract_salt": H("c11-salt"), "parties": parties_11,
        "window": {"not_before_height": h_early},
        "clause_commitments": [sl.clause_commit(H("c11-cs"), {"text": "ok"})],
        "seal": {"txid": seal_tx, "vout": 0, "script_policy": k_seal["owner_pol"]},
    }
    term_b2 = sign_bip340({
        "type": "seallink-termination/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "contract_id": sl.object_id(c11), "termination_branch": "issuer_only",
        "reason": "end", "issued_at": ch_w["tip_median_time_past"],
    }, k_b2_grant)
    r_b2_term = v.verify_termination(term_b2, c11, sv.ChainView(ch_w), origin_bundle=ob)
    print(f"  H-S4-11 Part 1 (0x13-rebound B_2 signs termination for B_1 contract): {r_b2_term.verdict}/{r_b2_term.refusal_code}")
    assert r_b2_term.verdict == "ADMIT"

    # H-S4-11 Part 2: Post-0x13 superseded B_1 impersonation
    ch_imp = copy.deepcopy(ch_w)
    last_b1 = ch_imp["names"][b1_name]["updates"][-1]
    b1_op = last_b1["owner_policy"]
    b1_wit = [DER_SIG_ALL, b1_op["pk"]] if b1_op["kind"] == "key" else ["", *[DER_SIG_ALL] * b1_op["m"], sl.compile_script_policy(b1_op)[1].hex()]
    b1_imp_tx = H("s411-b1-imp")
    b1_imp_val = sl.jcs_encode({"link": {"grant": k_b1_grant["xpk"]}})
    b1_imp_spk = encode_name_spk("NAME_UPDATE", b1_name, b1_imp_val, b1_op)
    ch_imp["names"][b1_name]["updates"].append({
        "op": "NAME_UPDATE", "txid": b1_imp_tx, "vout": 0, "confirmed_height": tip_h,
        "block_hash": ch_imp["tip_hash"], "block_time": ch_imp["tip_median_time_past"],
        "output_script_hex": b1_imp_spk, "owner_policy": copy.deepcopy(b1_op),
        "prev_input": {"txid": last_b1["txid"], "vout": last_b1["vout"], "sighash_bytes": [1], "witness_policy": copy.deepcopy(b1_op)},
    })
    ch_imp["txs"][b1_imp_tx] = {
        "version": 0x7100, "confirmed_height": tip_h, "block_hash": ch_imp["tip_hash"],
        "block_time": ch_imp["tip_median_time_past"],
        "inputs": [{"prev_txid": last_b1["txid"], "prev_vout": last_b1["vout"],
                    "prevout_script_pubkey_hex": last_b1["output_script_hex"], "script_sig_hex": "", "witness": b1_wit}],
        "outputs": {"0": {"script_pubkey_hex": b1_imp_spk, "value_sat": 1000000}},
    }
    assent_b1_imp = sign_bip340({
        "type": "seallink-assent/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "target_type": "seallink-contract/1", "target_id": sl.object_id(c11),
        "party_id": "alice", "party_role": "issuer", "party_name": b1_name,
        "issued_at": ch_w["now"] - 100, "expires_at": ch_w["now"] + 3600, "nonce": H("imp-n"),
    }, k_b1_grant)
    r_imp_no_ob = v.verify_assent(assent_b1_imp, c11, None, sv.ChainView(ch_imp))
    r_imp_with_ob = v.verify_assent(assent_b1_imp, c11, ob, sv.ChainView(ch_imp))
    print(f"  H-S4-11 Part 2 (post-0x13 B_1 impersonation): no_ob={r_imp_no_ob.refusal_code}, with_ob={r_imp_with_ob.refusal_code}")
    assert r_imp_no_ob.verdict == "REFUSE" and r_imp_no_ob.refusal_code == "ORIGIN_STATUS_INCOMPLETE"
    assert r_imp_with_ob.verdict == "REFUSE" and r_imp_with_ob.refusal_code == "ORIGIN_BINDING_INVALID"

    # NB-S4-01: Cold-rotated B_1 owner_policy (P_1 -> P_1b) before 0x13 breaks _active_contract_party!
    k_b1_rot_own = make_key("nb-s401-b1-rot-own")
    b1_pin_rot = {"name": b1_name, "registration": b1_obj["registration"], "owner_policy": k_b1_rot_own["owner_pol"]}
    parties_nb1 = [
        {"party_id": "alice", "role": "issuer", "name_pin": b1_pin_rot, "signing_policy": k_b1_grant["bip340_pol"]},
        {"party_id": "bob", "role": "recipient", "name_pin": bob_pin, "signing_policy": k_bob_grant["bip340_pol"]},
    ]
    c_nb1 = {**c11, "parties": parties_nb1, "contract_salt": H("c-nb1")}
    term_nb1 = sign_bip340({
        "type": "seallink-termination/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "contract_id": sl.object_id(c_nb1), "termination_branch": "issuer_only",
        "reason": "end", "issued_at": ch_w["tip_median_time_past"],
    }, k_b2_grant)
    r_nb1 = v.verify_termination(term_nb1, c_nb1, sv.ChainView(ch_w), origin_bundle=ob)
    print(f"  NB-S4-01 (cold-rotated B_1 pin + 0x13 -> B_2 termination): {r_nb1.verdict}/{r_nb1.refusal_code} (control unrotated={r_b2_term.verdict})")
    assert r_nb1.verdict == "REFUSE" and r_nb1.refusal_code == "WIRE_SIGNATURE"

    # NB-S4-02: _neutral_at_height 0x13 rebind neutrality bypass!
    k_mod_nb2 = make_key("nb-s402-mod")
    ch_nb2 = copy.deepcopy(ch_w)
    last_b1_2 = ch_nb2["names"][b1_name]["updates"][-1]
    b1_op2 = last_b1_2["owner_policy"]
    b1_wit2 = [DER_SIG_ALL, b1_op2["pk"]] if b1_op2["kind"] == "key" else ["", *[DER_SIG_ALL] * b1_op2["m"], sl.compile_script_policy(b1_op2)[1].hex()]
    b1_not_tx = H("nb-s402-b1-not")
    b1_not_spk = encode_name_spk("NAME_UPDATE", b1_name, sl.jcs_encode({"link": {"notary": k_mod_nb2["xpk"]}}), b1_op2)
    ch_nb2["names"][b1_name]["updates"].append({
        "op": "NAME_UPDATE", "txid": b1_not_tx, "vout": 0, "confirmed_height": tip_h,
        "block_hash": ch_nb2["tip_hash"], "block_time": ch_nb2["tip_median_time_past"],
        "output_script_hex": b1_not_spk, "owner_policy": copy.deepcopy(b1_op2),
        "prev_input": {"txid": last_b1_2["txid"], "vout": last_b1_2["vout"], "sighash_bytes": [1], "witness_policy": copy.deepcopy(b1_op2)},
    })
    ch_nb2["txs"][b1_not_tx] = {
        "version": 0x7100, "confirmed_height": tip_h, "block_hash": ch_nb2["tip_hash"],
        "block_time": ch_nb2["tip_median_time_past"],
        "inputs": [{"prev_txid": last_b1_2["txid"], "prev_vout": last_b1_2["vout"],
                    "prevout_script_pubkey_hex": last_b1_2["output_script_hex"], "script_sig_hex": "", "witness": b1_wit2}],
        "outputs": {"0": {"script_pubkey_hex": b1_not_spk, "value_sat": 1000000}},
    }
    c_nb2 = {
        "type": "seallink-contract/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "profile": "mail/v1", "contract_salt": H("c-nb2"), "parties": parties_11,
        "window": {"not_before_height": tip_h},
        "clause_commitments": [sl.clause_commit(H("c-nb2-cs"), {"text": "ok"})],
        "moderation": {"rules_sha256": H("r-nb2"), "moderator_key": k_mod_nb2["xpk"], "moderator_kind": "agent"},
    }
    verd_nb2 = sign_bip340({
        "type": "seallink-verdict/1", "network": ch_w["network"], "genesis": ch_w["genesis"],
        "contract_id": sl.object_id(c_nb2), "grant_id": H("g-nb2"), "ordinal": 1,
        "rules_sha256": H("r-nb2"), "violated_rule": "r1",
        "request_salted_sha256": H("req"), "response_salted_sha256": H("resp"),
        "tip_height": tip_h,
    }, k_mod_nb2)
    r_nb2_ctrl = v.verify_verdict(verd_nb2, c_nb2, sv.ChainView(ch_nb2), origin_bundle=None)
    r_nb2_bypass = v.verify_verdict(verd_nb2, c_nb2, sv.ChainView(ch_nb2), origin_bundle=ob)
    print(f"  NB-S4-02 (0x13 neutrality bypass): without ob={r_nb2_ctrl.verdict}/{r_nb2_ctrl.refusal_code}, WITH ob={r_nb2_bypass.verdict}/{r_nb2_bypass.refusal_code}")
    assert r_nb2_ctrl.verdict == "REFUSE" and r_nb2_ctrl.refusal_code == "WIRE_SIGNATURE"
    assert r_nb2_bypass.verdict == "ADMIT"


if __name__ == "__main__":
    test_h_s4_01()
    test_h_s4_02()
    test_h_s4_12()
    test_h_s4_11_and_nb_s4_01_02()
    print("\nALL PART 1 CONTRACT TESTS PASSED!")
