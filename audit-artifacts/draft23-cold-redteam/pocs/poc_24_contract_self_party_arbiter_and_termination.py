#!/usr/bin/env python3
"""PoC for F-24: Contract Self-Party, Ward Guardian Arbiter, Party-as-Moderator,
and verify_termination Rotation/0x0b Bugs (H4-06(1, 2, 3) + NEW-S4-03 / H4-09(3) Class I HIGH).

Demonstrates:
  1. H4-06(1) [Class I HIGH] (SPEC-05 §2; seallink_verifier.py:14982-14991,16025-16034):
     1-key self-contract bypass. Because _party_identity_key keys named parties
     as ("name", name, reg) and key-only parties as ("policy", policy_sha256),
     a contract with named id/alice (K_A) + key-only (K_A) passes BOTH
     verify_contract_assents AND full admit_and_reserve(agent/session) using a
     single key. Negative control: both parties key-only with K_A returns
     REFUSE CONTRACT_TERMS_MISMATCH on both entrypoints.
  2. H4-06(2) [Class I HIGH] (SPEC-05:73; seallink_verifier.py:14230-14249):
     Ward guardian key accepted directly as arbiter_signing_policy in
     verify_termination (returns ADMIT without checking origin_bundle guardian
     keys). Negative control: non-ward party's signing_policy key in
     arbiter_signing_policy returns REFUSE WIRE_SIGNATURE.
  3. H4-06(3) [Class I MEDIUM / Class II LOW] (seallink_verifier.py:13999-14045
     vs L14247; SPEC-05:85): Party key accepted as moderation.moderator_key in
     verify_verdict (ADMIT), contrasting with verify_termination refusing
     party-as-arbiter (WIRE_SIGNATURE). Negative control: tampered rules_sha256
     is defended (REFUSE CONTRACT_TERMS_MISMATCH).
  4. NEW-S4-03 / H4-09(3) [Class I HIGH] (seallink_verifier.py:14251-14273):
     verify_termination discards rerr_t from resolve_role_policy -> after
     routine link.grant rotation K_old -> K_new, termination signed by RETIRED
     K_old returns ADMIT while LIVE rotated K_new returns REFUSE WIRE_SIGNATURE.
     Further, combining with H4-06(1) key-only shadowing (key-only party listed
     before named party sharing K_old) bypasses active 0x0b(role="grant", K_old)
     -> ADMIT vs direct named party negative control REFUSE CRED_ISSUER_CLOSED.
"""

from pathlib import Path
import copy
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "pk33": pk33,
        "pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def make_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 1000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 1000, tip_h + 1)}
    fk = kp("f24-funder")
    ftx = h32("f24-fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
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
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 900),
                "block_time": btimes[str(tip_h - 900)],
                "confirmed_height": tip_h - 900,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, prev_txid: str = None, prev_vout: int = 0, key: dict = None, sighash: int = 0x01) -> dict:
    ptx = prev_txid or ch["_ftx"]
    ki = key or ch["_fk"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list = None, opreturn_hex: str = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def clean(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_k: dict,
    val_obj: dict,
    first_h: int = 749100,
    upd_h: int = 749200,
    extra: list = None,
) -> dict:
    rec = sv.make_name_history(
        name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    GEN = v.pinned_genesis

    # ==================== PART 1: H4-06(1) 1-Key Self-Contract Bypass ====================
    f = rm._contract_fx()
    alice_sk = f["_keys"]["alice_gr"]["sk"]
    alice_x = f["_keys"]["alice_gr"]["xonly"]
    c_self_fx = copy.deepcopy(f["bundle"]["contract"])
    c_self_fx["parties"] = [
        {
            "party_id": "client-1",
            "role": "client",
            "name_pin": {"name": "id/alice", "registration": f["_alice_reg"], "owner_policy": f["_alice_owner_pol"]},
            "signing_policy": {"m": 1, "pks": [alice_x]},
        },
        {
            "party_id": "worker-1",
            "role": "worker",
            "signing_policy": {"m": 1, "pks": [alice_x]},
        },
    ]
    cid = sl.object_id(c_self_fx)
    a1 = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GEN,
            "issued_at": 1795219000,
            "network": "main",
            "nonce": h32("f24-sc-a1"),
            "party_id": "client-1",
            "party_role": "client",
            "target_id": cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [alice_sk],
    )
    a2 = sl.sign_envelope(
        {
            "expires_at": 1795400000,
            "genesis": GEN,
            "issued_at": 1795219000,
            "network": "main",
            "nonce": h32("f24-sc-a2"),
            "party_id": "worker-1",
            "party_role": "worker",
            "target_id": cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [alice_sk],
    )
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["contract_id"] = cid
    gp["recipient"] = {"mode": "key", "key": alice_x}
    rm._reanchor_grant(f, gp)
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": sl.object_id(gp), "issuance_txid": rm._h32("alice-iss-tx")}]
    f["invocation"] = sl.sign_envelope(inv_p, [alice_sk])
    f["bundle"]["contract"] = c_self_fx
    f["bundle"]["contract_assents"] = [a1, a2]
    a1_tx, a2_tx = h32("f24-sc-a1-tx"), h32("f24-sc-a2-tx")
    f["bundle"]["assent_anchors"] = {"client-1": {"txid": a1_tx}, "worker-1": {"txid": a2_tx}}
    f["chain"]["txs"][a1_tx] = {
        "block_time": 1795219485,
        "confirmed_height": 749500,
        "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a1)).hex(),
        "outputs": {},
    }
    f["chain"]["txs"][a2_tx] = {
        "block_time": 1795219485,
        "confirmed_height": 749500,
        "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a2)).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(f["chain"], materialize_opreturn=False)

    r_ca_self = v.verify_contract_assents(c_self_fx, [a1, a2], None, sv.ChainView(f["chain"]))
    r_admit_self = v.admit_and_reserve(
        f["invocation"], f["bundle"], sv.ChainView(f["chain"]), sv.FencedJournal(h32("f24-j-sc1")), f["executor_cfg"]
    )
    print(f"H4-06(1) 1-key self-contract verify_contract_assents:       {r_ca_self.verdict} {r_ca_self.refusal_code}")
    print(f"H4-06(1) 1-key self-contract admit_and_reserve(agent/sess): {r_admit_self.verdict} {r_admit_self.refusal_code}")
    assert r_ca_self.verdict == "ADMIT", r_ca_self
    assert r_admit_self.verdict == "ADMIT", r_admit_self

    # Negative control: both parties key-only sharing alice_x MUST refuse CONTRACT_TERMS_MISMATCH
    f_neg = copy.deepcopy(f)
    c_neg = copy.deepcopy(c_self_fx)
    c_neg["parties"] = [
        {"party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [alice_x]}},
        {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [alice_x]}},
    ]
    cid_n = sl.object_id(c_neg)
    an1 = sl.sign_envelope({**a1["payload"], "target_id": cid_n, "nonce": h32("f24-sc-n1")}, [alice_sk])
    an2 = sl.sign_envelope({**a2["payload"], "target_id": cid_n, "nonce": h32("f24-sc-n2")}, [alice_sk])
    gpn = copy.deepcopy(gp)
    gpn["contract_id"] = cid_n
    rm._reanchor_grant(f_neg, gpn)
    inv_pn = copy.deepcopy(f_neg["invocation"]["payload"])
    inv_pn["proof_path"] = [{"grant_id": sl.object_id(gpn), "issuance_txid": rm._h32("alice-iss-tx")}]
    f_neg["invocation"] = sl.sign_envelope(inv_pn, [alice_sk])
    f_neg["bundle"]["contract"] = c_neg
    f_neg["bundle"]["contract_assents"] = [an1, an2]
    an1_tx, an2_tx = h32("f24-sc-an1-tx"), h32("f24-sc-an2-tx")
    f_neg["bundle"]["assent_anchors"] = {"client-1": {"txid": an1_tx}, "worker-1": {"txid": an2_tx}}
    f_neg["chain"]["txs"][an1_tx] = {
        "block_time": 1795219485,
        "confirmed_height": 749500,
        "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(an1)).hex(),
        "outputs": {},
    }
    f_neg["chain"]["txs"][an2_tx] = {
        "block_time": 1795219485,
        "confirmed_height": 749500,
        "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(an2)).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(f_neg["chain"], materialize_opreturn=False)
    r_ca_neg = v.verify_contract_assents(c_neg, [an1, an2], None, sv.ChainView(f_neg["chain"]))
    r_admit_neg = v.admit_and_reserve(
        f_neg["invocation"],
        f_neg["bundle"],
        sv.ChainView(f_neg["chain"]),
        sv.FencedJournal(h32("f24-j-sc2")),
        f_neg["executor_cfg"],
    )
    print(f"H4-06(1) Neg ctrl both-key-only verify_contract_assents:    {r_ca_neg.verdict} {r_ca_neg.refusal_code}")
    print(f"H4-06(1) Neg ctrl both-key-only admit_and_reserve:          {r_admit_neg.verdict} {r_admit_neg.refusal_code}")
    assert r_ca_neg.verdict == "REFUSE" and r_ca_neg.refusal_code == "CONTRACT_TERMS_MISMATCH", r_ca_neg
    assert r_admit_neg.verdict == "REFUSE" and r_admit_neg.refusal_code == "CONTRACT_TERMS_MISMATCH", r_admit_neg

    # ==================== PART 2: H4-06(2) Ward Guardian as Arbiter in verify_termination ====================
    ch6 = make_chain(GEN)
    ka_o, ka_g, k_cseal = kp("f24-ao"), kp("f24-ag"), kp("f24-cs")
    reg_a = {"txid": h32("f24-reg-a"), "vout": 0}
    add_name(ch6, "id/alice", reg_a, ka_o, {"link": {"grant": ka_g["xonly"]}})
    cseal_tx = h32("f24-cseal")
    add_tx(ch6, cseal_tx, 749800, {"0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000}})

    cl_salt = h32("f24-cl-salt")
    cl_obj = {"text": "Contract terms", "title": "T"}
    kg_w, k_other, k_arb_seal = kp("f24-gw"), kp("f24-oth"), kp("f24-as")
    ab_pair_w = sl.canonical_branch_pair(kp("f24-ea")["pk33"], kp("f24-eb")["pk33"])
    reg_w = {"txid": h32("f24-reg-w"), "vout": 0}
    c_ward_arb = {
        "arbiter_signing_policy": {"m": 1, "pks": [kg_w["xonly"]]},  # Ward's guardian directly as arbiter
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "contract_salt": h32("f24-wa-salt"),
        "genesis": GEN,
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/ward", "owner_policy": kp("f24-wo")["pol"], "registration": reg_w},
                "party_id": "p-ward",
                "role": "ward",
                "ward_origin_id": h32("f24-ward-oid"),
            },
            {"party_id": "p-other", "role": "provider", "signing_policy": {"m": 1, "pks": [k_other["xonly"]]}},
        ],
        "profile": "rental",
        "seal": {
            "script_policy": {
                "kind": "branch",
                "keys": {"a": ab_pair_w["a"], "arbiter": k_arb_seal["pk33"], "b": ab_pair_w["b"]},
                "template": "arbiter_or_both",
            },
            "txid": cseal_tx,
            "vout": 0,
        },
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749900, "not_after_height": 750500},
    }
    term_ward_arb = sl.sign_envelope(
        {
            "contract_id": sl.object_id(c_ward_arb),
            "genesis": GEN,
            "issued_at": ch6["now"],
            "network": "main",
            "reason": "ward guardian unilaterally invokes arbiter branch",
            "termination_branch": "arbiter",
            "type": "seallink-termination/1",
        },
        [kg_w["sk"]],
    )
    r_wa = v.verify_termination(term_ward_arb, c_ward_arb, clean(ch6))
    print(f"H4-06(2) Ward guardian directly as arbiter_signing_policy:  {r_wa.verdict} {r_wa.refusal_code}")
    assert r_wa.verdict == "ADMIT", r_wa

    # Negative control: non-ward party key (k_other) as arbiter_signing_policy IS refused WIRE_SIGNATURE
    c_nonward_arb = {**c_ward_arb, "arbiter_signing_policy": {"m": 1, "pks": [k_other["xonly"]]}}
    term_nw_arb = sl.sign_envelope(
        {**term_ward_arb["payload"], "contract_id": sl.object_id(c_nonward_arb)}, [k_other["sk"]]
    )
    r_nw_arb = v.verify_termination(term_nw_arb, c_nonward_arb, clean(ch6))
    print(f"H4-06(2) Neg ctrl non-ward party key as arbiter:            {r_nw_arb.verdict} {r_nw_arb.refusal_code}")
    assert r_nw_arb.verdict == "REFUSE" and r_nw_arb.refusal_code == "WIRE_SIGNATURE", r_nw_arb

    # ==================== PART 3: H4-06(3) Party accepted as moderator_key in verify_verdict ====================
    ab_pair_m = sl.canonical_branch_pair(kp("f24-m1")["pk33"], kp("f24-m2")["pk33"])
    c_mod = {
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "config_sha256": h32("f24-cfg"),
        "contract_salt": h32("f24-mod-salt"),
        "genesis": GEN,
        "moderation": {"moderator_key": ka_g["xonly"], "moderator_kind": "person", "rules_sha256": h32("f24-rules")},
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/alice", "owner_policy": ka_o["pol"], "registration": reg_a},
                "party_id": "p-named",
                "role": "principal",
                "signing_policy": {"m": 1, "pks": [ka_g["xonly"]]},
            },
            {"party_id": "p-other", "role": "runner", "signing_policy": {"m": 1, "pks": [k_other["xonly"]]}},
        ],
        "profile": "agent/session",
        "seal": {
            "script_policy": {
                "kind": "branch",
                "keys": {"a": ab_pair_m["a"], "arbiter": kp("f24-m3")["pk33"], "b": ab_pair_m["b"]},
                "template": "arbiter_or_both",
            },
            "txid": cseal_tx,
            "vout": 0,
        },
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749900, "not_after_height": 750500},
    }
    c_mod_id = sl.object_id(c_mod)
    verd_self = sl.sign_envelope(
        {
            "contract_id": c_mod_id,
            "genesis": GEN,
            "grant_id": h32("f24-grant"),
            "network": "main",
            "ordinal": 1,
            "request_salted_sha256": h32("f24-req"),
            "response_salted_sha256": h32("f24-resp"),
            "rules_sha256": h32("f24-rules"),
            "tip_height": 750000,
            "type": "seallink-verdict/1",
            "violated_rule": "rule-1",
        },
        [ka_g["sk"]],
    )
    r_verd_party_mod = v.verify_verdict(verd_self, c_mod, clean(ch6))
    # Contrast: verify_termination rejects same party-as-moderator for arbiter branch
    term_party_mod = sl.sign_envelope(
        {
            "contract_id": c_mod_id,
            "genesis": GEN,
            "issued_at": ch6["now"],
            "network": "main",
            "reason": "party as moderator",
            "termination_branch": "arbiter",
            "type": "seallink-termination/1",
        },
        [ka_g["sk"]],
    )
    r_term_party_mod = v.verify_termination(term_party_mod, c_mod, clean(ch6))
    # Negative control: tampered rules_sha256 is refused CONTRACT_TERMS_MISMATCH
    verd_bad_rules = sl.sign_envelope({**verd_self["payload"], "rules_sha256": h32("WRONG-RULES")}, [ka_g["sk"]])
    r_verd_bad_rules = v.verify_verdict(verd_bad_rules, c_mod, clean(ch6))
    print(f"H4-06(3) verify_verdict party-as-moderator:                 {r_verd_party_mod.verdict} {r_verd_party_mod.refusal_code}")
    print(f"H4-06(3) Contrast verify_termination party-as-moderator:    {r_term_party_mod.verdict} {r_term_party_mod.refusal_code}")
    print(f"H4-06(3) Neg ctrl verify_verdict tampered rules_sha256:     {r_verd_bad_rules.verdict} {r_verd_bad_rules.refusal_code}")
    assert r_verd_party_mod.verdict == "ADMIT", r_verd_party_mod
    assert r_term_party_mod.verdict == "REFUSE" and r_term_party_mod.refusal_code == "WIRE_SIGNATURE", r_term_party_mod
    assert r_verd_bad_rules.verdict == "REFUSE" and r_verd_bad_rules.refusal_code == "CONTRACT_TERMS_MISMATCH", r_verd_bad_rules

    # ==================== PART 4: NEW-S4-03 / H4-09(3) verify_termination rerr_t discard & 0x0b shadowing ====================
    ch9 = make_chain(GEN)
    k9_o, k9_old, k9_new, k9_b = kp("f24-h9-o"), kp("f24-h9-old"), kp("f24-h9-new"), kp("f24-h9-b")
    reg9 = {"txid": h32("f24-h9-reg"), "vout": 0}
    add_tx(ch9, cseal_tx, 749800, {"0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000}})
    add_name(
        ch9,
        "id/rot",
        reg9,
        k9_o,
        {"link": {"grant": k9_old["xonly"]}},
        first_h=749100,
        upd_h=749200,
        extra=[{"txid": h32("f24-h9-rot-u"), "confirmed_height": 749500, "value": {"link": {"grant": k9_new["xonly"]}}}],
    )
    c9 = {
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "contract_salt": h32("f24-c9-salt"),
        "genesis": GEN,
        "network": "main",
        "parties": [
            {
                "name_pin": {"name": "id/rot", "owner_policy": k9_o["pol"], "registration": reg9},
                "party_id": "p1",
                "role": "issuer",
                "signing_policy": {"m": 1, "pks": [k9_old["xonly"]]},
            },
            {"party_id": "p2", "role": "user", "signing_policy": {"m": 1, "pks": [k9_b["xonly"]]}},
        ],
        "profile": "rental",
        "seal": {"script_policy": k_cseal["pol"], "txid": cseal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749100, "not_after_height": 750500},
    }
    c9_id = sl.object_id(c9)
    t9_old = sl.sign_envelope(
        {
            "contract_id": c9_id,
            "genesis": GEN,
            "issued_at": ch9["now"],
            "network": "main",
            "reason": "retired key",
            "termination_branch": "issuer_only",
            "type": "seallink-termination/1",
        },
        [k9_old["sk"]],
    )
    t9_new = sl.sign_envelope(
        {
            "contract_id": c9_id,
            "genesis": GEN,
            "issued_at": ch9["now"],
            "network": "main",
            "reason": "live rotated key",
            "termination_branch": "issuer_only",
            "type": "seallink-termination/1",
        },
        [k9_new["sk"]],
    )
    r9_old = v.verify_termination(t9_old, c9, clean(ch9))
    r9_new = v.verify_termination(t9_new, c9, clean(ch9))
    print(f"NEW-S4-03 verify_termination after rotation (RETIRED K_old): {r9_old.verdict} {r9_old.refusal_code}")
    print(f"NEW-S4-03 verify_termination after rotation (LIVE K_new):    {r9_new.verdict} {r9_new.refusal_code}")
    assert r9_old.verdict == "ADMIT", r9_old
    assert r9_new.verdict == "REFUSE" and r9_new.refusal_code == "WIRE_SIGNATURE", r9_new

    # Now add confirmed 0x0b(role="grant", K_old) break
    brk9 = {
        "compromised_policy": {"m": 1, "pks": [k9_old["xonly"]]},
        "genesis": GEN,
        "h_c": 749200,
        "issuer": {"name": "id/rot", "registration": reg9},
        "name_input": {"txid": h32("f24-h9-rot-u"), "vout": 0},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    add_name(
        ch9,
        "id/rot",
        reg9,
        k9_o,
        {"link": {"grant": k9_old["xonly"]}},
        first_h=749100,
        upd_h=749200,
        extra=[
            {"txid": h32("f24-h9-rot-u"), "confirmed_height": 749500, "value": {"link": {"grant": k9_new["xonly"]}}},
            {
                "txid": h32("f24-h9-brk-u"),
                "confirmed_height": 749600,
                "value": {"link": {"grant": k9_new["xonly"]}},
                "opreturn_hex": sl.encode_opreturn(0x0b, sl.signing_digest(brk9).hex(), h_c=749200).hex(),
            },
        ],
    )
    # Direct named party: 0x0b kills t9_old -> CRED_ISSUER_CLOSED
    r9_brk_direct = v.verify_termination(t9_old, c9, clean(ch9))
    # Key-only shadowing party listed BEFORE named party sharing k9_old -> bypasses 0x0b -> ADMIT!
    c9_shadow = {
        **c9,
        "parties": [
            {"party_id": "p0-key", "role": "shadow", "signing_policy": {"m": 1, "pks": [k9_old["xonly"]]}},
            {
                "name_pin": {"name": "id/rot", "owner_policy": k9_o["pol"], "registration": reg9},
                "party_id": "p1",
                "role": "issuer",
                "signing_policy": {"m": 1, "pks": [k9_old["xonly"]]},
            },
        ],
    }
    t9_sh = sl.sign_envelope({**t9_old["payload"], "contract_id": sl.object_id(c9_shadow)}, [k9_old["sk"]])
    r9_brk_shadow = v.verify_termination(t9_sh, c9_shadow, clean(ch9))
    print(f"NEW-S4-03 Neg ctrl 0x0b direct named party:                  {r9_brk_direct.verdict} {r9_brk_direct.refusal_code}")
    print(f"NEW-S4-03 Key-only shadowing bypasses 0x0b:                  {r9_brk_shadow.verdict} {r9_brk_shadow.refusal_code}")
    assert r9_brk_direct.verdict == "REFUSE" and r9_brk_direct.refusal_code == "CRED_ISSUER_CLOSED", r9_brk_direct
    assert r9_brk_shadow.verdict == "ADMIT", r9_brk_shadow

    print("PASS: poc_24_contract_self_party_arbiter_and_termination")


if __name__ == "__main__":
    main()
