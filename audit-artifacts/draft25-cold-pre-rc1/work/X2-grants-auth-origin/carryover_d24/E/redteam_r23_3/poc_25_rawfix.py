#!/usr/bin/env python3
"""PoC for F-25: Depth-2 Child-First Contract Anchor Selection & Framework Anchor Fallback Gap
(H4-07(1, 2) Class I HIGH/MEDIUM).

Demonstrates:
  1. H4-07(1a) [Class I HIGH] (SPEC-05:46; seallink_verifier.py:15987-15995):
     _verify_contract_and_framework picks ppath[-1]["issuance_txid"] (leaf
     child grant) before ppath[0]["issuance_txid"] (root grant). For a contract
     anchored via root grant 0x01 (+1h) with 72h assents, depth-1 root (+1h)
     and depth-2 child (+2h) both ADMIT, whereas a valid depth-2 child issued
     at +80h (> 72h) is bricked with REFUSE CONTRACT_ASSENT_INVALID.
  2. H4-07(1b) [Class I HIGH]: Same ppath[-1] child-first selection flips 0x0b
     cutoff evaluation for counterparty assents:
     - Bypass (a_h(child)=749520 < h_c=749535 < a_h(root)=749550): depth-1 root
       returns REFUSE CRED_ISSUER_CLOSED, while depth-2 child returns ADMIT!
     - False denial (a_h(root)=749520 < h_c=749535 < a_h(child)=749550): depth-1
       root returns ADMIT, while depth-2 child returns REFUSE CRED_ISSUER_CLOSED!
  3. H4-07(2) [Class I MEDIUM] (SPEC-05:46; seallink_verifier.py:15913-15934):
     Framework contract omits the ppath 0x01/0x02 anchor fallback used for
     child contracts. With sealed grant 0x01 at 749530 and no 0x07 anchor,
     _verify_contract_and_framework returns (False, CONTRACT_ASSENT_INVALID);
     negative control with child 0x07 at 749530 returns (True, None).
"""

from pathlib import Path
import copy
import sys

REPO_ROOT = Path.cwd()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp_ref(label: str) -> dict:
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
    blks = {bh(h): h for h in range(tip_h - 1500, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 1500, tip_h + 1)}
    fk = kp_ref("f25-funder")
    ftx = h32("f25-fund-tx")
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
                "block_hash": bh(tip_h - 1400),
                "block_time": btimes[str(tip_h - 1400)],
                "confirmed_height": tip_h - 1400,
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
    first_h: int = 748600,
    upd_h: int = 748700,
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
    rm_h32 = rm._h32
    rm_kp = rm._kp
    spk_hex = rm._spk_hex

    # ==================== PART 1: H4-07(1a) & H4-07(1b) Depth-2 Child-First Anchor ====================
    def run_d2_contract(
        root_anc_h: int,
        root_anc_bt: int,
        child_anc_h: int,
        child_anc_bt: int,
        assent_iat: int,
        cp_0x0b_hc: int = None,
        depth1_only: bool = False,
    ) -> sv.VerifierResult:
        fd = rm._delegation_fx(notary_mode="none", with_stop=False)
        bob_own, bob_gr = rm_kp("bob-own-7"), rm_kp("bob-gr-7")
        bob_opol = {"kind": "key", "pk": bob_own["comp"]}
        bob_reg = {"txid": rm_h32("bob-reg-7"), "vout": 0}
        bob_hist = sv.make_name_history(
            "id/bob", bob_reg, bob_opol, {"link": {"grant": bob_gr["xonly"]}}, first_height=748000, update_height=748500
        )
        if cp_0x0b_hc is not None:
            prev_u = bob_hist["updates"][-1]
            n_in = {"txid": prev_u["txid"], "vout": prev_u["vout"]}
            cand_b = {
                "compromised_policy": {"m": 1, "pks": [bob_gr["xonly"]]},
                "genesis": GEN,
                "h_c": cp_0x0b_hc,
                "issuer": {"name": "id/bob", "registration": bob_reg},
                "name_input": n_in,
                "role": "grant",
                "type": "seallink-credential-break/1",
            }
            bob_hist = sv.make_name_history(
                "id/bob",
                bob_reg,
                bob_opol,
                {"link": {"grant": bob_gr["xonly"]}},
                first_height=748000,
                update_height=748500,
                extra_updates=[
                    {
                        "txid": rm_h32("bob-0x0b-tx"),
                        "vout": 0,
                        "confirmed_height": max(root_anc_h, child_anc_h) + 5,
                        "value": {"link": {"grant": bob_gr["xonly"]}},
                        "opreturn_hex": sl.encode_opreturn(0x0b, sl.signing_digest(cand_b).hex(), h_c=cp_0x0b_hc).hex(),
                    }
                ],
            )
        fd["chain"]["names"]["id/bob"] = bob_hist
        c_salt = rm_h32("d2-c0-salt")
        pool_q = {
            "kind": "seallink/count",
            "max": "10",
            "resource": "station:id/station-a:tools",
            "unit": "calls",
            "window": "term",
        }
        c0 = {
            "machine_terms": {
                "capabilities": [{"action": "agent/tool", "quotas": [pool_q], "target": "station:id/station-a:tools"}]
            },
            "text": "D2 contract",
        }
        cseal_a, cseal_b = rm_kp("d2-cs-a"), rm_kp("d2-cs-b")
        cseal_pol = {
            "kind": "branch",
            "template": "either_of_2",
            "keys": sl.canonical_branch_pair(cseal_a["comp"], cseal_b["comp"]),
        }
        c_obj = {
            "clause_commitments": [sl.clause_commit(c_salt, c0)],
            "contract_salt": rm_h32("d2-cs-root"),
            "genesis": GEN,
            "machine_clause_indices": [0],
            "network": "main",
            "parties": [
                {
                    "party_id": "issuer-1",
                    "role": "client",
                    "name_pin": {
                        "name": "id/alice",
                        "registration": fd["_alice_reg"],
                        "owner_policy": fd["_alice_owner_pol"],
                    },
                    "signing_policy": {"m": 1, "pks": [fd["_keys"]["alice_gr"]["xonly"]]},
                },
                {
                    "party_id": "counterparty-1",
                    "role": "sponsor",
                    "name_pin": {"name": "id/bob", "registration": bob_reg, "owner_policy": bob_opol},
                    "signing_policy": {"m": 1, "pks": [bob_gr["xonly"]]},
                },
                {
                    "party_id": "worker-1",
                    "role": "worker",
                    "signing_policy": {"m": 1, "pks": [fd["_keys"]["agent_req"]["xonly"]]},
                },
            ],
            "profile": "org.seallink/agent-tool-v1",
            "seal": {"script_policy": cseal_pol, "txid": rm_h32("d2-cseal-tx"), "vout": 0},
            "type": "seallink-contract/1",
            "window": {"not_after_height": 770000, "not_before_height": 749000},
        }
        cid = sl.object_id(c_obj)
        early_h = min(root_anc_h, child_anc_h) - 20
        a1 = sl.sign_envelope(
            {
                "expires_at": assent_iat + 259200,  # 72h
                "genesis": GEN,
                "issued_at": assent_iat,
                "network": "main",
                "nonce": rm_h32("d2a1"),
                "party_id": "issuer-1",
                "party_role": "client",
                "target_id": cid,
                "target_type": "seallink-contract/1",
                "type": "seallink-assent/1",
            },
            [fd["_keys"]["alice_gr"]["sk"]],
        )
        a2 = sl.sign_envelope(
            {
                "expires_at": assent_iat + 259200,
                "genesis": GEN,
                "issued_at": assent_iat,
                "network": "main",
                "nonce": rm_h32("d2a2"),
                "party_id": "counterparty-1",
                "party_role": "sponsor",
                "target_id": cid,
                "target_type": "seallink-contract/1",
                "type": "seallink-assent/1",
            },
            [bob_gr["sk"]],
        )
        a3 = sl.sign_envelope(
            {
                "expires_at": assent_iat + 259200,
                "genesis": GEN,
                "issued_at": assent_iat,
                "network": "main",
                "nonce": rm_h32("d2a3"),
                "party_id": "worker-1",
                "party_role": "worker",
                "target_id": cid,
                "target_type": "seallink-contract/1",
                "type": "seallink-assent/1",
            },
            [fd["_keys"]["agent_req"]["sk"]],
        )
        a1_tx, a2_tx, a3_tx = rm_h32("d2a1-tx"), rm_h32("d2a2-tx"), rm_h32("d2a3-tx")
        for txid_a, env_a in ((a1_tx, a1), (a2_tx, a2), (a3_tx, a3)):
            fd["chain"]["txs"][txid_a] = {
                "block_time": assent_iat + 100,
                "confirmed_height": early_h,
                "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(env_a)).hex(),
                "outputs": {},
            }
        r_blk = rm_h32(f"rb-{root_anc_h}")
        c_blk = rm_h32(f"cb-{child_anc_h}")
        rh_r = root_anc_h - 5
        rh_c = child_anc_h - 5
        fd["chain"]["blocks"][r_blk] = rh_r
        fd["chain"]["blocks"][c_blk] = rh_c
        nbh = max(rh_r, rh_c)
        parent_p = copy.deepcopy(fd["bundle"]["grants"][0]["payload"])
        parent_p["contract_id"] = cid
        parent_p["recent_block"] = r_blk
        parent_p["not_before_height"] = nbh
        parent_p["not_after_height"] = 760000
        if depth1_only:
            parent_p.pop("delegate", None)
        parent_env = sl.sign_envelope(parent_p, [fd["_keys"]["alice_gr"]["sk"]])
        pid = sl.object_id(parent_p)
        del_k = rm_kp("del-key")
        child_p = copy.deepcopy(fd["bundle"]["grants"][1]["payload"])
        child_p["contract_id"] = cid
        child_p["parent"]["grant_id"] = pid
        child_p["recent_block"] = c_blk
        child_p["not_before_height"] = nbh
        child_p["not_after_height"] = 760000
        child_env = sl.sign_envelope(child_p, [del_k["sk"]])
        cid_g = sl.object_id(child_p)
        p_itx, c_itx = rm_h32("p-iss-tx"), rm_h32("c-iss-tx")
        for tk in (rm_h32("alice-seal-tx"), rm_h32("child-seal-tx"), rm_h32("row-tx")):
            fd["chain"]["txs"][tk]["confirmed_height"] = early_h
            for inp in fd["chain"]["txs"][tk].get("inputs", []):
                ptx = fd["chain"]["txs"].get(inp.get("prev_txid"))
                if ptx is not None:
                    ptx["confirmed_height"] = early_h - 10
        fd["chain"]["txs"][p_itx]["confirmed_height"] = root_anc_h
        fd["chain"]["txs"][p_itx]["block_time"] = root_anc_bt
        fd["chain"]["txs"][p_itx]["opreturn_hex"] = sl.encode_opreturn(
            0x01,
            sl.signing_digest(
                {
                    "contract_id": cid,
                    "genesis": GEN,
                    "grant_content_addr": sl.content_addr(parent_env),
                    "grant_id": pid,
                    "type": "seallink-issuance/1",
                }
            ).hex(),
        ).hex()
        fd["chain"]["txs"][c_itx]["confirmed_height"] = child_anc_h
        fd["chain"]["txs"][c_itx]["block_time"] = child_anc_bt
        fd["chain"]["txs"][c_itx]["opreturn_hex"] = sl.encode_opreturn(
            0x01,
            sl.signing_digest(
                {
                    "contract_id": cid,
                    "genesis": GEN,
                    "grant_content_addr": sl.content_addr(child_env),
                    "grant_id": cid_g,
                    "type": "seallink-issuance/1",
                }
            ).hex(),
        ).hex()
        fd["chain"]["txs"][rm_h32("d2-cseal-tx")] = {
            "block_time": assent_iat - 100,
            "confirmed_height": early_h,
            "outputs": {"0": {"script_pubkey_hex": spk_hex(cseal_pol)}},
        }
        fd["bundle"]["contract"] = c_obj
        fd["bundle"]["contract_assents"] = [a1, a2, a3]
        fd["bundle"]["assent_anchors"] = {"issuer-1": {"txid": a1_tx}, "counterparty-1": {"txid": a2_tx}, "worker-1": {"txid": a3_tx}}
        fd["bundle"]["disclosed_clauses"] = {"0": {"salt_hex": c_salt, "clause": c0}}
        inv_p = copy.deepcopy(fd["invocation"]["payload"])
        if depth1_only:
            fd["bundle"]["grants"] = [parent_env]
            inv_p["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}]
        else:
            fd["bundle"]["grants"] = [parent_env, child_env]
            inv_p["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}, {"grant_id": cid_g, "issuance_txid": c_itx}]
        if inv_p.get("action") == "agent/tool":
            inv_p["arguments"]["input_sha256"] = sl.sha256(b"e24-raw").hex()
        fd["invocation"] = sl.sign_envelope(inv_p, [fd["_keys"]["agent_req"]["sk"]])
        rm.normalize_chain_fixture(fd["chain"], materialize_opreturn=False)
        return v.admit_and_reserve(
            fd["invocation"],
            fd["bundle"],
            sv.ChainView(fd["chain"]),
            sv.FencedJournal(rm_h32(f"j-{root_anc_h}-{child_anc_h}-{cp_0x0b_hc}-{depth1_only}")),
            fd["executor_cfg"],
            raw_input_bytes=b"e24-raw",
            executed_resource_path=inv_p["arguments"].get("resource_path"),
        )

    t0 = 1795219000
    r_ctrl_d2 = run_d2_contract(749530, t0 + 3600, 749540, t0 + 7200, t0, depth1_only=False)
    r_ctrl_d1 = run_d2_contract(749530, t0 + 3600, 749990, t0 + 80 * 3600, t0, depth1_only=True)
    r_brick_d2 = run_d2_contract(749530, t0 + 3600, 749990, t0 + 80 * 3600, t0, depth1_only=False)
    print(f"H4-07(1a) Ctrl depth-2 child (+2h <= 72h):           {r_ctrl_d2.verdict} {r_ctrl_d2.refusal_code}")
    print(f"H4-07(1a) Ctrl depth-1 root (+1h):                   {r_ctrl_d1.verdict} {r_ctrl_d1.refusal_code}")
    print(f"H4-07(1a) Bricked depth-2 child (+80h > 72h):        {r_brick_d2.verdict} {r_brick_d2.refusal_code}")
    assert r_ctrl_d2.verdict == "ADMIT", r_ctrl_d2
    assert r_ctrl_d1.verdict == "ADMIT", r_ctrl_d1
    assert r_brick_d2.verdict == "REFUSE" and r_brick_d2.refusal_code == "CONTRACT_ASSENT_INVALID", r_brick_d2

    r_byp_d1 = run_d2_contract(749550, t0 + 3600, 749520, t0 + 1800, t0, cp_0x0b_hc=749535, depth1_only=True)
    r_byp_d2 = run_d2_contract(749550, t0 + 3600, 749520, t0 + 1800, t0, cp_0x0b_hc=749535, depth1_only=False)
    print(f"H4-07(1b) Bypass (child<h_c<root) depth-1 root:      {r_byp_d1.verdict} {r_byp_d1.refusal_code}")
    print(f"H4-07(1b) Bypass (child<h_c<root) depth-2 child:     {r_byp_d2.verdict} {r_byp_d2.refusal_code}")
    assert r_byp_d1.verdict == "REFUSE" and r_byp_d1.refusal_code == "CRED_ISSUER_CLOSED", r_byp_d1
    assert r_byp_d2.verdict == "ADMIT", r_byp_d2

    r_fden_d1 = run_d2_contract(749520, t0 + 1800, 749550, t0 + 3600, t0, cp_0x0b_hc=749535, depth1_only=True)
    r_fden_d2 = run_d2_contract(749520, t0 + 1800, 749550, t0 + 3600, t0, cp_0x0b_hc=749535, depth1_only=False)
    print(f"H4-07(1b) False-denial (root<h_c<child) depth-1:     {r_fden_d1.verdict} {r_fden_d1.refusal_code}")
    print(f"H4-07(1b) False-denial (root<h_c<child) depth-2:     {r_fden_d2.verdict} {r_fden_d2.refusal_code}")
    assert r_fden_d1.verdict == "ADMIT", r_fden_d1
    assert r_fden_d2.verdict == "REFUSE" and r_fden_d2.refusal_code == "CRED_ISSUER_CLOSED", r_fden_d2

    # ==================== PART 2: H4-07(2) Framework Contract Omits ppath 0x01/0x02 Fallback ====================
    ch7 = make_chain(GEN, tip_h=750000)
    k7_ao, k7_ag, k7_bo, k7_bg, k7_ex = kp_ref("f25-ao"), kp_ref("f25-ag"), kp_ref("f25-bo"), kp_ref("f25-bg"), kp_ref("f25-ex")
    k7_cs, k7_fs, k7_rs = kp_ref("f25-cs"), kp_ref("f25-fs"), kp_ref("f25-rs")
    reg7a, reg7b = {"txid": h32("f25-rega"), "vout": 0}, {"txid": h32("f25-regb"), "vout": 0}
    add_name(ch7, "id/a7", reg7a, k7_ao, {"link": {"grant": k7_ag["xonly"]}})
    add_name(ch7, "id/b7", reg7b, k7_bo, {"link": {"grant": k7_bg["xonly"]}})
    t_fseal, t_cseal, t_rseal = h32("f25-fs"), h32("f25-cs"), h32("f25-rs")
    add_tx(ch7, t_fseal, 749000, {"0": {"script_pubkey_hex": k7_fs["spk"], "value_sat": 1000}})
    add_tx(ch7, t_cseal, 749000, {"0": {"script_pubkey_hex": k7_cs["spk"], "value_sat": 1000}})
    add_tx(ch7, t_rseal, 749500, {"0": {"script_pubkey_hex": k7_rs["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": k7_rs["spk"], "value_sat": 1000}})

    cl_salt = h32("f25-cl-salt")
    cl_obj = {"text": "Framework terms", "title": "T"}
    fw7 = {
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "contract_salt": h32("f25-fw7-salt"),
        "genesis": GEN,
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/a7", "owner_policy": k7_ao["pol"], "registration": reg7a}, "party_id": "pa", "role": "issuer", "signing_policy": {"m": 1, "pks": [k7_ag["xonly"]]}},
            {"party_id": "pb", "role": "recipient", "signing_policy": {"m": 1, "pks": [k7_bg["xonly"]]}},
        ],
        "profile": "mail/read",
        "seal": {"script_policy": k7_fs["pol"], "txid": t_fseal, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000, "not_after_height": 750500},
    }
    fw7_id = sl.object_id(fw7)
    c7 = {
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "contract_salt": h32("f25-c7-salt"),
        "framework_id": fw7_id,
        "genesis": GEN,
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/a7", "owner_policy": k7_ao["pol"], "registration": reg7a}, "party_id": "pa", "role": "issuer", "signing_policy": {"m": 1, "pks": [k7_ag["xonly"]]}},
            {"name_pin": {"name": "id/b7", "owner_policy": k7_bo["pol"], "registration": reg7b}, "party_id": "pb", "role": "recipient", "signing_policy": {"m": 1, "pks": [k7_bg["xonly"]]}},
        ],
        "profile": "mail/read",
        "seal": {"script_policy": k7_cs["pol"], "txid": t_cseal, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000, "not_after_height": 750500},
    }
    c7_id = sl.object_id(c7)

    # Assents valid at h=749530 (bt_520..bt_520+100000), expired at tip now (h=750000)
    bt_520 = ch7["block_times"]["749520"]
    fa7_a = sl.sign_envelope({"expires_at": bt_520 + 100000, "genesis": GEN, "issued_at": bt_520 - 10, "network": "main", "nonce": h32("f25-fa7a"), "party_id": "pa", "party_name": "id/a7", "party_role": "issuer", "target_id": fw7_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k7_ag["sk"]])
    fa7_b = sl.sign_envelope({"expires_at": bt_520 + 100000, "genesis": GEN, "issued_at": bt_520 - 10, "network": "main", "nonce": h32("f25-fa7b"), "party_id": "pb", "party_role": "recipient", "target_id": fw7_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k7_bg["sk"]])
    c7_a_a = sl.sign_envelope({"expires_at": bt_520 + 100000, "genesis": GEN, "issued_at": bt_520 - 10, "network": "main", "nonce": h32("f25-c7a"), "party_id": "pa", "party_name": "id/a7", "party_role": "issuer", "target_id": c7_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k7_ag["sk"]])
    c7_a_b = sl.sign_envelope({"expires_at": bt_520 + 100000, "genesis": GEN, "issued_at": bt_520 - 10, "network": "main", "nonce": h32("f25-c7b"), "party_id": "pb", "party_name": "id/b7", "party_role": "recipient", "target_id": c7_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k7_bg["sk"]])
    t_fa7a, t_fa7b, t_c7a, t_c7b = h32("f25-t-fa7a"), h32("f25-t-fa7b"), h32("f25-t-c7a"), h32("f25-t-c7b")
    for tid_a, env_a in ((t_fa7a, fa7_a), (t_fa7b, fa7_b), (t_c7a, c7_a_a), (t_c7b, c7_a_b)):
        add_tx(ch7, tid_a, 749520, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(env_a)).hex())

    mb_tgt = "mailbox:id/a7:work"
    cap7 = {"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "5", "resource": mb_tgt, "unit": "calls", "window": "term"}], "target": mb_tgt}
    rg7_p = {
        "capabilities": [cap7],
        "contract_id": c7_id,
        "executor": {"key": k7_ex["xonly"], "name": "id/ex7"},
        "genesis": GEN,
        "issuer": {"name": "id/a7", "owner_policy": k7_ao["pol"], "registration": reg7a, "role_policy": {"m": 1, "pks": [k7_ag["xonly"]]}},
        "min_depth": 1,
        "network": "main",
        "not_after_height": 750200,
        "not_before_height": 749500,
        "recent_block": {"hash": bh(749510), "height": 749510},
        "recipient": {"key": k7_bg["xonly"], "mode": "key"},
        "revocation": {"mode": "revocable", "seal": {"script_policy": k7_rs["pol"], "txid": t_rseal, "vout": 0}},
        "type": "seallink-grant/1",
    }
    rg7 = sl.sign_envelope(rg7_p, [k7_ag["sk"]])
    rg7_id = sl.object_id(rg7_p)
    t_rg_530 = h32("f25-rg-530")
    rg_prep = {"contract_id": c7_id, "genesis": GEN, "grant_content_addr": sl.content_addr(rg7), "grant_id": rg7_id, "type": "seallink-issuance/1"}
    add_tx(ch7, t_rg_530, 749530, {}, inputs=[winp(ch7, t_rseal, 1, key=k7_rs)], opreturn_hex=sl.encode_opreturn(0x01, sl.signing_digest(rg_prep).hex()).hex())
    ecfg7 = {"executor_name": "id/ex7", "receipt_signing_key": k7_ex["xonly"], "mailbox_bindings": {mb_tgt: {"owner": "id/a7"}}}

    ok_fw_gap, err_fw_gap, _ = v._verify_contract_and_framework(
        contract_id=c7_id,
        leaf_gp=rg7_p,
        iss_pin=rg7_p["issuer"],
        rcpt_spec=rg7_p["recipient"],
        wstate=None,
        ppath=[{"grant_id": rg7_id, "issuance_txid": t_rg_530}],
        bundle={
            "assent_anchors": {"pa": t_c7a, "pb": t_c7b},
            "contract": c7,
            "contract_assents": [c7_a_a, c7_a_b],
            "framework_assent_anchors": {"pa": t_fa7a, "pb": t_fa7b},
            "framework_assents": [fa7_a, fa7_b],
            "framework_contract": fw7,
        },
        chain=clean(ch7),
        journal=None,
        executor_cfg=ecfg7,
        require_runtime_config=False,
    )
    # Negative control: adding 0x07 anchor on child contract c7 at 749530 lets framework fall back and succeed
    t_c7_07 = h32("f25-t-c7-07")
    add_tx(ch7, t_c7_07, 749530, {}, opreturn_hex=sl.encode_opreturn(0x07, c7_id).hex())
    ok_fw_07, err_fw_07, _ = v._verify_contract_and_framework(
        contract_id=c7_id,
        leaf_gp=rg7_p,
        iss_pin=rg7_p["issuer"],
        rcpt_spec=rg7_p["recipient"],
        wstate=None,
        ppath=[{"grant_id": rg7_id, "issuance_txid": t_rg_530}],
        bundle={
            "assent_anchors": {"pa": t_c7a, "pb": t_c7b},
            "contract": c7,
            "contract_anchor_txid": t_c7_07,
            "contract_assents": [c7_a_a, c7_a_b],
            "framework_assent_anchors": {"pa": t_fa7a, "pb": t_fa7b},
            "framework_assents": [fa7_a, fa7_b],
            "framework_contract": fw7,
        },
        chain=clean(ch7),
        journal=None,
        executor_cfg=ecfg7,
        require_runtime_config=False,
    )
    print(f"H4-07(2) Framework without 0x07 (only grant 0x01):   ok={ok_fw_gap} err={err_fw_gap.refusal_code if err_fw_gap else None}")
    print(f"H4-07(2) Neg ctrl framework WITH child 0x07:         ok={ok_fw_07} err={err_fw_07.refusal_code if err_fw_07 else None}")
    assert ok_fw_gap is False and err_fw_gap is not None and err_fw_gap.refusal_code == "CONTRACT_ASSENT_INVALID", (ok_fw_gap, err_fw_gap)
    assert ok_fw_07 is True and err_fw_07 is None, (ok_fw_07, err_fw_07)

    print("PASS: poc_25_depth2_contract_anchor_and_framework")


if __name__ == "__main__":
    main()
