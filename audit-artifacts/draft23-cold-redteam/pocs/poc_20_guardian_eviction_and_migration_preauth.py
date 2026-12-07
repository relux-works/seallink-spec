#!/usr/bin/env python3
"""PoC for F-20 (H3-06 #2A, #2C, #3 + NEW-S5-04): Guardian Eviction Resurrection,
verify_migration Pre-Auth Durable Journal/CAS Writes, & Shared-Policy Quorum.

Covers:
  (A) H3-06 #2A (Class I HIGH — seallink_verifier.py:16252, 14559):
      Two-pass journal=None eviction resurrection: during a mempool halt of
      guardian Slot 1, both admit_and_reserve and verify_statement call
      verify_origin_and_status(..., journal=None), refuse GUARDIAN_INACTIVE with
      0 closures written (and 0 external CAS witness advances), and after
      mempool eviction BOTH return ADMIT on the exact same FencedJournal.
      Negative control: when a SEAL_SPENT closure is persisted first,
      verify_statement refuses GUARDIAN_INACTIVE after eviction.
  (B) H3-06 #2C + NEW-S5-04 (Class I HIGH — seallink_verifier.py:18613):
      verify_migration(mode="activate") calls verify_origin_and_status(...,
      journal=journal) BEFORE verifying holder_assent signatures (L18624/L18672)
      and BEFORE checking dest_accept_stmt (L18689).
      (B1) Ward guardian mempool halt + forged k_evil-signed holder_assent +
           dest_accept_stmt=None writes durable SEAL_SPENT to FencedJournal and
           advances external CAS witness 0 -> 1 before returning REFUSE /
           GUARDIAN_INACTIVE. Neg-control (unhalted slot): 0 writes.
      (B2) Ended-origin holder (seallink-end/1 + 0x09 status_seal spend) +
           forged k_evil-signed holder_assent + dest_accept_stmt=None writes
           durable SUBJECT_ENDED to FencedJournal and advances external CAS
           witness 0 -> 1 before returning REFUSE / SUBJECT_ENDED. Neg-control
           (unspent status_seal): REFUSE / WARD_AUTONOMOUS_FORBIDDEN, 0 writes.
  (C) H3-06 #3 (Class I LOW — seallink_verifier.py:8638-8640):
      Two guardian slots (id/g1, id/g2) sharing a single 2-of-4 link.grant
      policy hash meet a 2-of-2 ward quorum using disjoint signer pairs
      {k1,k2} and {k3,k4} -> ADMIT.
      Negative control: overlapping signer pk {k1,k2} and {k2,k3} -> REFUSE /
      GUARDIAN_INACTIVE.
"""

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
J_SCOPE = ("main", GENESIS)
SIG_HEX = sv.make_segwit_input("0" * 64, 0, sighash=0x01)["witness"][0]


def h32(tag: str) -> str:
    return sl.sha256(f"poc20:{tag}".encode()).hex()


def bh(height: int) -> str:
    return h32(f"bh-{height}")


def kp(tag: str) -> dict:
    sk = sl.deterministic_privkey(f"poc20:{tag}")
    pk33 = sl.compressed_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": owner_pol,
        "spk": sl.compile_script_policy(owner_pol)[0].hex(),
    }


def make_chain(tip_h: int = 750000, now: int = 1800000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = kp("default-funder")
    fund_txid = h32("default-fund-tx")
    return {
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
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 100000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def to_cv(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def w_input(ch: dict, prev_txid: str | None = None, prev_vout: int = 0, key_info: dict | None = None) -> dict:
    if prev_txid is None:
        prev_txid, key_info = ch["_fund_txid"], ch["_fund_k"]
    pout = ch["txs"][prev_txid]["outputs"][str(prev_vout)]
    if key_info is not None:
        return sv.make_segwit_input(
            prev_txid,
            prev_vout,
            witness_extra=[key_info["pk33"]],
            prevout_script_pubkey_hex=pout["script_pubkey_hex"],
        )
    return sv.make_segwit_input(prev_txid, prev_vout, prevout_script_pubkey_hex=pout["script_pubkey_hex"])


def add_tx(
    ch: dict,
    txid: str,
    height: int | None,
    outputs: dict,
    inputs: list | None = None,
    opreturn_hex: str | None = None,
    version: int = 2,
) -> None:
    outs = dict(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx = {"inputs": inputs if inputs is not None else [w_input(ch)], "outputs": outs, "version": version}
    if height is not None:
        tx["confirmed_height"] = height
        tx["block_hash"] = bh(height)
        tx["block_time"] = ch["block_times"][str(height)]
    else:
        tx["in_mempool"] = True
    ch["txs"][txid] = tx


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_pol: dict,
    val_dict: dict,
    first_h: int = 748000,
    upd_h: int = 748100,
    extra_updates: list | None = None,
) -> dict:
    rec = sv.make_name_history(
        name,
        reg,
        owner_pol,
        val_dict,
        first_height=first_h,
        update_height=upd_h,
        extra_updates=extra_updates,
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def make_journal(tag: str) -> tuple[sv.FencedJournal, dict]:
    jid = h32(f"journal-{tag}")
    ew = {"pos": 0, "commitment": sl.journal_commit_init(jid, "main", GENESIS)}
    j = sv.FencedJournal(jid, chain_scope=J_SCOPE, external_witness=ew)
    return j, ew


def main() -> None:
    ki_o, ki_cred = kp("oi-o"), kp("oi-cred")
    kd, ka, kc = kp("disp"), kp("arb"), kp("chal")
    kg1_o, kg1_gr, kg1_s = kp("g1-o"), kp("g1-gr"), kp("g1-s")
    kg2_o, kg2_gr, kg2_s = kp("g2-o"), kp("g2-gr"), kp("g2-s")
    kw_o = kp("ward-o")
    k_bs, k_ss = kp("bseal"), kp("sseal")
    k_host_o, k_host_r = kp("host-o"), kp("host-r")
    k_rec_a = kp("rec-a")
    k_gs_f, k_gs_s = kp("gs-f"), kp("gs-s")
    k_peer = kp("peer-o")
    k_src_o, k_src_r = kp("src-o"), kp("src-r")
    k_dst_o, k_dst_r = kp("dst-o"), kp("dst-r")
    k_evil = kp("evil")

    km1, km2, km3, km4 = kp("ms1"), kp("ms2"), kp("ms3"), kp("ms4")
    pks_2of4 = sorted([km1["xonly"], km2["xonly"], km3["xonly"], km4["xonly"]])
    sk_by_xo = {k["xonly"]: k["sk"] for k in (km1, km2, km3, km4)}
    pol_2of4 = {"m": 2, "pks": pks_2of4}
    pin_2of4 = {"p": sl.sha256(sl.jcs_encode(pol_2of4)).hex()}

    iss_reg = {"txid": h32("oi-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {
        "name": "id/reg",
        "owner_policy": ki_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]},
    }
    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    g2_reg = {"txid": h32("g2-fu"), "vout": 0}
    g2_pin = {"name": "id/g2", "owner_policy": kg2_o["owner_pol"], "registration": g2_reg}
    w_reg = {"txid": h32("w-fu"), "vout": 0}
    w_pin = {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}
    host_reg = {"txid": h32("host-fu"), "vout": 0}
    host_pin = {"name": "id/qhost", "owner_policy": k_host_o["owner_pol"], "registration": host_reg}
    peer_reg = {"txid": h32("peer-fu"), "vout": 0}
    peer_pin = {"name": "id/peer", "owner_policy": k_peer["owner_pol"], "registration": peer_reg}
    src_reg = {"txid": h32("src-fu"), "vout": 0}
    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": src_reg}
    dst_reg = {"txid": h32("dst-fu"), "vout": 0}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": dst_reg}

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    vac_spk_h = vac_spk.hex()
    act1_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act1_spk, act1_ws = sl.compile_script_policy(act1_pol)
    act1_spk_h = act1_spk.hex()
    act2_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg2_s["pk33"])}
    act2_spk, _ = sl.compile_script_policy(act2_pol)
    act2_spk_h = act2_spk.hex()

    v = sv.Tier1Verifier(
        operator_min_depth=6,
        trusted_origin_issuer_pins=[iss_pin],
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    def make_ward_scenario(shared_2of4: bool = False, halt_mode: str = "none") -> dict:
        ch = make_chain(tip_h=750000)
        add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}})
        add_name(ch, "id/qhost", host_reg, k_host_o["owner_pol"], {"link": {"exec": k_host_r["xonly"]}})
        add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": pin_2of4 if shared_2of4 else kg1_gr["xonly"]}})
        if shared_2of4:
            add_name(ch, "id/g2", g2_reg, kg2_o["owner_pol"], {"link": {"grant": pin_2of4}})

        bseal_tx, sseal_tx, ros_tx, vac1_tx, vac2_tx, rseal_tx = [h32(x) for x in ("bs", "ss", "ros", "vac1", "vac2", "rs")]
        add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["spk"], "value_sat": 1000}})
        add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["spk"], "value_sat": 1000}})
        add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
        add_tx(ch, vac1_tx, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
        add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})
        if shared_2of4:
            add_tx(ch, vac2_tx, 748200, {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 1000}})

        disc1, disc2 = h32("d1"), h32("d2")
        q_rule = {"den": 1, "min": 2, "num": 1} if shared_2of4 else {"den": 1, "min": 1, "num": 1}
        slots_orig = [{"initial_guardian_commitment": sl.clause_commit(disc1, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac1_tx, "vout": 0}}]
        if shared_2of4:
            slots_orig.append({"initial_guardian_commitment": sl.clause_commit(disc2, g2_pin), "slot": 2, "vacant_utxo": {"txid": vac2_tx, "vout": 0}})

        w_orig_p = {
            "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
            "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
            "genesis": GENESIS,
            "guardian_policy": {
                "appointment_delay_blocks": 144,
                "arbiter_pk": ka["pk33"],
                "challenger_pk": kc["pk33"],
                "disposer_pk": kd["pk33"],
                "quorums": {"contract_assent": q_rule, "custody_change": q_rule, "effect_grant": q_rule, "routine_read": q_rule},
                "revision": 1,
                "revision_size": 2 if shared_2of4 else 1,
                "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
                "slots": slots_orig,
            },
            "issuer": iss_role_pin,
            "name_recovery": {
                "arbiter_pk": ka["pk33"],
                "delay_blocks": 144,
                "disposer_pk": kd["pk33"],
                "mode": "dual_party_delayed",
                "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
            },
            "network": "main",
            "origin_class": "agent",
            "request_sha256": h32("w-req"),
            "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
            "subject_initial_key": kw_o["xonly"],
            "type": "seallink-origin/1",
        }
        w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
        w_oid = sl.object_id(w_orig_p)
        w_atx = h32("w-atx")
        add_tx(ch, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())

        w_bnd = {
            "binding_mode": "initial",
            "genesis": GENESIS,
            "name": "id/ward1",
            "network": "main",
            "origin_id": w_oid,
            "owner_policy": kw_o["owner_pol"],
            "registration": w_reg,
            "seq": 1,
            "type": "seallink-name-binding/1",
        }
        w_bind_tx = h32("w-btx")
        ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
        add_tx(
            ch,
            w_bind_tx,
            748500,
            {},
            inputs=[w_input(ch, bseal_tx, 0, key_info=k_bs)],
            opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=w_reg["vout"]).hex(),
        )

        w_man = {
            "network": "main",
            "owner": "id/ward1",
            "providers": [{"label": "work", "provider": host_pin, "service_type": "mail"}],
            "seq": 1,
            "type": "seallink-manifest/1",
        }
        w_man_h = sl.content_addr(w_man)
        add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}, "m": {"h": w_man_h, "s": 1}}, first_h=748400, upd_h=748600)

        g1_rec_p = {
            "activation_mode": "initial",
            "active_policy": act1_pol,
            "active_vout": 1,
            "genesis": GENESIS,
            "guardian": g1_pin,
            "issuer": iss_role_pin,
            "network": "main",
            "origin_id": w_oid,
            "prev_outpoint": {"txid": vac1_tx, "vout": 0},
            "revision": 1,
            "slot": 1,
            "term": {"mode": "indefinite"},
            "type": "seallink-guardian/1",
        }
        g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
        g1_as_p = {
            "expires_at": ch["block_times"]["748700"] + 3600,
            "genesis": GENESIS,
            "issued_at": ch["block_times"]["748700"] - 60,
            "network": "main",
            "nonce": h32("g1-an"),
            "party_id": "g1",
            "party_name": "id/g1",
            "party_role": "guardian",
            "target_id": sl.object_id(g1_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        }
        g1_as_env = (
            sl.sign_envelope(g1_as_p, [sk_by_xo[pks_2of4[0]], sk_by_xo[pks_2of4[1]]], policy_pks=pks_2of4, m=2)
            if shared_2of4
            else sl.sign_envelope(g1_as_p, [kg1_gr["sk"]])
        )
        act1_tx = h32("act1")
        ch["txs"][vac1_tx]["outputs"]["0"]["spent_by_txid"] = act1_tx
        add_tx(
            ch,
            act1_tx,
            748700,
            {"1": {"script_pubkey_hex": act1_spk_h, "value_sat": 1000}},
            inputs=[{"prev_txid": vac1_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
            opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
        )

        g_recs, g_ass, disc_map = [g1_rec_env], [g1_as_env], {"1": {"salt_hex": disc1}}
        if shared_2of4:
            g2_rec_p = {
                "activation_mode": "initial",
                "active_policy": act2_pol,
                "active_vout": 1,
                "genesis": GENESIS,
                "guardian": g2_pin,
                "issuer": iss_role_pin,
                "network": "main",
                "origin_id": w_oid,
                "prev_outpoint": {"txid": vac2_tx, "vout": 0},
                "revision": 1,
                "slot": 2,
                "term": {"mode": "indefinite"},
                "type": "seallink-guardian/1",
            }
            g2_rec_env = sl.sign_envelope(g2_rec_p, [ki_cred["sk"]])
            g2_as_p = {
                "expires_at": ch["block_times"]["748700"] + 3600,
                "genesis": GENESIS,
                "issued_at": ch["block_times"]["748700"] - 60,
                "network": "main",
                "nonce": h32("g2-an"),
                "party_id": "g2",
                "party_name": "id/g2",
                "party_role": "guardian",
                "target_id": sl.object_id(g2_rec_p),
                "target_type": "seallink-guardian/1",
                "type": "seallink-assent/1",
            }
            g2_as_env = sl.sign_envelope(g2_as_p, [sk_by_xo[pks_2of4[2]], sk_by_xo[pks_2of4[3]]], policy_pks=pks_2of4, m=2)
            act2_tx = h32("act2")
            ch["txs"][vac2_tx]["outputs"]["0"]["spent_by_txid"] = act2_tx
            add_tx(
                ch,
                act2_tx,
                748700,
                {"1": {"script_pubkey_hex": act2_spk_h, "value_sat": 1000}},
                inputs=[{"prev_txid": vac2_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
                opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g2_rec_env)).hex(),
            )
            g_recs.append(g2_rec_env)
            g_ass.append(g2_as_env)
            disc_map["2"] = {"salt_hex": disc2}

        if halt_mode == "mempool":
            halt_tx = h32("halt-mp")
            ch["txs"][act1_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
            add_tx(
                ch,
                halt_tx,
                None,
                {"0": {"script_pubkey_hex": vac_spk_h, "value_sat": 900}},
                inputs=[{"prev_txid": act1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [SIG_HEX, "01", act1_ws.hex()]}],
            )

        ob = {
            "guardian_assents": g_ass,
            "guardian_records": g_recs,
            "initial_guardian_disclosures": disc_map,
            "name_binding": w_bnd,
            "name_binding_txid": w_bind_tx,
            "origin": w_orig_env,
            "origin_anchor_txid": w_atx,
        }

        w_f, w_stx, w_itx = h32("wf"), h32("wstx"), h32("witx")
        w_g_p = {
            "capabilities": [
                {
                    "action": "mail/read",
                    "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/ward1:work", "unit": "calls", "window": "term"}],
                    "target": "mailbox:id/ward1:work",
                    "where": {"folder": {"eq": "Invoices"}},
                }
            ],
            "executor": {"key": k_host_r["xonly"], "name": "id/qhost"},
            "genesis": GENESIS,
            "guardian_context": {"event_class": "effect_grant", "origin_id": w_oid, "revision": 1, "ward_name": "id/ward1"},
            "issuer": w_pin,
            "network": "main",
            "not_after_height": 755000,
            "not_before_height": 749990,
            "recent_block": bh(749990),
            "recipient": {"key": k_rec_a["xonly"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gs_s["owner_pol"], "txid": w_stx, "vout": 0}},
            "type": "seallink-grant/1",
        }
        if shared_2of4:
            d1 = sl.guardian_approval_digest(w_g_p, 1, "id/g1")
            d2 = sl.guardian_approval_digest(w_g_p, 2, "id/g2")
            w_g_env = {
                "guardian_approvals": [
                    {
                        "guardian_name": "id/g1",
                        "revision": 1,
                        "signatures": {
                            "policy": pol_2of4,
                            "sigs": [
                                {"pk": pks_2of4[0], "sig": sl.schnorr_sign(d1, sk_by_xo[pks_2of4[0]])},
                                {"pk": pks_2of4[1], "sig": sl.schnorr_sign(d1, sk_by_xo[pks_2of4[1]])},
                            ],
                        },
                        "slot": 1,
                    },
                    {
                        "guardian_name": "id/g2",
                        "revision": 1,
                        "signatures": {
                            "policy": pol_2of4,
                            "sigs": [
                                {"pk": pks_2of4[2], "sig": sl.schnorr_sign(d2, sk_by_xo[pks_2of4[2]])},
                                {"pk": pks_2of4[3], "sig": sl.schnorr_sign(d2, sk_by_xo[pks_2of4[3]])},
                            ],
                        },
                        "slot": 2,
                    },
                ],
                "payload": w_g_p,
            }
        else:
            d1 = sl.guardian_approval_digest(w_g_p, 1, "id/g1")
            w_g_env = {
                "guardian_approvals": [
                    {
                        "guardian_name": "id/g1",
                        "revision": 1,
                        "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(d1, kg1_gr["sk"])}]},
                        "slot": 1,
                    }
                ],
                "payload": w_g_p,
            }
        w_gid = sl.object_id(w_g_p)
        w_idig = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(w_g_env), "grant_id": w_gid, "type": "seallink-issuance/1"}).hex()
        add_tx(ch, w_f, 749980, {"0": {"script_pubkey_hex": k_gs_f["spk"], "spent_by_txid": w_stx, "value_sat": 10000}})
        add_tx(
            ch,
            w_stx,
            749991,
            {"0": {"script_pubkey_hex": k_gs_s["spk"], "value_sat": 546}, "1": {"script_pubkey_hex": k_gs_f["spk"], "spent_by_txid": w_itx, "value_sat": 546}},
            inputs=[sv.make_segwit_input(w_f, 0, witness_extra=[k_gs_f["pk33"]], prevout_script_pubkey_hex=k_gs_f["spk"])],
        )
        add_tx(
            ch,
            w_itx,
            749992,
            {},
            inputs=[sv.make_segwit_input(w_stx, 1, witness_extra=[k_gs_f["pk33"]], prevout_script_pubkey_hex=k_gs_f["spk"])],
            opreturn_hex=sl.encode_opreturn(0x01, w_idig).hex(),
        )

        def make_inv(tag: str) -> dict:
            return sl.sign_envelope(
                {
                    "action": "mail/read",
                    "arguments": {"folder": "Invoices", "message_id": f"m{tag}"},
                    "executor": {"key": k_host_r["xonly"], "name": "id/qhost"},
                    "exp": ch["now"] + 300,
                    "genesis": GENESIS,
                    "iat": ch["now"],
                    "network": "main",
                    "nonce": h32(f"inv-n-{tag}"),
                    "proof_path": [{"grant_id": w_gid, "issuance_txid": w_itx}],
                    "target": "mailbox:id/ward1:work",
                    "type": "seallink-invocation/1",
                },
                [k_rec_a["sk"]],
            )

        ecfg = {
            "actions": ["mail/read"],
            "key": k_host_r["xonly"],
            "mailbox_bindings": {"mailbox:id/ward1:work": {"origin_id": w_oid}},
            "name": "id/qhost",
            "pin": host_pin,
        }
        return {
            "ch": ch,
            "ob": ob,
            "bundle": {"grants": [w_g_env], "manifests": {w_man_h: w_man}, "origin_bundle": ob},
            "make_inv": make_inv,
            "ecfg": ecfg,
            "w_oid": w_oid,
            "w_gid": w_gid,
            "w_itx": w_itx,
            "w_g_env": w_g_env,
            "w_man_h": w_man_h,
            "w_man": w_man,
            "sseal_tx": sseal_tx,
            "act1_tx": act1_tx,
        }

    # ==================================================================
    # (A) Two-pass journal=None eviction resurrection (H3-06 #2A)
    # ==================================================================
    sc0 = make_ward_scenario(halt_mode="none")
    sc_mp = make_ward_scenario(halt_mode="mempool")

    # Negative control: unhalted Slot 1 -> ADMIT on both admit_and_reserve and verify_statement
    j_ctrl, _ = make_journal("ctrl")
    r_ctrl_ar = v.admit_and_reserve(sc0["make_inv"]("ctrl"), sc0["bundle"], to_cv(sc0["ch"]), j_ctrl, sc0["ecfg"], actual_message_meta={"folder": "Invoices"})
    st_p = {
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": sc0["w_oid"], "revision": 1, "ward_name": "id/ward1"},
        "issuer": w_pin,
        "network": "main",
        "not_after": sc0["ch"]["now"] + 3600,
        "not_before": sc0["ch"]["now"] - 60,
        "seq": 1,
        "statement_kind": "identity-link",
        "subject": {"peer": peer_pin, "relation": "contact"},
        "type": "seallink-statement/1",
    }
    st_dig = sl.guardian_approval_digest(st_p, 1, "id/g1")
    st_env = {
        "guardian_approvals": [
            {
                "guardian_name": "id/g1",
                "revision": 1,
                "signatures": {"policy": {"m": 1, "pks": [kg1_gr["xonly"]]}, "sigs": [{"pk": kg1_gr["xonly"], "sig": sl.schnorr_sign(st_dig, kg1_gr["sk"])}]},
                "slot": 1,
            }
        ],
        "payload": st_p,
    }
    r_ctrl_st = v.verify_statement(st_env, to_cv(sc0["ch"]), origin_bundle=sc0["ob"])
    print(f"(A) NEG_CTRL (unhalted Slot 1): admit_and_reserve={r_ctrl_ar.verdict}, verify_statement={r_ctrl_st.verdict}")
    assert r_ctrl_ar.verdict == "ADMIT" and r_ctrl_st.verdict == "ADMIT"

    # Exploit A1: admit_and_reserve during mempool halt writes 0 closures -> ADMIT after eviction on SAME journal
    j_ar, ew_ar = make_journal("a-ar")
    r_ar_mp = v.admit_and_reserve(sc_mp["make_inv"]("a1"), sc_mp["bundle"], to_cv(sc_mp["ch"]), j_ar, sc_mp["ecfg"], actual_message_meta={"folder": "Invoices"})
    closures_ar_mp, ew_ar_mp = len(j_ar.closures), ew_ar["pos"]
    r_ar_ev = v.admit_and_reserve(sc0["make_inv"]("a2"), sc0["bundle"], to_cv(sc0["ch"]), j_ar, sc0["ecfg"], actual_message_meta={"folder": "Invoices"})
    print(
        f"(A) EXPLOIT admit_and_reserve: during_mp=({r_ar_mp.verdict}/{r_ar_mp.refusal_code}, closures={closures_ar_mp}, ew={ew_ar_mp}) "
        f"-> after_evict=({r_ar_ev.verdict}/{r_ar_ev.refusal_code})"
    )
    assert r_ar_mp.verdict == "REFUSE" and r_ar_mp.refusal_code == "GUARDIAN_INACTIVE"
    assert closures_ar_mp == 0 and ew_ar_mp == 0
    assert r_ar_ev.verdict == "ADMIT"

    # Exploit A2: verify_statement during mempool halt writes 0 closures -> ADMIT after eviction on SAME journal
    j_st, ew_st = make_journal("a-st")
    r_st_mp = v.verify_statement(st_env, to_cv(sc_mp["ch"]), journal=j_st, origin_bundle=sc_mp["ob"])
    closures_st_mp, ew_st_mp = len(j_st.closures), ew_st["pos"]
    r_st_ev = v.verify_statement(st_env, to_cv(sc0["ch"]), journal=j_st, origin_bundle=sc0["ob"])
    print(
        f"(A) EXPLOIT verify_statement:  during_mp=({r_st_mp.verdict}/{r_st_mp.refusal_code}, closures={closures_st_mp}, ew={ew_st_mp}) "
        f"-> after_evict=({r_st_ev.verdict}/{r_st_ev.refusal_code})"
    )
    assert r_st_mp.verdict == "REFUSE" and r_st_mp.refusal_code == "GUARDIAN_INACTIVE"
    assert closures_st_mp == 0 and ew_st_mp == 0
    assert r_st_ev.verdict == "ADMIT"

    # Control A3: When closure IS persisted via verify_origin_and_status, verify_statement blocks resurrection after eviction
    j_pre, _ = make_journal("a-pre")
    v.verify_origin_and_status(sc_mp["ob"], to_cv(sc_mp["ch"]), journal=j_pre)
    assert len(j_pre.closures) == 1
    r_st_pre = v.verify_statement(st_env, to_cv(sc0["ch"]), journal=j_pre, origin_bundle=sc0["ob"])
    print(f"(A) CTRL    verify_statement WITH pre-persisted closure after eviction: {r_st_pre.verdict}/{r_st_pre.refusal_code}")
    assert r_st_pre.verdict == "REFUSE" and r_st_pre.refusal_code == "GUARDIAN_INACTIVE"

    # ==================================================================
    # (B) verify_migration(mode="activate") (L18613) pre-auth journal/CAS writes
    # ==================================================================
    def build_migration_fixture(sc: dict) -> tuple[dict, dict, dict, dict, dict, dict, dict]:
        ch_m = copy.deepcopy(sc["ch"])
        s_man = {
            "network": "main",
            "owner": "id/src",
            "seq": 1,
            "service": {
                "actions": ["mail/read"],
                "endpoint": "https://src.example.com/sl",
                "receipt_key": k_src_r["xonly"],
                "service_type": "mail",
                "tls_spki_sha256": h32("stls"),
            },
            "type": "seallink-manifest/1",
        }
        d_man = {
            "network": "main",
            "owner": "id/dst",
            "seq": 1,
            "service": {
                "actions": ["mail/read"],
                "endpoint": "https://dst.example.com/sl",
                "receipt_key": k_dst_r["xonly"],
                "service_type": "mail",
                "tls_spki_sha256": h32("dtls"),
            },
            "type": "seallink-manifest/1",
        }
        w_man_m = {
            "network": "main",
            "owner": "id/ward1",
            "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}],
            "seq": 1,
            "type": "seallink-manifest/1",
        }
        s_man_sha = sl.sha256(sl.jcs_encode(s_man)).hex()
        d_man_sha = sl.sha256(sl.jcs_encode(d_man)).hex()
        w_man_sha = sl.sha256(sl.jcs_encode(w_man_m)).hex()
        add_name(ch_m, "id/src", src_reg, k_src_o["owner_pol"], {"m": {"h": s_man_sha, "s": 1}})
        add_name(ch_m, "id/dst", dst_reg, k_dst_o["owner_pol"], {"m": {"h": d_man_sha, "s": 1}})
        add_name(ch_m, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": sc["w_oid"]}, "m": {"h": w_man_sha, "s": 1}}, first_h=748400, upd_h=748600)

        mid = h32("mig-1")
        inv_d = {"holder_name": "id/ward1", "items": [], "label": "inbox", "migration_id": mid, "service_type": "mail"}
        inv_sha = sl.sha256(sl.jcs_encode(inv_d)).hex()
        mig_p = {
            "dest_executor": dst_pin,
            "genesis": GENESIS,
            "holder": w_pin,
            "inventory_sha256": inv_sha,
            "issued_at": ch_m["now"] - 60,
            "journal_commitment": h32("mig-jc"),
            "journal_pos": 1,
            "label": "inbox",
            "migration_id": mid,
            "network": "main",
            "outstanding_exposure": [],
            "service_type": "mail",
            "source_executor": src_pin,
            "type": "seallink-migration/1",
        }
        mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
        f_stmt = sl.sign_envelope(
            {
                "genesis": GENESIS,
                "issuer": src_pin,
                "network": "main",
                "not_after": ch_m["now"] + 3600,
                "not_before": ch_m["now"] - 60,
                "seq": 1,
                "statement_kind": "migration-fence",
                "subject": {
                    "dest_executor": dst_pin,
                    "holder": w_pin,
                    "inventory_sha256": inv_sha,
                    "migration_id": mid,
                    "predecessor_grant_seals": [],
                    "source_journal_commitment": mig_p["journal_commitment"],
                    "source_journal_pos": 1,
                },
                "type": "seallink-statement/1",
            },
            [k_src_r["sk"]],
        )
        eb = {
            "fencing_statement": f_stmt,
            "inventory": inv_d,
            "source_journal_commitment": mig_p["journal_commitment"],
            "source_journal_pos": 1,
        }
        manifests = {
            s_man_sha: s_man,
            d_man_sha: d_man,
            w_man_sha: w_man_m,
            "id/src": s_man,
            "id/dst": d_man,
            "id/ward1": w_man_m,
        }
        return ch_m, mig_p, mig_env, eb, manifests, copy.deepcopy(sc["ob"]), sc

    # (B1) H3-06 #2C: Ward guardian mempool halt + forged k_evil guardian-envelope holder_assent + dest_accept_stmt=None
    ch_b1, mig_p1, mig_env1, eb1, mans1, ob_b1, _ = build_migration_fixture(sc_mp)
    ha_ward_p = {
        "expires_at": ch_b1["now"] + 3600,
        "genesis": GENESIS,
        "guardian_context": {"event_class": "custody_change", "origin_id": sc_mp["w_oid"], "revision": 1, "ward_name": "id/ward1"},
        "issued_at": ch_b1["now"] - 60,
        "network": "main",
        "nonce": h32("b1-han"),
        "party_id": "holder",
        "party_name": "id/ward1",
        "party_role": "holder",
        "target_id": sl.object_id(mig_p1),
        "target_type": "seallink-migration/1",
        "type": "seallink-assent/1",
    }
    ha_ward_dig = sl.guardian_approval_digest(ha_ward_p, 1, "id/g1")
    ha_evil_ward = {
        "guardian_approvals": [
            {
                "guardian_name": "id/g1",
                "revision": 1,
                "signatures": {
                    "policy": {"m": 1, "pks": [k_evil["xonly"]]},
                    "sigs": [{"pk": k_evil["xonly"], "sig": sl.schnorr_sign(ha_ward_dig, k_evil["sk"])}],
                },
                "slot": 1,
            }
        ],
        "payload": ha_ward_p,
    }
    j_b1, ew_b1 = make_journal("b1-seal-spent")
    r_b1 = v.verify_migration(
        mig_env1,
        eb1,
        j_b1,
        to_cv(ch_b1),
        presented_manifests=mans1,
        holder_assent=ha_evil_ward,
        dest_accept_stmt=None,
        origin_bundle=ob_b1,
        mode="activate",
        local_executor_pin=dst_pin,
    )
    c_b1 = next(iter(j_b1.closures.values())) if j_b1.closures else None
    print(
        f"(B1) EXPLOIT verify_migration ward mempool halt + FORGED k_evil + dest_accept=None: "
        f"{r_b1.verdict}/{r_b1.refusal_code}, j.pos={j_b1.pos}, ew.pos={ew_b1['pos']}, cause={c_b1['cause'] if c_b1 else None}"
    )
    assert r_b1.verdict == "REFUSE" and r_b1.refusal_code == "GUARDIAN_INACTIVE"
    assert j_b1.pos == 1 and ew_b1["pos"] == 1 and c_b1 is not None and c_b1["cause"] == "SEAL_SPENT"

    # (B1) Negative control: unhalted Slot 1 with identical forged k_evil holder_assent + dest_accept_stmt=None -> 0 writes
    ch_b1_nc, _, _, _, _, ob_b1_nc, _ = build_migration_fixture(sc0)
    j_b1_nc, ew_b1_nc = make_journal("b1-nc")
    r_b1_nc = v.verify_migration(
        mig_env1,
        eb1,
        j_b1_nc,
        to_cv(ch_b1_nc),
        presented_manifests=mans1,
        holder_assent=ha_evil_ward,
        dest_accept_stmt=None,
        origin_bundle=ob_b1_nc,
        mode="activate",
        local_executor_pin=dst_pin,
    )
    print(f"(B1) NEG_CTRL verify_migration unhalted Slot 1 + FORGED k_evil: {r_b1_nc.verdict}/{r_b1_nc.refusal_code}, j.pos={j_b1_nc.pos}, ew.pos={ew_b1_nc['pos']}")
    assert r_b1_nc.verdict == "REFUSE" and j_b1_nc.pos == 0 and ew_b1_nc["pos"] == 0 and len(j_b1_nc.closures) == 0

    # (B2) NEW-S5-04: Ended-origin holder + forged k_evil standard holder_assent + dest_accept_stmt=None
    ch_b2, mig_p2, mig_env2, eb2, mans2, ob_b2, _ = build_migration_fixture(sc0)
    end_p = {
        "type": "seallink-end/1",
        "network": "main",
        "genesis": GENESIS,
        "origin_id": sc0["w_oid"],
        "issuer": iss_role_pin,
        "status_prev_outpoint": {"txid": sc0["sseal_tx"], "vout": 0},
        "reason": "dematerialization",
        "basis_sha256": h32("end-basis"),
        "issued_at": ch_b2["now"] - 120,
    }
    end_rec = sl.sign_envelope(end_p, [ki_cred["sk"]])
    end_sp_tx = h32("end-sp-tx")
    ch_b2["txs"][sc0["sseal_tx"]]["outputs"]["0"]["spent_by_txid"] = end_sp_tx
    add_tx(
        ch_b2,
        end_sp_tx,
        749990,
        {},
        inputs=[w_input(ch_b2, sc0["sseal_tx"], 0, key_info=k_ss)],
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(end_rec), 0x00).hex(),
    )
    ob_b2["end_record"] = end_rec
    ha_evil_std = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": GENESIS,
            "target_type": "seallink-migration/1",
            "target_id": sl.object_id(mig_p2),
            "party_id": "holder",
            "party_name": "id/ward1",
            "party_role": "holder",
            "issued_at": ch_b2["now"] - 20,
            "expires_at": ch_b2["now"] + 3600,
            "nonce": h32("b2-han"),
        },
        [k_evil["sk"]],
    )
    j_b2, ew_b2 = make_journal("b2-subj-ended")
    r_b2 = v.verify_migration(
        mig_env2,
        eb2,
        j_b2,
        to_cv(ch_b2),
        presented_manifests=mans2,
        holder_assent=ha_evil_std,
        dest_accept_stmt=None,
        origin_bundle=ob_b2,
        mode="activate",
        local_executor_pin=dst_pin,
    )
    c_b2 = next(iter(j_b2.closures.values())) if j_b2.closures else None
    print(
        f"(B2) EXPLOIT NEW-S5-04 verify_migration ended-origin + FORGED k_evil + dest_accept=None: "
        f"{r_b2.verdict}/{r_b2.refusal_code}, j.pos={j_b2.pos}, ew.pos={ew_b2['pos']}, cause={c_b2['cause'] if c_b2 else None}"
    )
    assert r_b2.verdict == "REFUSE" and r_b2.refusal_code == "SUBJECT_ENDED"
    assert j_b2.pos == 1 and ew_b2["pos"] == 1 and c_b2 is not None and c_b2["cause"] == "SUBJECT_ENDED"

    # (B2) Negative control: unspent status_seal with identical forged k_evil holder_assent + dest_accept_stmt=None -> 0 writes
    ch_b2_nc = copy.deepcopy(ch_b2)
    ch_b2_nc["txs"][sc0["sseal_tx"]]["outputs"]["0"].pop("spent_by_txid", None)
    j_b2_nc, ew_b2_nc = make_journal("b2-nc")
    r_b2_nc = v.verify_migration(
        mig_env2,
        eb2,
        j_b2_nc,
        to_cv(ch_b2_nc),
        presented_manifests=mans2,
        holder_assent=ha_evil_std,
        dest_accept_stmt=None,
        origin_bundle=ob_b2,
        mode="activate",
        local_executor_pin=dst_pin,
    )
    print(
        f"(B2) NEG_CTRL NEW-S5-04 unspent status_seal + FORGED k_evil: "
        f"{r_b2_nc.verdict}/{r_b2_nc.refusal_code}, j.pos={j_b2_nc.pos}, ew.pos={ew_b2_nc['pos']}"
    )
    assert r_b2_nc.verdict == "REFUSE" and r_b2_nc.refusal_code == "WARD_AUTONOMOUS_FORBIDDEN"
    assert j_b2_nc.pos == 0 and ew_b2_nc["pos"] == 0 and len(j_b2_nc.closures) == 0

    # ==================================================================
    # (C) Shared 2-of-4 link.grant across 2 guardian slots (H3-06 #3)
    # ==================================================================
    sc_sh = make_ward_scenario(shared_2of4=True, halt_mode="none")
    j_sh, _ = make_journal("c-shared")
    r_sh = v.admit_and_reserve(
        sc_sh["make_inv"]("sh"),
        sc_sh["bundle"],
        to_cv(sc_sh["ch"]),
        j_sh,
        sc_sh["ecfg"],
        actual_message_meta={"folder": "Invoices"},
    )
    print(f"(C) EXPLOIT  shared 2-of-4 across 2 slots (disjoint {{k1,k2}} & {{k3,k4}}): {r_sh.verdict}/{r_sh.refusal_code}")
    assert r_sh.verdict == "ADMIT"

    # Negative control: overlapping signer pk {k1,k2} & {k2,k3} -> REFUSE GUARDIAN_INACTIVE
    w_g_ov = copy.deepcopy(sc_sh["w_g_env"])
    d2_ov = sl.guardian_approval_digest(w_g_ov["payload"], 2, "id/g2")
    w_g_ov["guardian_approvals"][1]["signatures"]["sigs"] = [
        {"pk": pks_2of4[1], "sig": sl.schnorr_sign(d2_ov, sk_by_xo[pks_2of4[1]])},
        {"pk": pks_2of4[2], "sig": sl.schnorr_sign(d2_ov, sk_by_xo[pks_2of4[2]])},
    ]
    ch_ov = copy.deepcopy(sc_sh["ch"])
    ch_ov["txs"][sc_sh["w_itx"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(
        0x01,
        sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(w_g_ov), "grant_id": sc_sh["w_gid"], "type": "seallink-issuance/1"}).hex(),
    ).hex()
    b_ov = {"grants": [w_g_ov], "manifests": {sc_sh["w_man_h"]: sc_sh["w_man"]}, "origin_bundle": sc_sh["ob"]}
    j_ov, _ = make_journal("c-overlap")
    r_ov = v.admit_and_reserve(
        sc_sh["make_inv"]("ov"),
        b_ov,
        to_cv(ch_ov),
        j_ov,
        sc_sh["ecfg"],
        actual_message_meta={"folder": "Invoices"},
    )
    print(f"(C) NEG_CTRL overlapping signer pk ({{k1,k2}} & {{k2,k3}}): {r_ov.verdict}/{r_ov.refusal_code}")
    assert r_ov.verdict == "REFUSE" and r_ov.refusal_code == "GUARDIAN_INACTIVE"

    print("PASS: poc_20_guardian_eviction_and_migration_preauth")


if __name__ == "__main__":
    main()
