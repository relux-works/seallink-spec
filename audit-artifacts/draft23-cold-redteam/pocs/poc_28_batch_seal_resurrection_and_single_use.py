#!/usr/bin/env python3
"""
PoC F-28 (NEW-S5-01 Class I HIGH + H5-02 Class II MEDIUM):
0x02 Batch Shared Revocable Seal Resurrection & single_use Branch-1 Eviction Spec Gap.

Demonstrates against unmodified tools/seallink_verifier.py + tools/seallink_ref.py:
  (a) NEW-S5-01 (Class I HIGH): 0x02 batch shared revocable seal resurrection
      (seallink_verifier.py:16680-16682 vs Step 6 L16208-16215).
      Two revocable grants G1, G2 anchored in ONE 0x02 batch tx share revocable
      seal (tx_sh, 0) + linkage (tx_sh, 1).
        1. Spend (tx_sh, 0) in mempool -> G1 refuses SEAL_SPENT, writing ONLY
           subject_kind="grant" (grant:G1) and NOT subject_kind="seal".
        2. Evict the mempool spend -> G1 refuses GRANT_CLOSED (negative control),
           while sibling G2 returns ADMIT on the exact same FencedJournal!
        3. Contrast control: if a subject_kind="seal" closure IS present for
           (tx_sh, 0), Step 6 refuses G2 with SEAL_SPENT.
  (b) H5-02 (Class II MEDIUM): single_use branch-1 mempool eviction spec gap
      (seallink_verifier.py:2864-2867 vs SPEC-02:307 & SPEC-06:148,164).
        1. Mempool branch-1 spend (selector="01") -> REFUSE SEAL_SPENT; Python
           defends by recording subject_kind="grant" (grant:G_su).
        2. After eviction + confirmed branch-0 0x11 (selector="") on the same
           journal -> REFUSE GRANT_CLOSED (vs fresh journal neg control -> ADMIT).
        3. Clean-room divergence: writing subject_kind="seal" per SPEC-02:307 /
           SPEC-06:164 causes Step 6 (SPEC-06:148 / L16208) to skip "seal"
           closures for single_use grants -> ADMIT (resurrects revoked grant!).
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def main() -> None:
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    tip_h = 750000
    now = 1770000000

    def kp(seed: str) -> dict:
        sk = sl.deterministic_privkey(f"poc28:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def h32(label: str) -> str:
        return sl.sha256(f"poc28:{label}".encode()).hex()

    def bh(h: int) -> str:
        return h32(f"blk-{h}")

    def make_chain() -> dict:
        blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
        btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
        fk = kp("funder")
        ftx = h32("fund-tx")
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
            "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True}],
            "blocks": blks,
            "block_times": btimes,
            "names": {},
            "txs": {
                ftx: {
                    "block_hash": bh(tip_h - 2500),
                    "block_time": btimes[str(tip_h - 2500)],
                    "confirmed_height": tip_h - 2500,
                    "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
                }
            },
            "_ftx": ftx,
            "_fk": fk,
        }

    def w_in(ch: dict, prev_txid: str | None = None, prev_vout: int = 0, key_info: dict | None = None) -> dict:
        ptx = prev_txid or ch["_ftx"]
        ki = key_info or ch["_fk"]
        return sv.make_segwit_input(
            ptx,
            prev_vout,
            sighash=0x01,
            witness_extra=[ki["pk33"]],
            prevout_script_pubkey_hex=ki["p2wpkh_spk"],
        )

    def add_tx(ch: dict, txid: str, h: int | None, outputs: dict, inputs: list | None = None, opreturn_hex: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opreturn_hex is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
        tx = {"inputs": inputs if inputs is not None else [w_in(ch)], "outputs": outs}
        if h is not None:
            tx["block_hash"] = bh(h)
            tx["block_time"] = ch["block_times"][str(h)]
            tx["confirmed_height"] = h
        ch["txs"][txid] = tx

    def add_name(ch: dict, name: str, reg: dict, owner_pol: dict, val_obj: dict, first_h: int = 748000, upd_h: int = 749000) -> dict:
        rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = bh(uh)
                u["block_time"] = ch["block_times"][str(uh)]
        ch["names"][name] = rec
        return rec

    def cv(ch: dict) -> sv.ChainView:
        return sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})

    def anchor_grant(ch: dict, ge: dict, seal_txid: str, k_link: dict, h_a: int = tip_h - 10) -> str:
        gp = ge["payload"]
        prep = {
            "genesis": gp["genesis"],
            "grant_content_addr": sl.content_addr(ge),
            "grant_id": sl.object_id(gp),
            "type": "seallink-issuance/1",
        }
        dig = sl.signing_digest(prep).hex()
        tx_a = h32(f"anc-{sl.object_id(gp)}")
        add_tx(
            ch,
            tx_a,
            h_a,
            {},
            inputs=[w_in(ch), w_in(ch, seal_txid, 1, k_link)],
            opreturn_hex=sl.encode_opreturn(0x01, dig, 0x00).hex(),
        )
        return tx_a

    ver = sv.Tier1Verifier(pinned_network="main", pinned_genesis=genesis, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = make_chain()

    k_vic_own, k_vic_gr = kp("vic-own"), kp("vic-gr")
    k_exec_own, k_exec_rcpt = kp("exec-own"), kp("exec-rcpt")
    k_link = kp("link")
    vic_reg = {"txid": h32("vic-reg"), "vout": 0}
    exec_reg = {"txid": h32("exec-reg"), "vout": 0}

    exec_cfg = {
        "name": "id/mail-host",
        "key": k_exec_rcpt["xonly"],
        "pin": {"name": "id/mail-host", "owner_policy": k_exec_own["owner_pol"], "registration": exec_reg},
        "mailbox_bindings": {"mailbox:id/victim:primary": {"name": "id/victim", "registration": vic_reg}},
    }
    vic_man = {
        "network": "main",
        "owner": "id/victim",
        "seq": 1,
        "providers": [{"label": "primary", "provider": exec_cfg["pin"], "service_type": "mail"}],
        "type": "seallink-manifest/1",
    }
    add_name(
        ch,
        "id/victim",
        vic_reg,
        k_vic_own["owner_pol"],
        {"link": {"grant": k_vic_gr["xonly"]}, "m": {"h": sl.content_addr(vic_man), "s": 1}},
    )
    add_name(ch, "id/mail-host", exec_reg, k_exec_own["owner_pol"], {})

    # -------------------------------------------------------------------------
    # (a) NEW-S5-01: 0x02 batch shared revocable seal resurrection across G1 -> G2
    # -------------------------------------------------------------------------
    k_sh = kp("shared-rev-seal")
    tx_sh = h32("tx-shared-rev-seal")
    add_tx(
        ch,
        tx_sh,
        tip_h - 15,
        {
            "0": {"script_pubkey_hex": k_sh["p2wpkh_spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_link["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    k_rcpt_sh = kp("rcpt-sh")
    sh_grants, sh_digs = [], []
    for i in range(2):
        gp_s = {
            "capabilities": [{"action": "mail/read", "target": "mailbox:id/victim:primary"}],
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "genesis": genesis,
            "issuer": {
                "name": "id/victim",
                "owner_policy": k_vic_own["owner_pol"],
                "registration": vic_reg,
                "role_policy": {"m": 1, "pks": [k_vic_gr["xonly"]]},
            },
            "network": "main",
            "not_after_height": tip_h + 100 + i,
            "not_before_height": tip_h - 10,
            "recent_block": bh(tip_h - 20),
            "recipient": {"key": k_rcpt_sh["xonly"], "mode": "key"},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": k_sh["owner_pol"], "txid": tx_sh, "vout": 0},
            },
            "type": "seallink-grant/1",
        }
        ge_s = sl.sign_envelope(gp_s, [k_vic_gr["sk"]])
        sh_grants.append(ge_s)
        prep_s = {
            "genesis": genesis,
            "grant_content_addr": sl.content_addr(ge_s),
            "grant_id": sl.object_id(gp_s),
            "type": "seallink-issuance/1",
        }
        sh_digs.append(sl.signing_digest(prep_s).hex())

    g1_id = sl.object_id(sh_grants[0]["payload"])
    g2_id = sl.object_id(sh_grants[1]["payload"])
    root_sh, proofs_sh = sl.build_merkle_tree(sh_digs)
    tx_ash = h32("tx-ash-batch")
    add_tx(
        ch,
        tx_ash,
        tip_h - 10,
        {},
        inputs=[w_in(ch), w_in(ch, tx_sh, 1, k_link)],
        opreturn_hex=sl.encode_opreturn(0x02, root_sh, 0x00).hex(),
    )

    # Spend shared seal (tx_sh, 0) in mempool
    ch_sh_mp = copy.deepcopy(ch)
    tx_sh_rev = h32("tx-sh-rev-mp")
    add_tx(
        ch_sh_mp,
        tx_sh_rev,
        None,
        {"0": {"script_pubkey_hex": k_sh["p2wpkh_spk"], "value_sat": 500}},
        inputs=[w_in(ch, tx_sh, 0, k_sh)],
    )
    ch_sh_mp["txs"][tx_sh]["outputs"]["0"]["spent_by_txid"] = tx_sh_rev

    j_sh = sv.FencedJournal(h32("j-sh"), chain_scope=("main", genesis))
    inv_g1 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "g1"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-sh-1"),
            "proof_path": [{"batch_proof": proofs_sh[sh_digs[0]], "grant_id": g1_id, "issuance_txid": tx_ash}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_rcpt_sh["sk"]],
    )
    r_g1_mp = ver.admit_and_reserve(inv_g1, {"grants": [sh_grants[0]], "manifests": {"id/victim": vic_man}}, cv(ch_sh_mp), j_sh, exec_cfg)
    sh_closures = [(val["subject"]["subject_kind"], val["subject"].get("subject_id")) for val in j_sh.closures.values()]
    print(f"[a-1] G1 during mempool spend: {r_g1_mp.verdict} {r_g1_mp.refusal_code} closures={sh_closures}")
    assert r_g1_mp.verdict == "REFUSE" and r_g1_mp.refusal_code == "SEAL_SPENT"
    assert sh_closures == [("grant", g1_id)], f"Expected ONLY grant:G1 closure (no seal closure), got {sh_closures}"

    # Evict mempool spend (unspent chain view cv(ch)) on the EXACT same FencedJournal j_sh
    inv_g1_retry = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "g1b"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-sh-1b"),
            "proof_path": [{"batch_proof": proofs_sh[sh_digs[0]], "grant_id": g1_id, "issuance_txid": tx_ash}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_rcpt_sh["sk"]],
    )
    r_g1_after = ver.admit_and_reserve(inv_g1_retry, {"grants": [sh_grants[0]], "manifests": {"id/victim": vic_man}}, cv(ch), j_sh, exec_cfg)
    print(f"[a-neg] G1 after eviction (same journal): {r_g1_after.verdict} {r_g1_after.refusal_code}")
    assert r_g1_after.verdict == "REFUSE" and r_g1_after.refusal_code == "GRANT_CLOSED"

    inv_g2 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "g2"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-sh-2"),
            "proof_path": [{"batch_proof": proofs_sh[sh_digs[1]], "grant_id": g2_id, "issuance_txid": tx_ash}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_rcpt_sh["sk"]],
    )
    r_g2_resurrect = ver.admit_and_reserve(inv_g2, {"grants": [sh_grants[1]], "manifests": {"id/victim": vic_man}}, cv(ch), j_sh, exec_cfg)
    print(f"[a-exploit] Sibling G2 sharing SAME spent seal after eviction (same journal): {r_g2_resurrect.verdict} {r_g2_resurrect.refusal_code}")
    assert r_g2_resurrect.verdict == "ADMIT" and r_g2_resurrect.refusal_code is None

    # Contrast control: if a subject_kind="seal" closure HAD been written, Step 6 blocks G2!
    j_sh_fixed = sv.FencedJournal(h32("j-sh-fixed"), chain_scope=("main", genesis))
    j_sh_fixed.record_closure(
        {"outpoint": {"txid": tx_sh, "vout": 0}, "subject_kind": "seal"},
        "SEAL_SPENT",
        observed_at=now - 5,
        spend_txid=tx_sh_rev,
    )
    r_g2_blocked = ver.admit_and_reserve(inv_g2, {"grants": [sh_grants[1]], "manifests": {"id/victim": vic_man}}, cv(ch), j_sh_fixed, exec_cfg)
    print(f"[a-ctrl] G2 when journal records subject_kind='seal' closure: {r_g2_blocked.verdict} {r_g2_blocked.refusal_code}")
    assert r_g2_blocked.verdict == "REFUSE" and r_g2_blocked.refusal_code == "SEAL_SPENT"

    # -------------------------------------------------------------------------
    # (b) H5-02 (Class II MEDIUM): single_use branch-1 mempool eviction
    # -------------------------------------------------------------------------
    k_su_iss, k_su_grt = kp("su-iss"), kp("su-grt")
    su_pol = {
        "kind": "branch",
        "keys": {"grantee": k_su_grt["pk33"], "issuer": k_su_iss["pk33"]},
        "template": "single_use_1_of_2",
    }
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    tx_su_s = h32("tx-su-seal")
    add_tx(
        ch,
        tx_su_s,
        tip_h - 15,
        {
            "0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 1000},
            "1": {"script_pubkey_hex": k_link["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    gp_su = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/victim:primary"}],
        "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
        "genesis": genesis,
        "issuer": {
            "name": "id/victim",
            "owner_policy": k_vic_own["owner_pol"],
            "registration": vic_reg,
            "role_policy": {"m": 1, "pks": [k_vic_gr["xonly"]]},
        },
        "network": "main",
        "not_after_height": tip_h + 100,
        "not_before_height": tip_h - 10,
        "recent_block": bh(tip_h - 20),
        "recipient": {"key": k_su_grt["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "single_use",
            "mode": "seal",
            "seal": {"script_policy": su_pol, "txid": tx_su_s, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    ge_su = sl.sign_envelope(gp_su, [k_vic_gr["sk"]])
    gid_su = sl.object_id(gp_su)
    tx_su_a = anchor_grant(ch, ge_su, tx_su_s, k_link)

    inv_su = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "su1"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-su-1"),
            "proof_path": [{"grant_id": gid_su, "issuance_txid": tx_su_a}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_su_grt["sk"]],
    )
    inv_su_caddr = sl.content_addr(inv_su)

    # Mempool branch-1 (selector="01", issuer revocation)
    ch_su_mp = copy.deepcopy(ch)
    tx_b1 = h32("tx-su-b1")
    add_tx(
        ch_su_mp,
        tx_b1,
        None,
        {"0": {"script_pubkey_hex": k_su_iss["p2wpkh_spk"], "value_sat": 500}},
        inputs=[sv.make_segwit_input(tx_su_s, 0, witness_extra=["01", su_ws.hex()], prevout_script_pubkey_hex=su_spk.hex())],
    )
    ch_su_mp["txs"][tx_su_s]["outputs"]["0"]["spent_by_txid"] = tx_b1

    j_su = sv.FencedJournal(h32("j-su"), chain_scope=("main", genesis))
    r_su_1 = ver.admit_and_reserve(inv_su, {"grants": [ge_su], "manifests": {"id/victim": vic_man}}, cv(ch_su_mp), j_su, exec_cfg)
    su_closure_subj = list(j_su.closures.values())[0]["subject"]
    print(f"[b-py-1] single_use branch-1 mempool: {r_su_1.verdict} {r_su_1.refusal_code} closure={su_closure_subj}")
    assert r_su_1.verdict == "REFUSE" and r_su_1.refusal_code == "SEAL_SPENT"
    assert su_closure_subj == {"subject_id": gid_su, "subject_kind": "grant"}

    # Evict branch-1 spend and confirm grantee branch-0 0x11 spend (selector="")
    ch_su_b0 = copy.deepcopy(ch)
    tx_b0 = h32("tx-su-b0")
    add_tx(
        ch_su_b0,
        tx_b0,
        tip_h - 1,
        {},
        inputs=[sv.make_segwit_input(tx_su_s, 0, witness_extra=["", su_ws.hex()], prevout_script_pubkey_hex=su_spk.hex())],
        opreturn_hex=sl.encode_opreturn(0x11, inv_su_caddr, 0x00).hex(),
    )
    ch_su_b0["txs"][tx_su_s]["outputs"]["0"]["spent_by_txid"] = tx_b0

    r_su_2 = ver.admit_and_reserve(
        inv_su, {"grants": [ge_su], "manifests": {"id/victim": vic_man}}, cv(ch_su_b0), j_su, exec_cfg, use_txid=tx_b0
    )
    print(f"[b-py-defended] After eviction + confirmed branch-0 0x11 (Python grant closure): {r_su_2.verdict} {r_su_2.refusal_code}")
    assert r_su_2.verdict == "REFUSE" and r_su_2.refusal_code == "GRANT_CLOSED"

    j_su_fresh = sv.FencedJournal(h32("j-su-fresh"), chain_scope=("main", genesis))
    r_su_fresh = ver.admit_and_reserve(
        inv_su, {"grants": [ge_su], "manifests": {"id/victim": vic_man}}, cv(ch_su_b0), j_su_fresh, exec_cfg, use_txid=tx_b0
    )
    print(f"[b-neg] Fresh journal with confirmed branch-0 0x11: {r_su_fresh.verdict} {r_su_fresh.refusal_code}")
    assert r_su_fresh.verdict == "ADMIT" and r_su_fresh.refusal_code is None

    # Clean-room divergence: recording branch-1 spend as subject_kind="seal" (SPEC-02:307 / SPEC-06:164)
    # is explicitly skipped at Step 6 (SPEC-06:148 / seallink_verifier.py:16208) -> RESURRECTION!
    j_su_cleanroom = sv.FencedJournal(h32("j-su-cleanroom"), chain_scope=("main", genesis))
    j_su_cleanroom.record_closure(
        {"outpoint": {"txid": tx_su_s, "vout": 0}, "subject_kind": "seal"},
        "SEAL_SPENT",
        observed_at=now - 5,
        spend_txid=tx_b1,
    )
    r_su_cleanroom = ver.admit_and_reserve(
        inv_su, {"grants": [ge_su], "manifests": {"id/victim": vic_man}}, cv(ch_su_b0), j_su_cleanroom, exec_cfg, use_txid=tx_b0
    )
    print(f"[b-cleanroom-gap] Clean-room subject_kind='seal' closure skipped by SPEC-06:148 -> {r_su_cleanroom.verdict} {r_su_cleanroom.refusal_code}")
    assert r_su_cleanroom.verdict == "ADMIT" and r_su_cleanroom.refusal_code is None

    print("PASS: poc_28_batch_seal_resurrection_and_single_use")


if __name__ == "__main__":
    main()
