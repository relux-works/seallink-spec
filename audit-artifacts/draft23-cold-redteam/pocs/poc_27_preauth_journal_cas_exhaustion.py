#!/usr/bin/env python3
"""
PoC F-27 (H5-01): Pre-Auth FencedJournal / External CAS Witness Exhaustion.

Demonstrates against unmodified tools/seallink_verifier.py + tools/seallink_ref.py:
  (a) Step 5.5 pre-auth CAS/journal exhaustion (admit_and_reserve:15390 and
      verify_session_open:17174 -> _verify_named_recipient_auth:15224-15240):
      An attacker supplies a completely forged grant (signed by k_fake_gr,
      referencing a nonexistent issuance_txid) with recipient.mode="name"
      pointing at their own name (id/attacker) whose sets.auth Merkle tree
      contains spent auth seals. Step 5.5 persists durable SEAL_SPENT closures
      and advances the external CAS witness BEFORE Step 7 verifies the grant's
      issuer signature:
        - admit_and_reserve with 3 spent auth seals: pos 0 -> 3 (3x SEAL_SPENT)
        - verify_session_open with 1 spent auth seal: pos 0 -> 1 (SEAL_SPENT)
        - Negative controls (unspent auth seal): WIRE_SIGNATURE, pos == 0.
  (b) Step 10c 0x02 batch pre-executor/pre-target exhaustion
      (_verify_backing_grant_chain:16680-16686 before L16760 & L15490):
      A non-customer packs 3 self-issued grants in ONE 0x02 batch transaction
      sharing ONE spent seal and targeting the wrong executor (id/wrong-executor).
      Step 10c persists 3 distinct grant:* SEAL_SPENT closures advancing CAS
      0 -> 3 BEFORE Step 10d checks grant.executor!
        - Negative control (unspent seal): GRANT_EXECUTOR_MISMATCH, pos == 0.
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
        sk = sl.deterministic_privkey(f"poc27:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def h32(label: str) -> str:
        return sl.sha256(f"poc27:{label}".encode()).hex()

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

    ch = make_chain()
    k_vic_own, k_vic_gr = kp("vic-own"), kp("vic-gr")
    k_att_own, k_att_gr = kp("att-own"), kp("att-gr")
    k_exec_own, k_exec_rcpt = kp("exec-own"), kp("exec-rcpt")
    k_fake_gr = kp("fake-gr")
    k_link = kp("link")

    vic_reg = {"txid": h32("vic-reg"), "vout": 0}
    att_reg = {"txid": h32("att-reg"), "vout": 0}
    exec_reg = {"txid": h32("exec-reg"), "vout": 0}

    # Attacker's sets.auth tree: 3 spent seals (i=0..2) + 1 unspent seal (i=3, neg control)
    auth_entries, auth_keys = [], []
    for i in range(4):
        ak = kp(f"att-auth-{i}")
        sk_seal = kp(f"att-auth-seal-{i}")
        stx = h32(f"att-auth-seal-tx-{i}")
        out_obj = {"script_pubkey_hex": sk_seal["p2wpkh_spk"], "value_sat": 1000}
        if i < 3:
            sptx = h32(f"att-auth-spend-{i}")
            out_obj["spent_by_txid"] = sptx
            add_tx(
                ch,
                sptx,
                tip_h - 5,
                {"0": {"script_pubkey_hex": sk_seal["p2wpkh_spk"], "value_sat": 500}},
                inputs=[w_in(ch, stx, 0, sk_seal)],
            )
        add_tx(ch, stx, tip_h - 10, {"0": out_obj})
        ent = {
            "key": ak["xonly"],
            "label": f"k{i}",
            "network": "main",
            "owner": "id/attacker",
            "salt": h32(f"auth-salt-{i}"),
            "seal": {"script_policy": sk_seal["owner_pol"], "txid": stx, "vout": 0},
            "type": "seallink-auth-entry/1",
        }
        auth_entries.append(ent)
        auth_keys.append(ak)

    att_auth_root, att_auth_proofs = sl.build_salted_set_merkle(
        auth_entries, depth=16, mask_seed=bytes.fromhex(h32("mask-att"))
    )
    att_auth_head = {
        "merkle_root": att_auth_root,
        "network": "main",
        "owner": "id/attacker",
        "seq": 1,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    att_man = {
        "network": "main",
        "owner": "id/attacker",
        "seq": 1,
        "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(att_auth_head)}},
        "type": "seallink-manifest/1",
    }
    add_name(ch, "id/victim", vic_reg, k_vic_own["owner_pol"], {"link": {"grant": k_vic_gr["xonly"]}})
    add_name(
        ch,
        "id/attacker",
        att_reg,
        k_att_own["owner_pol"],
        {"link": {"grant": k_att_gr["xonly"]}, "m": {"h": sl.content_addr(att_man), "s": 1}},
    )
    add_name(ch, "id/mail-host", exec_reg, k_exec_own["owner_pol"], {})

    exec_cfg = {
        "name": "id/mail-host",
        "key": k_exec_rcpt["xonly"],
        "pin": {"name": "id/mail-host", "owner_policy": k_exec_own["owner_pol"], "registration": exec_reg},
        "mailbox_bindings": {"mailbox:id/victim:primary": {"name": "id/victim", "registration": vic_reg}},
    }

    # Completely forged grant: signed by attacker's fake key, referencing nonexistent anchor tx
    forged_grant_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/victim:primary"}],
        "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
        "genesis": genesis,
        "issuer": {
            "name": "id/victim",
            "owner_policy": k_vic_own["owner_pol"],
            "registration": vic_reg,
            "role_policy": {"m": 1, "pks": [k_fake_gr["xonly"]]},
        },
        "network": "main",
        "not_after_height": tip_h + 100,
        "not_before_height": tip_h - 10,
        "recent_block": bh(tip_h - 20),
        "recipient": {
            "mode": "name",
            "name": "id/attacker",
            "owner_policy": k_att_own["owner_pol"],
            "registration": att_reg,
        },
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_fake_gr["owner_pol"], "txid": h32("fake-seal"), "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    forged_grant = sl.sign_envelope(forged_grant_p, [k_fake_gr["sk"]])
    forged_gid = sl.object_id(forged_grant_p)

    ver = sv.Tier1Verifier(pinned_network="main", pinned_genesis=genesis, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # -------------------------------------------------------------------------
    # (a) Step 5.5 pre-auth CAS/journal exhaustion in admit_and_reserve & verify_session_open
    # -------------------------------------------------------------------------
    ew_a: dict = {}
    j_a = sv.FencedJournal(h32("j-a"), external_witness=ew_a, chain_scope=("main", genesis))
    assert j_a.pos == 0 and ew_a["pos"] == 0

    results_a = []
    for i in range(3):
        inv_p = {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": f"m{i}"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32(f"nonce-a-{i}"),
            "proof_path": [{"grant_id": forged_gid, "issuance_txid": h32("nonexistent-itx")}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        }
        inv_env = sl.sign_envelope(inv_p, [auth_keys[i]["sk"]])
        auth_proof = {
            "entry": auth_entries[i],
            "head": att_auth_head,
            "proof": att_auth_proofs[sl.signing_digest(auth_entries[i]).hex()],
        }
        r = ver.admit_and_reserve(
            inv_env,
            {"grants": [forged_grant], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof},
            cv(ch),
            j_a,
            exec_cfg,
        )
        results_a.append((r.verdict, r.refusal_code, j_a.pos, ew_a["pos"]))

    print(f"[a-admit] Forged grant + 3 spent sets.auth seals: {results_a}")
    assert results_a == [
        ("REFUSE", "SEAL_SPENT", 1, 1),
        ("REFUSE", "SEAL_SPENT", 2, 2),
        ("REFUSE", "SEAL_SPENT", 3, 3),
    ]

    # (a) Negative control for admit_and_reserve: unspent auth seal -> WIRE_SIGNATURE, pos=0
    ew_a_neg: dict = {}
    j_a_neg = sv.FencedJournal(h32("j-a-neg"), external_witness=ew_a_neg, chain_scope=("main", genesis))
    inv_neg = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "m3"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-a-neg"),
            "proof_path": [{"grant_id": forged_gid, "issuance_txid": h32("nonexistent-itx")}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [auth_keys[3]["sk"]],
    )
    auth_proof_neg = {
        "entry": auth_entries[3],
        "head": att_auth_head,
        "proof": att_auth_proofs[sl.signing_digest(auth_entries[3]).hex()],
    }
    r_a_neg = ver.admit_and_reserve(
        inv_neg,
        {"grants": [forged_grant], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof_neg},
        cv(ch),
        j_a_neg,
        exec_cfg,
    )
    print(f"[a-admit-neg] Forged grant + unspent auth seal: {r_a_neg.verdict} {r_a_neg.refusal_code} pos={j_a_neg.pos} ew={ew_a_neg['pos']}")
    assert r_a_neg.verdict == "REFUSE" and r_a_neg.refusal_code == "WIRE_SIGNATURE"
    assert j_a_neg.pos == 0 and ew_a_neg["pos"] == 0

    # (a) verify_session_open with forged grant + spent auth seal: pos 0 -> 1
    ew_so: dict = {}
    j_so = sv.FencedJournal(h32("j-so"), external_witness=ew_so, chain_scope=("main", genesis))
    so_env = sl.sign_envelope(
        {
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-so-a"),
            "op": "open",
            "proof_path": [{"grant_id": forged_gid, "issuance_txid": h32("nonexistent-itx")}],
            "quotas": [],
            "slot_binding": "slot1",
            "type": "seallink-session-open/1",
        },
        [auth_keys[0]["sk"]],
    )
    auth_proof_0 = {
        "entry": auth_entries[0],
        "head": att_auth_head,
        "proof": att_auth_proofs[sl.signing_digest(auth_entries[0]).hex()],
    }
    r_so = ver.verify_session_open(
        so_env,
        {"grants": [forged_grant], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof_0},
        cv(ch),
        j_so,
        exec_cfg,
    )
    print(f"[a-session-open] Forged grant + spent auth seal: {r_so.verdict} {r_so.refusal_code} pos={j_so.pos} ew={ew_so['pos']}")
    assert r_so.verdict == "REFUSE" and r_so.refusal_code == "SEAL_SPENT"
    assert j_so.pos == 1 and ew_so["pos"] == 1

    # (a) Negative control for verify_session_open: unspent auth seal -> WIRE_SIGNATURE, pos=0
    ew_so_neg: dict = {}
    j_so_neg = sv.FencedJournal(h32("j-so-neg"), external_witness=ew_so_neg, chain_scope=("main", genesis))
    so_env_neg = sl.sign_envelope(
        {
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-so-neg"),
            "op": "open",
            "proof_path": [{"grant_id": forged_gid, "issuance_txid": h32("nonexistent-itx")}],
            "quotas": [],
            "slot_binding": "slot1",
            "type": "seallink-session-open/1",
        },
        [auth_keys[3]["sk"]],
    )
    r_so_neg = ver.verify_session_open(
        so_env_neg,
        {"grants": [forged_grant], "recipient_manifest": att_man, "recipient_auth_proof": auth_proof_neg},
        cv(ch),
        j_so_neg,
        exec_cfg,
    )
    print(f"[a-session-open-neg] Forged grant + unspent auth seal: {r_so_neg.verdict} {r_so_neg.refusal_code} pos={j_so_neg.pos} ew={ew_so_neg['pos']}")
    assert r_so_neg.verdict == "REFUSE" and r_so_neg.refusal_code == "WIRE_SIGNATURE"
    assert j_so_neg.pos == 0 and ew_so_neg["pos"] == 0

    # -------------------------------------------------------------------------
    # (b) Step 10c 0x02 batch 3x non-customer spent seals targeting wrong executor -> CAS 0 -> 3
    # -------------------------------------------------------------------------
    k_s1b = kp("s1b-seal")
    tx_s1b = h32("tx-s1b-seal")
    tx_s1b_spend = h32("tx-s1b-spend")
    add_tx(
        ch,
        tx_s1b,
        tip_h - 15,
        {
            "0": {"script_pubkey_hex": k_s1b["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": tx_s1b_spend},
            "1": {"script_pubkey_hex": k_link["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    add_tx(
        ch,
        tx_s1b_spend,
        tip_h - 5,
        {"0": {"script_pubkey_hex": k_s1b["p2wpkh_spk"], "value_sat": 500}},
        inputs=[w_in(ch, tx_s1b, 0, k_s1b)],
    )

    k_rcpt_1b = kp("rcpt-1b")
    grants_1b, digests_1b = [], []
    for i in range(3):
        gp_i = {
            "capabilities": [{"action": "mail/read", "target": "mailbox:id/victim:primary"}],
            "executor": {"key": k_fake_gr["xonly"], "name": "id/wrong-executor"},
            "genesis": genesis,
            "issuer": {
                "name": "id/attacker",
                "owner_policy": k_att_own["owner_pol"],
                "registration": att_reg,
                "role_policy": {"m": 1, "pks": [k_att_gr["xonly"]]},
            },
            "network": "main",
            "not_after_height": tip_h + 100 + i,
            "not_before_height": tip_h - 10,
            "recent_block": bh(tip_h - 20),
            "recipient": {"key": k_rcpt_1b["xonly"], "mode": "key"},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": k_s1b["owner_pol"], "txid": tx_s1b, "vout": 0},
            },
            "type": "seallink-grant/1",
        }
        ge_i = sl.sign_envelope(gp_i, [k_att_gr["sk"]])
        grants_1b.append(ge_i)
        prep_i = {
            "genesis": genesis,
            "grant_content_addr": sl.content_addr(ge_i),
            "grant_id": sl.object_id(gp_i),
            "type": "seallink-issuance/1",
        }
        digests_1b.append(sl.signing_digest(prep_i).hex())

    root_1b, proofs_1b = sl.build_merkle_tree(digests_1b)
    tx_a1b = h32("tx-a1b-batch")
    add_tx(
        ch,
        tx_a1b,
        tip_h - 10,
        {},
        inputs=[w_in(ch), w_in(ch, tx_s1b, 1, k_link)],
        opreturn_hex=sl.encode_opreturn(0x02, root_1b, 0x00).hex(),
    )

    ew_1b: dict = {}
    j_1b = sv.FencedJournal(h32("j-b"), external_witness=ew_1b, chain_scope=("main", genesis))
    res_1b = []
    for i, ge_i in enumerate(grants_1b):
        gid_i = sl.object_id(ge_i["payload"])
        inv_e = sl.sign_envelope(
            {
                "action": "mail/read",
                "arguments": {"folder": "inbox", "message_id": f"b{i}"},
                "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
                "exp": now + 600,
                "genesis": genesis,
                "iat": now - 10,
                "network": "main",
                "nonce": h32(f"nonce-b-{i}"),
                "proof_path": [{"batch_proof": proofs_1b[digests_1b[i]], "grant_id": gid_i, "issuance_txid": tx_a1b}],
                "target": "mailbox:id/victim:primary",
                "type": "seallink-invocation/1",
            },
            [k_rcpt_1b["sk"]],
        )
        r = ver.admit_and_reserve(inv_e, {"grants": [ge_i]}, cv(ch), j_1b, exec_cfg)
        res_1b.append((r.verdict, r.refusal_code, j_1b.pos, ew_1b["pos"]))

    print(f"[b-batch] 1x 0x02 batch -> 3 non-customer grants (wrong executor) sharing 1 spent seal: {res_1b}")
    assert res_1b == [
        ("REFUSE", "SEAL_SPENT", 1, 1),
        ("REFUSE", "SEAL_SPENT", 2, 2),
        ("REFUSE", "SEAL_SPENT", 3, 3),
    ]
    assert len(j_1b.closures) == 3
    assert all(val["subject"]["subject_kind"] == "grant" and val["cause"] == "SEAL_SPENT" for val in j_1b.closures.values())

    # (b) Negative control: identical batch with unspent seal -> GRANT_EXECUTOR_MISMATCH, pos=0
    ch_1b_unspent = copy.deepcopy(ch)
    ch_1b_unspent["txs"][tx_s1b]["outputs"]["0"].pop("spent_by_txid", None)
    ew_1b_neg: dict = {}
    j_1b_neg = sv.FencedJournal(h32("j-b-neg"), external_witness=ew_1b_neg, chain_scope=("main", genesis))
    inv_e_n = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": "bn"},
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-b-neg"),
            "proof_path": [
                {
                    "batch_proof": proofs_1b[digests_1b[0]],
                    "grant_id": sl.object_id(grants_1b[0]["payload"]),
                    "issuance_txid": tx_a1b,
                }
            ],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_rcpt_1b["sk"]],
    )
    r_1b_neg = ver.admit_and_reserve(inv_e_n, {"grants": [grants_1b[0]]}, cv(ch_1b_unspent), j_1b_neg, exec_cfg)
    print(f"[b-batch-neg] Identical batch with unspent seal: {r_1b_neg.verdict} {r_1b_neg.refusal_code} pos={j_1b_neg.pos} ew={ew_1b_neg['pos']}")
    assert r_1b_neg.verdict == "REFUSE" and r_1b_neg.refusal_code == "GRANT_EXECUTOR_MISMATCH"
    assert j_1b_neg.pos == 0 and ew_1b_neg["pos"] == 0

    print("PASS: poc_27_preauth_journal_cas_exhaustion")


if __name__ == "__main__":
    main()
