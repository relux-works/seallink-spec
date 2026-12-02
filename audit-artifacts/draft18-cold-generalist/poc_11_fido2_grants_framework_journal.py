#!/usr/bin/env python3
"""
PoC 11: FIDO2 Origin Binding, Pre-Registration Grant Expiry Bypass, Attended
Recovery Quota Double-Spend, Migration Export Secret Filter Bypass, Framework
Contract Verification Bypass, Federation Fail-Open Config, Statement Rollback,
Durable Role-Closure Bypass, Assent Lifetime Bugs, and Refusal-Order / Precedence Defects.

Every single test runs under full Draft 2020-12 jsonschema enforcement
(`enforce_schemas=True, require_jsonschema=True`) against unmodified `tools/seallink_verifier.py`.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    _is_forbidden_export_item,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
MAX_UINT53 = 9007199254740991


def h32(label: str) -> str:
    return sl.sha256(f"poc11:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc11:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": owner_pol, "spk": spk}


def make_chain(tip_h: int = 750000, now: int = 1795220000) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 120,
        "tip_first_sight": now - 30,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int = 748000, upd_h: int = 748100, extra_updates: list[dict[str, Any]] | None = None) -> None:
    rec = make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates)
    for u in rec["updates"]:
        u["block_hash"] = bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"][name] = rec
    ch["name_registrations"][name] = [rec]


def add_tx(ch: dict[str, Any], txid: str, height: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "txid": txid, "version": 2, "confirmed_height": height, "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)], "in_mempool": False,
        "inputs": inputs or [], "outputs": outs,
    }


def anchor_grant(ch: dict[str, Any], grant_env: dict[str, Any], k_seal: dict[str, Any], *, seal_h: int, anchor_h: int, tag: str) -> tuple[str, str]:
    gp = grant_env["payload"]
    gid = sl.object_id(gp)
    fund_tx = h32(f"fund-{tag}")
    seal_tx = gp["revocation"]["seal"]["txid"]
    anc_tx = h32(f"anc-{tag}")
    add_tx(ch, fund_tx, seal_h - 10, {
        "0": {"script_pubkey_hex": k_seal["spk"], "value_sat": 5000, "spent_by_txid": seal_tx},
        "1": {"script_pubkey_hex": k_seal["spk"], "value_sat": 5000, "spent_by_txid": anc_tx},
    })
    add_tx(
        ch, seal_tx, seal_h,
        {
            "0": {"script_pubkey_hex": k_seal["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_seal["spk"], "value_sat": 1000, "spent_by_txid": anc_tx},
        },
        inputs=[make_segwit_input(fund_tx, 0, witness_extra=[k_seal["pk33"]], prevout_script_pubkey_hex=k_seal["spk"])],
    )
    iss_prep: dict[str, Any] = {
        "genesis": GENESIS,
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        iss_prep["contract_id"] = gp["contract_id"]
    exp_d = sl.signing_digest(iss_prep).hex()
    add_tx(
        ch, anc_tx, anchor_h, {},
        inputs=[
            make_segwit_input(seal_tx, 1, witness_extra=[k_seal["pk33"]], prevout_script_pubkey_hex=k_seal["spk"]),
            make_segwit_input(fund_tx, 1, witness_extra=[k_seal["pk33"]], prevout_script_pubkey_hex=k_seal["spk"]),
        ],
        opreturn_hex=sl.encode_opreturn(0x01, exp_d).hex(),
    )
    return gid, anc_tx


def main() -> None:
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # ------------------------------------------------------------------
    # 1. FIDO2 executor_cfg.expected_hosts ignored across admit_and_reserve & verify_session_open
    # ------------------------------------------------------------------
    print("=== 1. FIDO2 expected_hosts ignored -> subdomain refused, apex phishing admitted ===")
    ch1 = make_chain()
    ka_o, ka_g, k_exec, k_seal = kp("fido-ao"), kp("fido-ag"), kp("fido-exec"), kp("fido-seal")
    reg_a = {"txid": h32("fido-a-fu"), "vout": 0}
    add_name(ch1, "id/alice", reg_a, ka_o["owner_pol"], {"link": {"grant": ka_g["xonly"]}})

    p256_sk = sl.deterministic_p256_privkey("poc11:fido-user")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    rp_id = "example.com"
    fido_gp = {
        "capabilities": [{"action": "mail/list", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mail/list", "unit": "calls", "window": "term"}], "target": "mailbox:id/alice:inbox"}],
        "executor": {"key": k_exec["xonly"], "name": "id/alice"},
        "genesis": GENESIS,
        "issuer": {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a, "role_policy": {"m": 1, "pks": [ka_g["xonly"]]}},
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 749000,
        "recent_block": bh(749000),
        "recipient": {"alg": "fido2-es256", "key": p256_pk, "mode": "key", "presence": "up", "rp_id": rp_id},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_seal["owner_pol"], "txid": h32("fido-seal"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    fido_g_env = sl.sign_envelope(fido_gp, [ka_g["sk"]])
    fido_gid, fido_anc = anchor_grant(ch1, fido_g_env, k_seal, seal_h=749005, anchor_h=749010, tag="fido")

    alice_pin = {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a}
    exec_cfg_1 = {
        "actions": ["mail/list"],
        "expected_hosts": ["mail.example.com"],  # Legitimate subdomain host!
        "expected_rp_id": rp_id,
        "key": k_exec["xonly"],
        "mailbox_bindings": {"mailbox:id/alice:inbox": alice_pin},
        "name": "id/alice",
        "pin": alice_pin,
        "self_hosted": True,
    }
    bundle_1 = {"grants": [fido_g_env]}
    fido_pol = {"alg": "fido2-es256", "m": 1, "pks": [p256_pk], "rp_id": rp_id}

    def _fido_inv(origin: str, nonce_lbl: str) -> dict[str, Any]:
        inv_p = {
            "action": "mail/list", "arguments": {"folder": "inbox", "page": 0}, "executor": {"key": k_exec["xonly"], "name": "id/alice"}, "exp": ch1["now"] + 60, "genesis": GENESIS,
            "iat": ch1["now"] - 10, "network": "main", "nonce": h32(nonce_lbl),
            "proof_path": [{"grant_id": fido_gid, "issuance_txid": fido_anc}], "target": "mailbox:id/alice:inbox", "type": "seallink-invocation/1",
        }
        sig_e = sl.fido2_sign_entry("fido2-es256", sl.signing_digest(inv_p), p256_sk, rp_id, origin=origin, flags=0x01)
        return {"payload": inv_p, "signatures": {"policy": fido_pol, "sigs": [sig_e]}}

    r_sub = v.admit_and_reserve(_fido_inv("https://mail.example.com", "n-sub"), bundle_1, ChainView(ch1), FencedJournal(h32("j-f1"), chain_scope=("main", GENESIS)), exec_cfg_1)
    r_apex = v.admit_and_reserve(_fido_inv("https://example.com", "n-apex"), bundle_1, ChainView(ch1), FencedJournal(h32("j-f2"), chain_scope=("main", GENESIS)), exec_cfg_1)
    print(f"1a. admit_and_reserve (expected_hosts=['mail.example.com']): legitimate mail.example.com -> ({r_sub.verdict}, {r_sub.refusal_code}); phished apex example.com -> ({r_apex.verdict}, {r_apex.refusal_code})")
    assert (r_sub.verdict, r_sub.refusal_code) == ("REFUSE", "WIRE_SIGNATURE") and r_apex.verdict == "ADMIT"

    def _fido_so(origin: str, nonce_lbl: str) -> dict[str, Any]:
        so_p = {
            "executor": {"key": k_exec["xonly"], "name": "id/alice"}, "exp": ch1["now"] + 300, "genesis": GENESIS,
            "iat": ch1["now"] - 10, "network": "main", "nonce": h32(nonce_lbl), "op": "open",
            "proof_path": [{"grant_id": fido_gid, "issuance_txid": fido_anc}],
            "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mail/list", "unit": "calls", "window": "term"}],
            "slot_binding": "tls-channel-1", "type": "seallink-session-open/1",
        }
        sig_e = sl.fido2_sign_entry("fido2-es256", sl.signing_digest(so_p), p256_sk, rp_id, origin=origin, flags=0x01)
        return {"payload": so_p, "signatures": {"policy": fido_pol, "sigs": [sig_e]}}

    r_so_sub = v.verify_session_open(_fido_so("https://mail.example.com", "so-sub"), bundle_1, ChainView(ch1), FencedJournal(h32("j-f3"), chain_scope=("main", GENESIS)), exec_cfg_1)
    r_so_apex = v.verify_session_open(_fido_so("https://example.com", "so-apex"), bundle_1, ChainView(ch1), FencedJournal(h32("j-f4"), chain_scope=("main", GENESIS)), exec_cfg_1)
    print(f"1b. verify_session_open (expected_hosts=['mail.example.com']): legitimate mail.example.com -> ({r_so_sub.verdict}, {r_so_sub.refusal_code}); phished apex example.com -> ({r_so_apex.verdict}, {r_so_apex.refusal_code})")
    assert (r_so_sub.verdict, r_so_sub.refusal_code) == ("REFUSE", "WIRE_SIGNATURE") and r_so_apex.verdict == "ADMIT"

    # ------------------------------------------------------------------
    # 2. Pre-registration grant anchor (a_h < h_firstupdate) bypasses SL-GRNT-004 expiry ceiling!
    # ------------------------------------------------------------------
    print("\n=== 2. Pre-registration grant anchor bypasses SL-GRNT-004 issuer name expiry ===")
    ch2 = make_chain()
    k2_o, k2_g, k2_u, k2_e, k2_s = kp("pr-o"), kp("pr-g"), kp("pr-u"), kp("pr-e"), kp("pr-s")
    reg_2 = {"txid": h32("pr-fu"), "vout": 0}
    # Name registered at 748000 (expires at 784000!)
    add_name(ch2, "id/pr-alice", reg_2, k2_o["owner_pol"], {"link": {"grant": k2_g["xonly"]}}, first_h=748000, upd_h=748100)
    pr_pin = {"name": "id/pr-alice", "owner_policy": k2_o["owner_pol"], "registration": reg_2}
    pr_gp = {
        "capabilities": [{"action": "mail/list", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mail/list", "unit": "calls", "window": "term"}], "target": "mailbox:id/pr-alice:inbox"}],
        "executor": {"key": k2_e["xonly"], "name": "id/pr-alice"},
        "genesis": GENESIS,
        "issuer": {**pr_pin, "role_policy": {"m": 1, "pks": [k2_g["xonly"]]}},
        "network": "main",
        "not_after_height": MAX_UINT53,  # WAY PAST expiry 784000!
        "not_before_height": 747996,
        "recent_block": bh(747990),  # BEFORE NAME_FIRSTUPDATE (748000)!
        "recipient": {"key": k2_u["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k2_s["owner_pol"], "txid": h32("pr-seal"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    pr_g_env = sl.sign_envelope(pr_gp, [k2_g["sk"]])
    pr_gid, pr_anc = anchor_grant(ch2, pr_g_env, k2_s, seal_h=747992, anchor_h=747995, tag="pr")
    pr_inv = sl.sign_envelope({
        "action": "mail/list", "arguments": {"folder": "inbox", "page": 0}, "executor": {"key": k2_e["xonly"], "name": "id/pr-alice"}, "exp": ch2["now"] + 60, "genesis": GENESIS,
        "iat": ch2["now"] - 10, "network": "main", "nonce": h32("pr-inv"),
        "proof_path": [{"grant_id": pr_gid, "issuance_txid": pr_anc}], "target": "mailbox:id/pr-alice:inbox", "type": "seallink-invocation/1",
    }, [k2_u["sk"]])
    r_pr = v.admit_and_reserve(
        pr_inv, {"grants": [pr_g_env]}, ChainView(ch2), FencedJournal(h32("j-pr"), chain_scope=("main", GENESIS)),
        {"actions": ["mail/list"], "key": k2_e["xonly"], "mailbox_bindings": {"mailbox:id/pr-alice:inbox": pr_pin}, "name": "id/pr-alice", "pin": pr_pin, "self_hosted": True},
    )
    print(f"2. Grant anchored at 747995 < h_firstupdate=748000 with not_after_height={MAX_UINT53}: verdict={r_pr.verdict} refusal={r_pr.refusal_code}")
    assert r_pr.verdict == "ADMIT", r_pr

    # ------------------------------------------------------------------
    # 3. FencedJournal attended recovery fails to finalize pre-fencing unsettled reservations!
    # ------------------------------------------------------------------
    print("\n=== 3. Attended recovery fails to consume pre-fencing unsettled reservations -> quota refund ===")
    k3_e = kp("rec-exec")
    j3 = FencedJournal(h32("j-rec"), chain_scope=("main", GENESIS))
    gid_3, inv_3 = h32("g3"), h32("inv3")
    j3.append("reservation", {
        "action": "mail/list",
        "expires_at": 1795220100,
        "grant_id": gid_3,
        "invocation_id": inv_3,
        "nonce": h32("n3"),
        "recorded_at": 1795220000,
        "reservations": [{"account": "own", "amount": "5", "bucket_id": "term", "grant_id": gid_3, "quota_kind": "seallink/count", "resource": "mail/list", "unit": "calls", "window": "term"}],
    })
    bkey_3 = (f"own:{gid_3}", ("seallink/count", "mail/list", "calls", "term"), "term")
    used_before = j3.quotas_used[bkey_3]
    j3.append("recovery", {"fenced_at": 1795220010, "new_write_token": 2, "prev_write_token": 1})
    j3.append("boundary", {"block_hash": bh(750000), "block_height": 750000, "header_time": 1795227211})
    rcpt_3 = sl.sign_envelope({
        "action": "mail/list", "executor_name": "id/exec", "genesis": GENESIS, "grant_id": gid_3,
        "invocation_id": inv_3, "network": "main", "outcome": "refused", "recorded_at": 1795227220,
        "refusal_code": "INVOKE_CONSTRAINT_FAILED",
        "settlements": [{"account": "own", "kind": "seallink/count", "released": "5", "reserved": "5", "resource": "mail/list", "settled": "0", "unit": "calls", "window": "term"}],
        "tip_hash": bh(750000), "tip_height": 750000,
        "type": "seallink-receipt/1",
    }, [k3_e["sk"]])
    r_c3 = v.commit_result(rcpt_3, j3, {"key": k3_e["xonly"], "name": "id/exec"}, invocation_id=inv_3, grant_id=gid_3)
    used_after = j3.quotas_used[bkey_3]
    print(f"3. Post-recovery commit_result(outcome='refused', released='5'): verdict={r_c3.verdict}, quotas_used: {used_before} -> {used_after}")
    assert r_c3.verdict == "ADMIT" and used_before == 5 and used_after == 0

    # ------------------------------------------------------------------
    # 4. _is_forbidden_export_item secret-file path filter bypass
    # ------------------------------------------------------------------
    print("\n=== 4. _is_forbidden_export_item secret-file path filter bypass ===")
    bypass_paths = [
        "secrets ./wallet.dat",
        "keys . /dkim.txt",
        ".seallink ./seed.bin",
        "mail/tls.pem .",
        "mail/.env .",
        "mail/dkim.key .",
        "mail/.. ./a",
    ]
    results_4 = {p: _is_forbidden_export_item({"path": p, "media_type": "application/octet-stream"}) for p in bypass_paths}
    print(f"4. All 7 secret/traversal paths bypassed filter (returned False): {results_4}")
    assert all(val is False for val in results_4.values())

    # ------------------------------------------------------------------
    # 5. verify_federation_disclosure fail-open contract.config_sha256 bypass (L14012)
    # ------------------------------------------------------------------
    print("\n=== 5. verify_federation_disclosure fail-open contract.config_sha256 bypass ===")
    ch5 = make_chain()
    k5_o, k5_g, k5_p, k5_e, k5_s, k5_cs = kp("f5-o"), kp("f5-g"), kp("f5-p"), kp("f5-e"), kp("f5-s"), kp("f5-cs")
    reg_5 = {"txid": h32("f5-fu"), "vout": 0}
    add_name(ch5, "id/f5-alice", reg_5, k5_o["owner_pol"], {"link": {"grant": k5_g["xonly"]}})
    c_seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(k5_cs["pk33"], k5_s["pk33"])}
    c_seal_spk = sl.compile_script_policy(c_seal_pol)[0].hex()
    c_seal_tx = h32("f5-cseal")
    c_fund_tx = h32("f5-cfund")
    add_tx(ch5, c_fund_tx, 748900, {"0": {"script_pubkey_hex": k5_cs["spk"], "value_sat": 2000, "spent_by_txid": c_seal_tx}})
    add_tx(ch5, c_seal_tx, 748950, {"0": {"script_pubkey_hex": c_seal_spk, "value_sat": 1000}}, inputs=[make_segwit_input(c_fund_tx, 0, witness_extra=[k5_cs["pk33"]], prevout_script_pubkey_hex=k5_cs["spk"])])
    f5_pin = {"name": "id/f5-alice", "owner_policy": k5_o["owner_pol"], "registration": reg_5}
    c5_obj = {
        "clause_commitments": [h32("c5-cl0")],
        "config_sha256": "99" * 32,  # MANDATORY config pin!
        "contract_salt": h32("c5-salt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {"name_pin": f5_pin, "party_id": "issuer", "role": "holder", "signing_policy": {"m": 1, "pks": [k5_g["xonly"]]}},
            {"party_id": "peer", "role": "screener", "signing_policy": {"m": 1, "pks": [k5_p["xonly"]]}},
        ],
        "profile": "test/v1",
        "seal": {"script_policy": c_seal_pol, "txid": c_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    c5_id = sl.object_id(c5_obj)
    t_anc5 = ch5["block_times"]["749010"]
    c5_assent_a = sl.sign_envelope({"expires_at": t_anc5 + 10000, "genesis": GENESIS, "issued_at": t_anc5 - 10, "network": "main", "nonce": h32("a5a"), "party_id": "issuer", "party_name": "id/f5-alice", "party_role": "holder", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_g["sk"]])
    c5_assent_b = sl.sign_envelope({"expires_at": t_anc5 + 10000, "genesis": GENESIS, "issued_at": t_anc5 - 10, "network": "main", "nonce": h32("a5b"), "party_id": "peer", "party_role": "screener", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    g5_p = {
        "capabilities": [{"action": "mail/list", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mail/list", "unit": "calls", "window": "term"}], "target": "mailbox:id/f5-alice:inbox"}],
        "contract_id": c5_id,
        "executor": {"key": k5_e["xonly"], "name": "id/f5-alice"},
        "genesis": GENESIS,
        "issuer": {**f5_pin, "role_policy": {"m": 1, "pks": [k5_g["xonly"]]}},
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 749000,
        "recent_block": bh(749000),
        "recipient": {"key": k5_p["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k5_s["owner_pol"], "txid": h32("f5-seal"), "vout": 0}},
        "type": "seallink-grant/1",
    }
    g5_env = sl.sign_envelope(g5_p, [k5_g["sk"]])
    _, g5_anc = anchor_grant(ch5, g5_env, k5_s, seal_h=749005, anchor_h=749010, tag="f5")
    r_f5 = v.verify_federation_disclosure(
        policy={"local_executor": {"key": k5_e["xonly"], "name": "id/f5-alice"}, "trusted_peer_keys": {"id/peer": {"m": 1, "pks": [k5_p["xonly"]]}}, "trusted_peers": ["id/peer"]},
        peer_ctx={"contract": c5_obj, "contract_assents": [c5_assent_a, c5_assent_b], "issuance_txid": g5_anc, "peer_id": "id/peer", "phase": "screening"},
        grant_env=g5_env,
        chain=ChainView(ch5),
        journal=FencedJournal(h32("j-f5"), chain_scope=("main", GENESIS)),
    )
    print(f"5. verify_federation_disclosure on contract with config_sha256='99'*32 and NO policy runtime_config_sha256: verdict={r_f5.verdict} refusal={r_f5.refusal_code}")
    assert r_f5.verdict == "ADMIT", r_f5

    # ------------------------------------------------------------------
    # 6. _verify_contract_and_framework ignores framework_assents, machine_clause_indices & config_sha256!
    # ------------------------------------------------------------------
    print("\n=== 6. _verify_contract_and_framework ignores framework assents, machine clauses & config_sha256 ===")
    ch6 = copy.deepcopy(ch5)
    fw_seal_tx = h32("fw-seal")
    fw_fund_tx = h32("fw-fund")
    add_tx(ch6, fw_fund_tx, 748800, {"0": {"script_pubkey_hex": k5_cs["spk"], "value_sat": 2000, "spent_by_txid": fw_seal_tx}})
    add_tx(ch6, fw_seal_tx, 748850, {"0": {"script_pubkey_hex": c_seal_spk, "value_sat": 1000}}, inputs=[make_segwit_input(fw_fund_tx, 0, witness_extra=[k5_cs["pk33"]], prevout_script_pubkey_hex=k5_cs["spk"])])
    fw_obj = {
        "clause_commitments": [h32("fw-cl0")],
        "config_sha256": "88" * 32,  # NEVER CHECKED!
        "contract_salt": h32("fw-salt"),
        "genesis": GENESIS,
        "machine_clause_indices": [0],  # UNDISCLOSED!
        "network": "main",
        "parties": [
            {"name_pin": f5_pin, "party_id": "issuer", "role": "holder", "signing_policy": {"m": 1, "pks": [k5_g["xonly"]]}},
            {"party_id": "peer", "role": "screener", "signing_policy": {"m": 1, "pks": [k5_p["xonly"]]}},
        ],
        "profile": "test/v1",
        "seal": {"script_policy": c_seal_pol, "txid": fw_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 748900},
    }
    fw_id = sl.object_id(fw_obj)
    sub_c = {**c5_obj, "framework_id": fw_id}
    del sub_c["config_sha256"]
    sub_cid = sl.object_id(sub_c)
    sub_aa = sl.sign_envelope({"expires_at": t_anc5 + 10000, "genesis": GENESIS, "issued_at": t_anc5 - 10, "network": "main", "nonce": h32("s6a"), "party_id": "issuer", "party_name": "id/f5-alice", "party_role": "holder", "target_id": sub_cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_g["sk"]])
    sub_ab = sl.sign_envelope({"expires_at": t_anc5 + 10000, "genesis": GENESIS, "issued_at": t_anc5 - 10, "network": "main", "nonce": h32("s6b"), "party_id": "peer", "party_role": "screener", "target_id": sub_cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    g6_p = {**g5_p, "contract_id": sub_cid, "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k5_s["owner_pol"], "txid": h32("f6-seal"), "vout": 0}}}
    g6_env = sl.sign_envelope(g6_p, [k5_g["sk"]])
    g6_id, g6_anc = anchor_grant(ch6, g6_env, k5_s, seal_h=749005, anchor_h=749010, tag="f6")
    inv6 = sl.sign_envelope({
        "action": "mail/list", "arguments": {"folder": "inbox", "page": 0}, "executor": {"key": k5_e["xonly"], "name": "id/f5-alice"}, "exp": ch6["now"] + 60, "genesis": GENESIS,
        "iat": ch6["now"] - 10, "network": "main", "nonce": h32("inv6"),
        "proof_path": [{"grant_id": g6_id, "issuance_txid": g6_anc}], "target": "mailbox:id/f5-alice:inbox", "type": "seallink-invocation/1",
    }, [k5_p["sk"]])
    r_fw = v.admit_and_reserve(
        inv6,
        {"contract": sub_c, "contract_assents": [sub_aa, sub_ab], "framework_contract": fw_obj, "grants": [g6_env]},
        ChainView(ch6),
        FencedJournal(h32("j-f6"), chain_scope=("main", GENESIS)),
        {"actions": ["mail/list"], "key": k5_e["xonly"], "mailbox_bindings": {"mailbox:id/f5-alice:inbox": f5_pin}, "name": "id/f5-alice", "pin": f5_pin, "self_hosted": True},
    )
    print(f"6. Framework contract with 0 framework_assents, undisclosed machine_clause_indices=[0], unmatched config_sha256: verdict={r_fw.verdict} refusal={r_fw.refusal_code}")
    assert r_fw.verdict == "ADMIT", r_fw

    # ------------------------------------------------------------------
    # 7. verify_statement missing monotonic statement_heads anti-rollback cache (MANIFEST_ROLLBACK)
    # ------------------------------------------------------------------
    print("\n=== 7. verify_statement missing monotonic statement_heads anti-rollback cache ===")
    j7 = FencedJournal(h32("j-stmt"), chain_scope=("main", GENESIS))
    def _cfg_stmt(seq: int, body_lbl: str) -> dict[str, Any]:
        return sl.sign_envelope({
            "body_sha256": h32(body_lbl),
            "genesis": GENESIS,
            "issuer": {"name": "id/f5-alice", "owner_policy": k5_o["owner_pol"], "registration": reg_5},
            "network": "main", "not_after": ch5["now"] + 3600, "not_before": ch5["now"] - 100,
            "seq": seq, "statement_kind": "profile-section",
            "subject": {"section_kind": "com.example/mail-prefs"},
            "type": "seallink-statement/1",
        }, [k5_g["sk"]])
    rs1 = v.verify_statement(_cfg_stmt(2, "v2"), ChainView(ch5), journal=j7)
    rs2 = v.verify_statement(_cfg_stmt(1, "v1-rollback"), ChainView(ch5), journal=j7)
    rs3 = v.verify_statement(_cfg_stmt(2, "v2-equivocate"), ChainView(ch5), journal=j7)
    print(f"7. config-section seq=2 -> {rs1.verdict}; rollback seq=1 -> {rs2.verdict}; equivocating seq=2 -> {rs3.verdict}; journal.pos={j7.pos}")
    assert rs1.verdict == "ADMIT" and rs2.verdict == "ADMIT" and rs3.verdict == "ADMIT" and j7.pos == 0

    # ------------------------------------------------------------------
    # 8. Durable CRED_ISSUER_CLOSED role closures ignored by verify_assent & verify_statement
    # ------------------------------------------------------------------
    print("\n=== 8. Durable CRED_ISSUER_CLOSED role closures ignored by verify_assent & verify_statement ===")
    j8 = FencedJournal(h32("j-rolecl"), chain_scope=("main", GENESIS))
    rpol_sha = sl.sha256(sl.jcs_encode({"m": 1, "pks": [k5_g["xonly"]]})).hex()
    j8.record_closure(
        {"cutoff_height": 749000, "name": "id/f5-alice", "policy_sha256": rpol_sha, "registration": reg_5, "role": "grant", "subject_kind": "role"},
        "CRED_ISSUER_CLOSED", observed_at=ch5["now"], observed_height=750000,
    )
    c5_assent_live_a = sl.sign_envelope({"expires_at": ch5["now"] + 1000, "genesis": GENESIS, "issued_at": ch5["now"] - 10, "network": "main", "nonce": h32("a8a"), "party_id": "issuer", "party_name": "id/f5-alice", "party_role": "holder", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_g["sk"]])
    c5_assent_live_b = sl.sign_envelope({"expires_at": ch5["now"] + 1000, "genesis": GENESIS, "issued_at": ch5["now"] - 10, "network": "main", "nonce": h32("a8b"), "party_id": "peer", "party_role": "screener", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    r_as_cl = v.verify_assent(c5_assent_live_a, c5_obj, None, ChainView(ch5), journal=j8)
    r_st_cl = v.verify_statement(_cfg_stmt(3, "v3"), ChainView(ch5), journal=j8)
    print(f"8. With durable CRED_ISSUER_CLOSED(cutoff=749000) in journal: verify_assent -> {r_as_cl.verdict}, verify_statement -> {r_st_cl.verdict}")
    assert r_as_cl.verdict == "ADMIT" and r_st_cl.verdict == "ADMIT"

    # ------------------------------------------------------------------
    # 9. verify_assent negative/zero lifetime under slack, decision_now & contract_anchor_txid bugs
    # ------------------------------------------------------------------
    print("\n=== 9. verify_assent negative/zero lifetime, decision_now & ignored contract_anchor_txid ===")
    anc_t = ch5["now"] - 10000
    a_neg = sl.sign_envelope({"expires_at": anc_t + 2000, "genesis": GENESIS, "issued_at": anc_t + 5000, "network": "main", "nonce": h32("aneg"), "party_id": "peer", "party_role": "screener", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    a_zero = sl.sign_envelope({"expires_at": anc_t + 100, "genesis": GENESIS, "issued_at": anc_t + 100, "network": "main", "nonce": h32("azero"), "party_id": "peer", "party_role": "screener", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    r_neg = v.verify_assent(a_neg, c5_obj, None, ChainView(ch5), anchor_time=anc_t)
    r_zero = v.verify_assent(a_zero, c5_obj, None, ChainView(ch5), anchor_time=anc_t)
    ch5_rb = copy.deepcopy(ch5)
    ch5_rb["rebracket_tip"] = {"hash": ch5["tip_hash"], "height": ch5["tip_height"], "now": ch5["now"] + 100, "header_time": ch5["tip_header_time"], "first_sight": ch5["tip_first_sight"], "clock_watermark": ch5["clock_watermark"]}
    a_rb = sl.sign_envelope({"expires_at": ch5["now"] + 50, "genesis": GENESIS, "issued_at": ch5["now"] - 10, "network": "main", "nonce": h32("arb"), "party_id": "peer", "party_role": "screener", "target_id": c5_id, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [k5_p["sk"]])
    r_rb = v.verify_assent(a_rb, c5_obj, None, ChainView(ch5_rb))
    r_ign = v.verify_contract_assents(c5_obj, [c5_assent_live_a, c5_assent_live_b], "ff" * 32, ChainView(ch5), anchor_height=750000, anchor_time=None)
    print(f"9a. Negative lifetime (-3000s): {r_neg.verdict}; zero lifetime (0s): {r_zero.verdict}")
    print(f"9b. Expired at rebracket_tip.now (+100 > exp +50): {r_rb.verdict}")
    print(f"9c. Bogus contract_anchor_txid='ff'*32 with anchor_height=750000 & anchor_time=None: {r_ign.verdict}")
    assert r_neg.verdict == "ADMIT" and r_zero.verdict == "ADMIT" and r_rb.verdict == "ADMIT" and r_ign.verdict == "ADMIT"

    # ------------------------------------------------------------------
    # 10. Additional confirmed Medium bugs:
    #     (a) verify_bearer_session ignores executor_cfg["actions"]
    #     (b) FencedJournal.record_closure weakens unbounded CRED_ISSUER_CLOSED (None -> 500)
    #     (c) verify_verdict skips check_chain_observation when anchor_txid is None
    #     (d) _first_role_change_height returns None on registrar-funded registration
    #     (e) commit_result Pass 0 vs Pass 1 unknown actual_quota_usage key precedence
    # ------------------------------------------------------------------
    print("\n=== 10. Additional Medium Bugs (bearer actions, closure weakening, verdict IBD, registrar role-change, commit_result precedence) ===")
    # 10a: verify_bearer_session ignores executor_cfg["actions"]
    j10 = FencedJournal(h32("j-bs"), chain_scope=("main", GENESIS))
    g10_p = {**g5_p, "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k5_s["owner_pol"], "txid": h32("bs-seal"), "vout": 0}}}
    del g10_p["contract_id"]
    g10_env = sl.sign_envelope(g10_p, [k5_g["sk"]])
    g10_id, g10_anc = anchor_grant(ch5, g10_env, k5_s, seal_h=749005, anchor_h=749010, tag="bs")
    so10 = sl.sign_envelope({
        "executor": {"key": k5_e["xonly"], "name": "id/f5-alice"}, "exp": ch5["now"] + 300, "genesis": GENESIS,
        "iat": ch5["now"] - 10, "network": "main", "nonce": h32("so10"), "op": "open",
        "proof_path": [{"grant_id": g10_id, "issuance_txid": g10_anc}],
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mail/list", "unit": "calls", "window": "term"}],
        "slot_binding": "slot-1", "type": "seallink-session-open/1",
    }, [k5_p["sk"]])
    ecfg10 = {"actions": ["mail/list"], "key": k5_e["xonly"], "mailbox_bindings": {"mailbox:id/f5-alice:inbox": f5_pin}, "name": "id/f5-alice", "pin": f5_pin, "self_hosted": True}
    r_open10 = v.verify_session_open(so10, {"grants": [g10_env]}, ChainView(ch5), j10, ecfg10)
    assert r_open10.verdict == "ADMIT", r_open10
    tok10 = r_open10.details["bearer_token"]
    # Disable mail/list in executor_cfg["actions"]!
    r_use10 = v.verify_bearer_session(tok10, "slot-1", ChainView(ch5), j10, grant_env=g10_env, action="mail/list", target="mailbox:id/f5-alice:inbox", arguments={"folder": "inbox", "page": 0}, executor_cfg={**ecfg10, "actions": ["mail/read"]})
    print(f"10a. verify_bearer_session with mail/list disabled in executor_cfg['actions']=['mail/read']: verdict={r_use10.verdict}")
    assert r_use10.verdict == "ADMIT"

    # 10b: FencedJournal.record_closure weakens unbounded CRED_ISSUER_CLOSED (None -> 500)
    j10b = FencedJournal(h32("j-wk"), chain_scope=("main", GENESIS))
    rsubj_wk = {"name": "id/f5-alice", "policy_sha256": rpol_sha, "registration": reg_5, "role": "grant", "subject_kind": "role"}
    j10b.record_closure(rsubj_wk, "CRED_ISSUER_CLOSED", observed_at=ch5["now"], observed_height=750000)
    j10b.record_closure({**rsubj_wk, "cutoff_height": 500}, "CRED_ISSUER_CLOSED", observed_at=ch5["now"], observed_height=750000)
    stored_hc = j10b.lookup_closure(rsubj_wk, cause="CRED_ISSUER_CLOSED")["subject"].get("cutoff_height")
    print(f"10b. Unbounded CRED_ISSUER_CLOSED(cutoff=None) overwritten by finite cutoff: stored_cutoff={stored_hc}")
    assert stored_hc == 500

    # 10c: verify_verdict skips check_chain_observation when anchor_txid is None
    k_mod = kp("verdict-mod")
    rules_sha = h32("mod-rules")
    vc_obj = {
        "clause_commitments": [h32("vc-cl0")], "contract_salt": h32("vc-salt"),
        "genesis": GENESIS,
        "moderation": {"moderator_key": k_mod["xonly"], "moderator_kind": "organization", "rules_sha256": rules_sha},
        "network": "main",
        "parties": [
            {"party_id": "p1", "role": "a", "signing_policy": {"m": 1, "pks": [k5_g["xonly"]]}},
            {"party_id": "p2", "role": "b", "signing_policy": {"m": 1, "pks": [k5_p["xonly"]]}},
        ],
        "profile": "test/v1", "type": "seallink-contract/1", "window": {"not_before_height": 749000},
    }
    vd_env = sl.sign_envelope({
        "contract_id": sl.object_id(vc_obj), "genesis": GENESIS, "grant_id": g10_id,
        "network": "main", "ordinal": 1, "request_salted_sha256": h32("req"), "response_salted_sha256": h32("resp"),
        "rules_sha256": rules_sha, "tip_height": 750000, "type": "seallink-verdict/1", "violated_rule": "spam/bulk",
    }, [k_mod["sk"]])
    ch5_ibd = copy.deepcopy(ch5)
    ch5_ibd["in_ibd"] = True
    r_vd = v.verify_verdict(vd_env, vc_obj, ChainView(ch5_ibd), anchor_txid=None)
    print(f"10c. verify_verdict(in_ibd=True, anchor_txid=None): verdict={r_vd.verdict} (expected REFUSE CHAIN_UNHEALTHY)")
    assert r_vd.verdict == "ADMIT"

    # 10d: _first_role_change_height returns None on registrar-funded registration with OP_0!
    k_ro, k_rg1, k_rg2 = kp("rg-o"), kp("rg-g1"), kp("rg-g2")
    spk_ro = sl.compile_script_policy(k_ro["owner_pol"])[0]
    reg_rg = {"txid": h32("rg-fu"), "vout": 0}
    u1_tx, u2_tx = h32("rg-u1"), h32("rg-u2")
    nrec_rg = {
        "_name": "id/regfunded",
        "registration": reg_rg,
        "updates": [
            {"txid": reg_rg["txid"], "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 748000, "block_hash": bh(748000), "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_ro, name=b"id/regfunded", rand=b"\x77" * 20, value=b"").hex(), "owner_policy": k_ro["owner_pol"], "firstupdate_self_funded": False},
            {"txid": u1_tx, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 748100, "block_hash": bh(748100), "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_ro, name=b"id/regfunded", value=sl.jcs_encode({"link": {"grant": k_rg1["xonly"]}})).hex(), "owner_policy": k_ro["owner_pol"], "prev_input": {"txid": reg_rg["txid"], "vout": 0, "witness_policy": k_ro["owner_pol"], "sighash_bytes": [0x01]}},
            {"txid": u2_tx, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 748200, "block_hash": bh(748200), "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_ro, name=b"id/regfunded", value=sl.jcs_encode({"link": {"grant": k_rg2["xonly"]}})).hex(), "owner_policy": k_ro["owner_pol"], "prev_input": {"txid": u1_tx, "vout": 0, "witness_policy": k_ro["owner_pol"], "sighash_bytes": [0x01]}},
        ],
    }
    rbh = v._first_role_change_height(nrec_rg, "grant", 748150, ChainView(ch5))
    print(f"10d. _first_role_change_height on registrar-funded OP_0 registration (rotation at 748200): returned {rbh} (expected 748200)")
    assert rbh is None

    # 10e: commit_result Pass 0 vs Pass 1 unknown actual_quota_usage key precedence
    j10e = FencedJournal(h32("j-cr"), chain_scope=("main", GENESIS))
    j10e.append("reservation", {
        "action": "mail/list", "expires_at": ch5["now"] + 100, "grant_id": gid_3, "invocation_id": inv_3, "nonce": h32("n10e"), "recorded_at": ch5["now"],
        "reservations": [{"account": "own", "amount": "5", "bucket_id": "term", "grant_id": gid_3, "quota_kind": "seallink/count", "resource": "mail/list", "unit": "calls", "window": "term"}],
    })
    rcpt_10e = sl.sign_envelope({
        "action": "mail/list", "executor_name": "id/exec", "genesis": GENESIS, "grant_id": gid_3,
        "invocation_id": inv_3, "network": "main", "outcome": "executed", "recorded_at": ch5["now"] + 1,
        "result_sha256": h32("res10e"),
        "settlements": [{"account": "own", "kind": "seallink/count", "released": "0", "reserved": "5", "resource": "mail/list", "settled": "5", "unit": "calls", "window": "term"}],
        "tip_hash": bh(750000), "tip_height": 750000,
        "type": "seallink-receipt/1",
    }, [k3_e["sk"]])
    r_cr_prec = v.commit_result(
        rcpt_10e, j10e, {"key": k3_e["xonly"], "name": "id/exec"},
        invocation_id=inv_3, grant_id=gid_3,
        actual_quota_usage={"seallink/count|mail/list|calls|term": 6, "seallink/count|unknown|calls|term": 1},
    )
    print(f"10e. commit_result with unknown actual_quota_usage key + overrun: refusal={r_cr_prec.refusal_code} (SPEC-06 §2.2 Pass 0 requires WIRE_MEMBER)")
    assert r_cr_prec.refusal_code == "QUOTA_EXCEEDED"

    print("\nPOC 11 CONFIRMED: all 10 FIDO2, grants, framework, journal, federation, statement, assent & verifier bugs reproduced!")


if __name__ == "__main__":
    main()
