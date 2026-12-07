#!/usr/bin/env python3
"""PoC F-33 (H5-09 + NEW-S5-03, Class I HIGH): federated-screening missing
grant.executor.key check, Phase-2 zero checks on capabilities/terms_text/delegate,
dead Phase-1 max_screening_cap, and ephemeral role closure resurrection on reorg.

Citations:
  - tools/seallink_verifier.py:18834-18839, 18982-18996, 19003, 19074-19200
  - spec/SPEC-07-services-and-portability.md:56-75
  - schemas/runner-contract.schema.json:817-1003
"""

from __future__ import annotations

import copy
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

TIP_H = 750000
NOW = 1770000000


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc33:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc33:{label}".encode()).hex()


def bh(height: int) -> str:
    return h32(f"blk-{height}")


def make_chain(genesis: str) -> dict:
    blks = {bh(h): h for h in range(TIP_H - 3000, TIP_H + 1)}
    btimes = {str(h): NOW - (TIP_H - h) * 600 for h in range(TIP_H - 3000, TIP_H + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
        "tip_height": TIP_H,
        "tip_hash": bh(TIP_H),
        "tip_header_time": NOW - 60,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 100,
        "tip_median_time_past": NOW - 300,
        "credible_utc_interval": [NOW - 10, NOW + 10],
        "best_header_height": TIP_H,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": TIP_H, "hash": bh(TIP_H)},
            "end": {"height": TIP_H, "hash": bh(TIP_H)},
        },
        "comparison_peers": [{"id": "p1", "height": TIP_H, "hash_at_tip": bh(TIP_H), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(TIP_H - 2500),
                "block_time": btimes[str(TIP_H - 2500)],
                "confirmed_height": TIP_H - 2500,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, ptx: str | None = None, pv: int = 0, ki: dict | None = None) -> dict:
    k = ki or ch["_fk"]
    return sv.make_segwit_input(
        ptx or ch["_ftx"], pv, witness_extra=[k["pk33"]], prevout_script_pubkey_hex=k["spk"]
    )


def add_tx(ch: dict, txid: str, height: int, outputs: dict, inputs: list | None = None, opret: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opret is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(height),
        "block_time": ch["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_pol: dict,
    val_obj: dict,
    first_h: int = 748000,
    upd_h: int = 749000,
    extra_updates: list | None = None,
) -> dict:
    rec = sv.make_name_history(
        name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra_updates
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def chain_view(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def anchor_grant(ch: dict, g_env: dict, txid: str, height: int, extra_inps: list | None = None) -> str:
    gp = g_env["payload"]
    gid = sl.object_id(gp)
    prep = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(g_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }
    opret = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    add_tx(ch, txid, height, {}, inputs=(extra_inps if extra_inps is not None else [winp(ch)]), opret=opret)
    return gid


def main() -> None:
    ver = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES, require_jsonschema=True)
    gen = ver.pinned_genesis
    ch = make_chain(gen)

    k_own, k_gr, k_gr2 = kp("own"), kp("gr1"), kp("gr2")
    k_rc_own, k_rc_gr = kp("rc-own"), kp("rc-gr")
    k_ex_real, k_ex_fake = kp("ex-real"), kp("ex-fake")
    k_dev, k_dseal, k_gseal = kp("dev"), kp("dseal"), kp("gseal")
    k_del, k_cseal, k_row = kp("del"), kp("cseal"), kp("row")

    reg_own = {"txid": h32("reg-own"), "vout": 0}
    reg_rc = {"txid": h32("reg-rc"), "vout": 0}
    dseal_tx = h32("dseal-tx")
    add_tx(ch, dseal_tx, TIP_H - 200, {"0": {"script_pubkey_hex": k_dseal["spk"], "value_sat": 1000}})
    gseal_tx = h32("gseal-tx")
    add_tx(
        ch,
        gseal_tx,
        TIP_H - 120,
        {
            "0": {"script_pubkey_hex": k_gseal["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_gseal["spk"], "value_sat": 1000},
        },
    )
    row_tx = h32("row-tx")
    add_tx(ch, row_tx, TIP_H - 120, {"0": {"script_pubkey_hex": k_row["spk"], "value_sat": 1000}})

    dev_entry = {
        "type": "seallink-device-entry/1",
        "network": "main",
        "owner": "id/owner",
        "salt": h32("dsalt"),
        "label": "phone",
        "ceiling": 2,
        "key": k_dev["xonly"],
        "presence": "declared",
        "seal": {"txid": dseal_tx, "vout": 0, "script_policy": k_dseal["owner_pol"]},
    }
    dev_root, dev_proofs = sl.build_salted_set_merkle([dev_entry], depth=16, mask_seed=bytes.fromhex(h32("dmask")))
    dev_head = {
        "type": "seallink-set-head/1",
        "network": "main",
        "owner": "id/owner",
        "set_kind": "devices",
        "seq": 1,
        "merkle_root": dev_root,
    }
    dev_head_sha = sl.sha256(sl.jcs_encode(dev_head)).hex()
    dev_proof = {"head": dev_head, "entry": dev_entry, "proof": next(iter(dev_proofs.values()))}
    o_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/owner",
        "seq": 1,
        "sets": {"devices": {"sha256": dev_head_sha, "seq": 1}},
    }
    o_man_sha = sl.sha256(sl.jcs_encode(o_man)).hex()

    add_name(
        ch,
        "id/owner",
        reg_own,
        k_own["owner_pol"],
        {"m": {"h": o_man_sha, "s": 1}, "link": {"grant": k_gr["xonly"]}},
    )
    add_name(ch, "id/peer", reg_rc, k_rc_own["owner_pol"], {"link": {"grant": k_rc_gr["xonly"]}})

    tr_pin = {"name": "id/owner", "registration": reg_own, "owner_policy": k_own["owner_pol"]}
    iss_pin = {**tr_pin, "role_policy": {"m": 1, "pks": [k_gr["xonly"]]}}
    rcpt_pin = {"mode": "name", "name": "id/peer", "registration": reg_rc, "owner_policy": k_rc_own["owner_pol"]}

    # ------------------------------------------------------------------
    # (1) & (2a) Phase 1 (screening): wrong executor.key + dead max_screening_cap=1 + terms_text + delegate
    # ------------------------------------------------------------------
    gp_p1 = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": gen,
        "issuer": iss_pin,
        "recipient": rcpt_pin,
        "executor": {"name": "id/exec", "key": k_ex_fake["xonly"]},
        "recent_block": bh(TIP_H - 60),
        "not_before_height": TIP_H - 50,
        "not_after_height": TIP_H + 400,
        "min_depth": 1,
        "revocation": {
            "mode": "seal",
            "construction": "W",
            "kind": "revocable",
            "seal": {"txid": gseal_tx, "vout": 0, "script_policy": k_gseal["owner_pol"]},
        },
        "terms_text": "UNCHECKED PHASE-1 ARBITRARY FREE TEXT",
        "capabilities": [
            {
                "action": "mail/read",
                "target": "mailbox:id/owner:main",
                "where": {},
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "resource": "mailbox:id/owner:main",
                        "unit": "reads",
                        "window": "term",
                        "max": "999999",
                    }
                ],
            }
        ],
        "delegate": {
            "key": k_del["xonly"],
            "child_seal_key": k_cseal["pk33"],
            "pools": [
                {
                    "kind": "seallink/count",
                    "resource": "mailbox:id/owner:main",
                    "unit": "reads",
                    "window": "term",
                    "max": "10",
                }
            ],
            "groups": [
                {
                    "ranges": [{"txid": row_tx, "first": 0, "count": 1, "script_policy": k_row["owner_pol"]}],
                    "template": {
                        "executor": {"name": "id/exec", "key": k_ex_fake["xonly"]},
                        "notary_mode": "none",
                        "recipient_rule": {"mode": "exact_key", "key": k_rc_gr["xonly"]},
                        "capabilities": [
                            {
                                "action": "mail/read",
                                "target": "mailbox:id/owner:main",
                                "where": {},
                                "quotas": [
                                    {
                                        "kind": "seallink/count",
                                        "resource": "mailbox:id/owner:main",
                                        "unit": "reads",
                                        "window": "term",
                                        "max": "10",
                                    }
                                ],
                            }
                        ],
                    },
                }
            ],
        },
    }
    g_p1 = sl.sign_envelope(gp_p1, [k_gr["sk"]])
    itx_p1 = h32("itx-p1")
    anchor_grant(ch, g_p1, itx_p1, TIP_H - 40, extra_inps=[winp(ch, gseal_tx, 1, k_gseal)])

    pol_p1 = {
        "trust_root_pin": tr_pin,
        "local_executor_name": "id/exec",
        "executor_cfg": {"name": "id/exec", "key": k_ex_real["xonly"]},
        "trusted_peers": ["id/peer"],
        "max_screening_cap": 1,
    }
    r_p1_exp = ver.verify_federation_disclosure(
        pol_p1,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_p1},
        g_p1,
        chain_view(ch),
        journal=sv.FencedJournal(h32("j-p1"), chain_scope=("main", gen)),
    )
    print(f"[1/2a] Phase 1 exploit (k_ex_fake, max=999999 > cap=1, terms_text, delegate): {r_p1_exp.verdict} {r_p1_exp.refusal_code}")
    assert r_p1_exp.verdict == "ADMIT", r_p1_exp

    # Negative control 1a: policy.local_executor with real key catches executor.key mismatch
    pol_p1_nc_exec = {**pol_p1, "local_executor": {"name": "id/exec", "key": k_ex_real["xonly"]}}
    r_p1_nc_exec = ver.verify_federation_disclosure(
        pol_p1_nc_exec,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_p1},
        g_p1,
        chain_view(ch),
        journal=sv.FencedJournal(h32("j-p1-nc1"), chain_scope=("main", gen)),
    )
    print(f"[1]    Phase 1 neg-ctrl (policy.local_executor set)                         : {r_p1_nc_exec.verdict} {r_p1_nc_exec.refusal_code}")
    assert r_p1_nc_exec.verdict == "REFUSE" and r_p1_nc_exec.refusal_code == "GRANT_EXECUTOR_MISMATCH", r_p1_nc_exec

    # Negative control 2a: unregistered Phase-1 action is refused with FEDERATION_POLICY_DENIED
    gp_cust = copy.deepcopy(gp_p1)
    gp_cust["capabilities"] = [
        {
            "action": "custom/probe",
            "target": "mailbox:id/owner:main",
            "where": {},
            "quotas": [
                {
                    "kind": "seallink/count",
                    "resource": "mailbox:id/owner:main",
                    "unit": "calls",
                    "window": "term",
                    "max": "1",
                }
            ],
        }
    ]
    del gp_cust["delegate"]
    g_cust = sl.sign_envelope(gp_cust, [k_gr["sk"]])
    itx_cust = h32("itx-cust")
    anchor_grant(ch, g_cust, itx_cust, TIP_H - 40, extra_inps=[winp(ch, gseal_tx, 1, k_gseal)])
    r_p1_nc_act = ver.verify_federation_disclosure(
        pol_p1,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_cust},
        g_cust,
        chain_view(ch),
        journal=sv.FencedJournal(h32("j-p1-nc2"), chain_scope=("main", gen)),
    )
    print(f"[2a]   Phase 1 neg-ctrl (unregistered action custom/probe)                  : {r_p1_nc_act.verdict} {r_p1_nc_act.refusal_code}")
    assert r_p1_nc_act.verdict == "REFUSE" and r_p1_nc_act.refusal_code == "FEDERATION_POLICY_DENIED", r_p1_nc_act

    # ------------------------------------------------------------------
    # (1) & (2b) Phase 2 (pii_disclosure): wrong executor.key + mutating mail/send (zero quotas) + terms_text + delegate
    # ------------------------------------------------------------------
    gp_p2 = copy.deepcopy(gp_p1)
    gp_p2["terms_text"] = "UNCHECKED PHASE-2 TERMS TEXT"
    gp_p2["capabilities"] = [{"action": "mail/send", "target": "mailbox:id/owner:main", "where": {}}]
    gp_p2["delegate"]["pools"][0]["unit"] = "messages"
    gp_p2["delegate"]["groups"][0]["template"]["capabilities"][0]["action"] = "mail/send"
    gp_p2["delegate"]["groups"][0]["template"]["capabilities"][0]["quotas"][0]["unit"] = "messages"
    g_p2 = sl.sign_envelope(gp_p2, [k_gr["sk"]])
    gid_p2 = sl.object_id(gp_p2)
    itx_p2 = h32("itx-p2")
    anchor_grant(ch, g_p2, itx_p2, TIP_H - 40, extra_inps=[winp(ch, gseal_tx, 1, k_gseal)])

    df_dict = {"email": h32("alice@example.com")}
    fsha = sl.pii_disclosure_digest("id/owner", "id/peer", "id/exec", df_dict)
    cmd_p2 = sl.sign_envelope(
        {
            "type": "seallink-owner-command/1",
            "network": "main",
            "genesis": gen,
            "owner": "id/owner",
            "target_executor": "id/exec",
            "level": 2,
            "command": "approve-pii-disclosure",
            "arguments": {
                "grant_id": gid_p2,
                "recipient_name": "id/peer",
                "fields_sha256": fsha,
                "route_mode": "direct",
            },
            "iat": NOW - 10,
            "exp": NOW + 300,
            "nonce": h32("cmd-p2"),
        },
        [k_dev["sk"]],
    )
    pol_p2 = {
        "trust_root_pin": tr_pin,
        "local_executor_name": "id/exec",
        "executor_cfg": {"name": "id/exec", "key": k_ex_real["xonly"]},
        "trusted_peers": ["id/peer"],
        "disclosure_fields": df_dict,
    }
    peer_ctx_p2 = {
        "phase": "pii_disclosure",
        "peer_id": "id/peer",
        "issuance_txid": itx_p2,
        "route_hops": [{"actor": "id/peer", "role": "direct_recipient"}],
        "approval_command": cmd_p2,
        "device_proof": dev_proof,
    }
    r_p2_exp = ver.verify_federation_disclosure(
        pol_p2,
        peer_ctx_p2,
        g_p2,
        chain_view(ch),
        presented_manifests={o_man_sha: o_man, "id/owner": o_man},
        journal=sv.FencedJournal(h32("j-p2"), chain_scope=("main", gen)),
    )
    print(f"[1/2b] Phase 2 exploit (k_ex_fake, mail/send 0 quotas, terms_text, delegate): {r_p2_exp.verdict} {r_p2_exp.refusal_code}")
    assert r_p2_exp.verdict == "ADMIT", r_p2_exp

    # Neg-ctrl 1b: policy.local_executor catches k_ex_fake in Phase 2 as well
    pol_p2_nc_exec = {**pol_p2, "local_executor": {"name": "id/exec", "key": k_ex_real["xonly"]}}
    r_p2_nc_exec = ver.verify_federation_disclosure(
        pol_p2_nc_exec,
        peer_ctx_p2,
        g_p2,
        chain_view(ch),
        presented_manifests={o_man_sha: o_man, "id/owner": o_man},
        journal=sv.FencedJournal(h32("j-p2-nc1"), chain_scope=("main", gen)),
    )
    print(f"[1]    Phase 2 neg-ctrl (policy.local_executor set)                         : {r_p2_nc_exec.verdict} {r_p2_nc_exec.refusal_code}")
    assert r_p2_nc_exec.verdict == "REFUSE" and r_p2_nc_exec.refusal_code == "GRANT_EXECUTOR_MISMATCH", r_p2_nc_exec

    # Neg-ctrl 2b: bad route_hops role="relay" -> FEDERATION_POLICY_DENIED
    r_p2_nc_hop = ver.verify_federation_disclosure(
        pol_p2,
        {**peer_ctx_p2, "route_hops": [{"actor": "id/peer", "role": "relay"}]},
        g_p2,
        chain_view(ch),
        presented_manifests={o_man_sha: o_man, "id/owner": o_man},
        journal=sv.FencedJournal(h32("j-p2-nc2"), chain_scope=("main", gen)),
    )
    print(f"[2b]   Phase 2 neg-ctrl (route_hops role='relay')                           : {r_p2_nc_hop.verdict} {r_p2_nc_hop.refusal_code}")
    assert r_p2_nc_hop.verdict == "REFUSE" and r_p2_nc_hop.refusal_code == "FEDERATION_POLICY_DENIED", r_p2_nc_hop

    # ------------------------------------------------------------------
    # (3) NEW-S5-03: Ephemeral role closure resurrection across 1-block reorg
    # ------------------------------------------------------------------
    ch_rot = copy.deepcopy(ch)
    add_name(
        ch_rot,
        "id/owner",
        reg_own,
        k_own["owner_pol"],
        {"m": {"h": o_man_sha, "s": 1}, "link": {"grant": k_gr["xonly"]}},
        extra_updates=[
            {
                "txid": h32("rot-tx"),
                "confirmed_height": TIP_H,
                "value": {"m": {"h": o_man_sha, "s": 1}, "link": {"grant": k_gr2["xonly"]}},
            }
        ],
    )

    j_res = sv.FencedJournal(h32("j-res"), chain_scope=("main", gen))
    r_rot = ver.verify_federation_disclosure(
        pol_p1,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_p1},
        g_p1,
        chain_view(ch_rot),
        journal=j_res,
    )
    pos_after_rot = j_res.pos
    # 1-block reorg removes the rotation tx (back to `ch`); same FencedJournal resurrects the revoked grant!
    r_reorg = ver.verify_federation_disclosure(
        pol_p1,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_p1},
        g_p1,
        chain_view(ch),
        journal=j_res,
    )
    print(f"[3]    NEW-S5-03 on rotation  : {r_rot.verdict} {r_rot.refusal_code} (j.pos={pos_after_rot})")
    print(f"[3]    NEW-S5-03 after reorg  : {r_reorg.verdict} {r_reorg.refusal_code} (revoked grant resurrected!)")
    assert r_rot.verdict == "REFUSE" and r_rot.refusal_code == "NAME_ROLE_CHANGED", r_rot
    assert pos_after_rot == 0, f"Expected j.pos==0 (ephemeral refusal), got {pos_after_rot}"
    assert r_reorg.verdict == "ADMIT", r_reorg

    # Negative control for (3): if the role closure HAD been persisted to the journal, lookup_closure
    # at seallink_verifier.py:18987-18991 blocks resurrection even after the 1-block reorg.
    j_persisted = sv.FencedJournal(h32("j-persisted"), chain_scope=("main", gen))
    j_persisted.record_closure(
        {
            "name": "id/owner",
            "policy_sha256": sv._policy_sha256(iss_pin["role_policy"]),
            "registration": reg_own,
            "retired_before_height": TIP_H,
            "role": "grant",
            "subject_kind": "role",
        },
        "NAME_ROLE_CHANGED",
        observed_at=NOW,
        observed_height=TIP_H,
    )
    r_persisted_nc = ver.verify_federation_disclosure(
        pol_p1,
        {"phase": "screening", "peer_id": "id/peer", "issuance_txid": itx_p1},
        g_p1,
        chain_view(ch),
        journal=j_persisted,
    )
    print(f"[3]    neg-ctrl persisted closure blocks reorg resurrection                 : {r_persisted_nc.verdict} {r_persisted_nc.refusal_code}")
    assert r_persisted_nc.verdict == "REFUSE" and r_persisted_nc.refusal_code == "NAME_ROLE_CHANGED", r_persisted_nc

    print("PASS: poc_33_federated_screening_auth_and_reorg")


if __name__ == "__main__":
    main()
