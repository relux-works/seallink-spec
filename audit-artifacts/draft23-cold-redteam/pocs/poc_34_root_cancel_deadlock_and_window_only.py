#!/usr/bin/env python3
"""PoC F-34 (H5-10 + H5-11, Class I HIGH):
  (a) root-cancel permanent custody deadlock after confirmed 0x0b(role="grant")
      + link.grant rotation (with zero cold override-cancellation OP_RETURN action);
  (b) window_only unbounded recency (recent_block = TIP_H - 2000 >> K=432) AND
      skipped SL-GRNT-004 issuer name-expiry check (not_after_height > name_expiry).

Citations:
  - tools/seallink_verifier.py:14603-14654 (verify_statement root-cancel & 0x0b check)
  - tools/seallink_verifier.py:16649-16664 (window_only skips recency & SL-GRNT-004)
  - spec/SPEC-03-identity-and-custody.md:196 (SL-IDEN-012)
  - spec/SPEC-06-grants-and-delegation.md:37, 46, 160-162 (SL-GRNT-004)
  - registry/opreturn-actions.json
"""

from __future__ import annotations

import copy
import json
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
    sk = sl.deterministic_privkey(f"poc34:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc34:{label}".encode()).hex()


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

    # ------------------------------------------------------------------
    # (a) H5-10: root-cancel permanent custody deadlock after 0x0b(role="grant")
    # ------------------------------------------------------------------
    ch10 = make_chain(gen)
    k10_own, k10_gr1, k10_gr2 = kp("10-own"), kp("10-gr1"), kp("10-gr2")
    reg10 = {"txid": h32("reg10"), "vout": 0}
    add_name(ch10, "id/victim", reg10, k10_own["owner_pol"], {"link": {"grant": k10_gr1["xonly"]}})
    iss10 = {"name": "id/victim", "registration": reg10, "owner_policy": k10_own["owner_pol"]}
    old_pol = {"m": 1, "pks": [k10_gr1["xonly"]]}
    ov_id = h32("override-1")
    pend_ov = {"host_id": "host-1", "override_id": ov_id, "started_height": TIP_H - 10, "effective_height": TIP_H - 10 + 1008}
    rc_payload = {
        "type": "seallink-statement/1",
        "network": "main",
        "genesis": gen,
        "issuer": iss10,
        "statement_kind": "root-cancel",
        "subject": {"host_id": "host-1", "override_id": ov_id},
        "seq": 1,
        "not_before": NOW - 60,
        "not_after": NOW + 3600,
    }
    rc_old = sl.sign_envelope(rc_payload, [k10_gr1["sk"]])
    rc_new = sl.sign_envelope(rc_payload, [k10_gr2["sk"]])

    # Positive control: before 0x0b(role="grant"), old pinned key cancels the pending override cleanly.
    r10_pos = ver.verify_statement(
        rc_old,
        chain_view(ch10),
        expected_policy=old_pol,
        journal=sv.FencedJournal(h32("j10-pos"), chain_scope=("main", gen)),
        pending_override=pend_ov,
        local_host_id="host-1",
    )
    print(f"[a] root-cancel pre-0x0b (pos-ctrl, old key)      : {r10_pos.verdict} {r10_pos.refusal_code}")
    assert r10_pos.verdict == "ADMIT", r10_pos

    # Confirmed cold 0x0b(role="grant", h_c=TIP_H-5) + link.grant rotation to k10_gr2 at TIP_H-4.
    ch10_c = copy.deepcopy(ch10)
    rec10_brk = sv.make_name_history(
        "id/victim",
        reg10,
        k10_own["owner_pol"],
        {"link": {"grant": k10_gr1["xonly"]}},
        first_height=748000,
        update_height=749000,
        extra_updates=[{"txid": h32("brk-tx"), "confirmed_height": TIP_H - 4, "value": {"link": {"grant": k10_gr2["xonly"]}}}],
    )
    u_brk = rec10_brk["updates"][-1]
    cand_brk = {
        "compromised_policy": sv._normalize_policy(old_pol),
        "genesis": gen,
        "h_c": TIP_H - 5,
        "issuer": {"name": "id/victim", "registration": reg10},
        "name_input": {"txid": u_brk["prev_input"]["txid"], "vout": u_brk["prev_input"]["vout"]},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    u_brk["opreturn_hex"] = sl.encode_opreturn(0x0B, sl.signing_digest(cand_brk).hex(), 0x00, h_c=TIP_H - 5).hex()
    for u in rec10_brk["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch10_c["block_times"][str(uh)]
    ch10_c["names"]["id/victim"] = rec10_brk

    j10_dead = sv.FencedJournal(h32("j10-dead"), chain_scope=("main", gen))
    r10_old_after = ver.verify_statement(
        rc_old, chain_view(ch10_c), expected_policy=old_pol, journal=j10_dead, pending_override=pend_ov, local_host_id="host-1"
    )
    r10_new_after = ver.verify_statement(
        rc_new, chain_view(ch10_c), expected_policy=old_pol, journal=j10_dead, pending_override=pend_ov, local_host_id="host-1"
    )
    print(f"[a] root-cancel post-0x0b (old key -> deadlock)   : {r10_old_after.verdict} {r10_old_after.refusal_code}")
    print(f"[a] root-cancel post-0x0b (rotated key -> deadlock): {r10_new_after.verdict} {r10_new_after.refusal_code}")
    assert r10_old_after.verdict == "REFUSE" and r10_old_after.refusal_code == "CRED_ISSUER_CLOSED", r10_old_after
    assert r10_new_after.verdict == "REFUSE" and r10_new_after.refusal_code == "WIRE_SIGNATURE", r10_new_after

    # Confirm registry/opreturn-actions.json defines no cold override-cancellation OP_RETURN action.
    opret_reg = json.loads((REPO_ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8"))
    override_cancel_actions = [
        a["name"]
        for a in opret_reg.get("actions", [])
        if "OVERRIDE" in a.get("name", "").upper() or "ROOT_CANCEL" in a.get("name", "").upper()
    ]
    print(f"[a] cold override-cancel OP_RETURN actions in registry: {override_cancel_actions}")
    assert override_cancel_actions == [], f"Unexpected cold override-cancel action: {override_cancel_actions}"

    # ------------------------------------------------------------------
    # (b1) H5-11: window_only unbounded recency (recent_block = TIP_H - 2000 >> K=432)
    # ------------------------------------------------------------------
    ch11 = make_chain(gen)
    k11_own, k11_gr, k11_rc, k11_ex, k11_s = kp("11-own"), kp("11-gr"), kp("11-rc"), kp("11-ex"), kp("11-s")
    reg11 = {"txid": h32("reg11"), "vout": 0}
    add_name(ch11, "id/alice11", reg11, k11_own["owner_pol"], {"link": {"grant": k11_gr["xonly"]}})
    epin11 = {"name": "id/alice11", "registration": reg11, "owner_policy": k11_own["owner_pol"]}
    ecfg11 = {"name": "id/alice11", "pin": epin11, "self_hosted": True, "key": k11_ex["xonly"]}
    ipin11 = {**epin11, "role_policy": {"m": 1, "pks": [k11_gr["xonly"]]}}
    target11 = "station:id/alice11:slot1"

    gp11_wo = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": gen,
        "issuer": ipin11,
        "recipient": {"mode": "key", "key": k11_rc["xonly"]},
        "executor": {"name": "id/alice11", "key": k11_ex["xonly"]},
        "recent_block": bh(TIP_H - 2000),  # 2000 blocks old >> K=432!
        "not_before_height": TIP_H - 5,
        "not_after_height": TIP_H + 7,
        "revocation": {"mode": "window_only"},
        "capabilities": [
            {
                "action": "agent/brief",
                "target": target11,
                "where": {},
                "quotas": [{"kind": "seallink/count", "resource": target11, "unit": "starts", "window": "term", "max": "1"}],
            }
        ],
    }
    g11_wo = sl.sign_envelope(gp11_wo, [k11_gr["sk"]])
    gid11_wo = sl.object_id(gp11_wo)
    brief_bytes = b"do brief"
    brief_sha = sl.sha256(brief_bytes).hex()
    inv11_wo = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/alice11", "key": k11_ex["xonly"]},
            "proof_path": [{"grant_id": gid11_wo}],
            "action": "agent/brief",
            "target": target11,
            "arguments": {"task_id": "t1", "brief_sha256": brief_sha, "max_duration_sec": "60"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("n11-wo"),
        },
        [k11_rc["sk"]],
    )

    v11_on = sv.Tier1Verifier(allow_window_only=True, require_jsonschema=True)
    v11_off = sv.Tier1Verifier(allow_window_only=False, require_jsonschema=True)
    r11_exp = v11_on.admit_and_reserve(
        inv11_wo,
        {"grants": [g11_wo]},
        chain_view(ch11),
        sv.FencedJournal(h32("j11-exp"), chain_scope=("main", gen)),
        ecfg11,
        raw_brief_bytes=brief_bytes,
    )
    r11_nc1 = v11_off.admit_and_reserve(
        inv11_wo,
        {"grants": [g11_wo]},
        chain_view(ch11),
        sv.FencedJournal(h32("j11-nc1"), chain_scope=("main", gen)),
        ecfg11,
        raw_brief_bytes=brief_bytes,
    )
    print(f"[b1] window_only recent_block=TIP_H-2000 (>>K=432)     : {r11_exp.verdict} {r11_exp.refusal_code}")
    print(f"[b1] neg-ctrl allow_window_only=False                  : {r11_nc1.verdict} {r11_nc1.refusal_code}")
    assert r11_exp.verdict == "ADMIT", r11_exp
    assert r11_nc1.verdict == "REFUSE" and r11_nc1.refusal_code == "GRANT_SEAL_REQUIRED", r11_nc1

    # Neg-ctrl 2: identical sealed grant anchored at TIP_H-10 (a_h - r_h = 1990 > K=432) refuses CHAIN_RECENCY_INVALID.
    s11_tx = h32("s11-tx")
    add_tx(
        ch11,
        s11_tx,
        TIP_H - 2100,
        {
            "0": {"script_pubkey_hex": k11_s["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k11_s["spk"], "value_sat": 1000},
        },
    )
    gp11_s = copy.deepcopy(gp11_wo)
    gp11_s["revocation"] = {
        "mode": "seal",
        "construction": "W",
        "kind": "revocable",
        "seal": {"txid": s11_tx, "vout": 0, "script_policy": k11_s["owner_pol"]},
    }
    gp11_s["min_depth"] = 1
    g11_s = sl.sign_envelope(gp11_s, [k11_gr["sk"]])
    itx11_s = h32("itx11-s")
    gid11_s = anchor_grant(ch11, g11_s, itx11_s, TIP_H - 10, extra_inps=[winp(ch11, s11_tx, 1, k11_s)])
    inv11_s = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/alice11", "key": k11_ex["xonly"]},
            "proof_path": [{"grant_id": gid11_s, "issuance_txid": itx11_s}],
            "action": "agent/brief",
            "target": target11,
            "arguments": {"task_id": "t1", "brief_sha256": brief_sha, "max_duration_sec": "60"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("n11-s"),
        },
        [k11_rc["sk"]],
    )
    r11_nc2 = v11_on.admit_and_reserve(
        inv11_s,
        {"grants": [g11_s]},
        chain_view(ch11),
        sv.FencedJournal(h32("j11-nc2"), chain_scope=("main", gen)),
        ecfg11,
        raw_brief_bytes=brief_bytes,
    )
    print(f"[b1] neg-ctrl sealed grant (a_h - r_h = 1990 > K=432)  : {r11_nc2.verdict} {r11_nc2.refusal_code}")
    assert r11_nc2.verdict == "REFUSE" and r11_nc2.refusal_code == "CHAIN_RECENCY_INVALID", r11_nc2

    # ------------------------------------------------------------------
    # (b2) H5-11: window_only skips SL-GRNT-004 issuer name-expiry check
    # ------------------------------------------------------------------
    ch11b = make_chain(gen)
    for h in range(TIP_H - 36005, TIP_H - 35985):
        ch11b["blocks"][bh(h)] = h
        ch11b["block_times"][str(h)] = NOW - (TIP_H - h) * 600
    k11b_own, k11b_gr, k11b_rc, k11b_ex, k11b_s = kp("11b-own"), kp("11b-gr"), kp("11b-rc"), kp("11b-ex"), kp("11b-s")
    reg11b = {"txid": h32("reg11b"), "vout": 0}
    # Name last updated at TIP_H - 35995 -> expires at TIP_H + 5 (< grant not_after_height = TIP_H + 7).
    add_name(
        ch11b,
        "id/expiring",
        reg11b,
        k11b_own["owner_pol"],
        {"link": {"grant": k11b_gr["xonly"]}},
        first_h=TIP_H - 36000,
        upd_h=TIP_H - 35995,
    )
    epin11b = {"name": "id/expiring", "registration": reg11b, "owner_policy": k11b_own["owner_pol"]}
    ecfg11b = {"name": "id/expiring", "pin": epin11b, "self_hosted": True, "key": k11b_ex["xonly"]}
    ipin11b = {**epin11b, "role_policy": {"m": 1, "pks": [k11b_gr["xonly"]]}}
    target11b = "station:id/expiring:slot1"

    gp11b_wo = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": gen,
        "issuer": ipin11b,
        "recipient": {"mode": "key", "key": k11b_rc["xonly"]},
        "executor": {"name": "id/expiring", "key": k11b_ex["xonly"]},
        "recent_block": bh(TIP_H - 2000),
        "not_before_height": TIP_H - 5,
        "not_after_height": TIP_H + 7,  # exceeds name_expiry = TIP_H + 5!
        "revocation": {"mode": "window_only"},
        "capabilities": [
            {
                "action": "agent/brief",
                "target": target11b,
                "where": {},
                "quotas": [{"kind": "seallink/count", "resource": target11b, "unit": "starts", "window": "term", "max": "1"}],
            }
        ],
    }
    g11b_wo = sl.sign_envelope(gp11b_wo, [k11b_gr["sk"]])
    inv11b_wo = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/expiring", "key": k11b_ex["xonly"]},
            "proof_path": [{"grant_id": sl.object_id(gp11b_wo)}],
            "action": "agent/brief",
            "target": target11b,
            "arguments": {"task_id": "t1", "brief_sha256": brief_sha, "max_duration_sec": "60"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("n11b-wo"),
        },
        [k11b_rc["sk"]],
    )
    r11b_exp = v11_on.admit_and_reserve(
        inv11b_wo,
        {"grants": [g11b_wo]},
        chain_view(ch11b),
        sv.FencedJournal(h32("j11b-wo"), chain_scope=("main", gen)),
        ecfg11b,
        raw_brief_bytes=brief_bytes,
    )
    print(f"[b2] window_only not_after=TIP+7 > name_expiry=TIP+5   : {r11b_exp.verdict} {r11b_exp.refusal_code}")
    assert r11b_exp.verdict == "ADMIT", r11b_exp

    # Neg-ctrl 3: identical sealed grant with fresh recent_block refuses GRANT_WINDOW_CLOSED (SL-GRNT-004).
    s11b_tx = h32("s11b-tx")
    add_tx(
        ch11b,
        s11b_tx,
        TIP_H - 100,
        {
            "0": {"script_pubkey_hex": k11b_s["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k11b_s["spk"], "value_sat": 1000},
        },
    )
    gp11b_s = copy.deepcopy(gp11b_wo)
    gp11b_s["recent_block"] = bh(TIP_H - 60)
    gp11b_s["min_depth"] = 1
    gp11b_s["revocation"] = {
        "mode": "seal",
        "construction": "W",
        "kind": "revocable",
        "seal": {"txid": s11b_tx, "vout": 0, "script_policy": k11b_s["owner_pol"]},
    }
    g11b_s = sl.sign_envelope(gp11b_s, [k11b_gr["sk"]])
    itx11b_s = h32("itx11b-s")
    gid11b_s = anchor_grant(ch11b, g11b_s, itx11b_s, TIP_H - 40, extra_inps=[winp(ch11b, s11b_tx, 1, k11b_s)])
    inv11b_s = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/expiring", "key": k11b_ex["xonly"]},
            "proof_path": [{"grant_id": gid11b_s, "issuance_txid": itx11b_s}],
            "action": "agent/brief",
            "target": target11b,
            "arguments": {"task_id": "t1", "brief_sha256": brief_sha, "max_duration_sec": "60"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("n11b-s"),
        },
        [k11b_rc["sk"]],
    )
    r11b_nc = v11_on.admit_and_reserve(
        inv11b_s,
        {"grants": [g11b_s]},
        chain_view(ch11b),
        sv.FencedJournal(h32("j11b-s"), chain_scope=("main", gen)),
        ecfg11b,
        raw_brief_bytes=brief_bytes,
    )
    print(f"[b2] neg-ctrl sealed grant not_after > name_expiry     : {r11b_nc.verdict} {r11b_nc.refusal_code}")
    assert r11b_nc.verdict == "REFUSE" and r11b_nc.refusal_code == "GRANT_WINDOW_CLOSED", r11b_nc

    print("PASS: poc_34_root_cancel_deadlock_and_window_only")


if __name__ == "__main__":
    main()
