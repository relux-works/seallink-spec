#!/usr/bin/env python3
"""PoC F-42 (H5-12, Class I MEDIUM): Profile & constraint seams:
  (12a) agent/session halt bricked by seallink/duration when max_wall_sec is
        omitted or "1" (QUOTA_EXCEEDED), 4x checkpoint(max_wall_sec="0")
        unbounded journal growth with 0 starts debited, plus Class II
        config_sha256 check on checkpoint;
  (12b) mail/read forged arguments.folder="inbox" reading
        actual_message_meta.folder="receipts" -> ADMIT (vs eq:"inbox" neg-ctrl);
  (12c) range -> eq/in on uint53 narrowing/matching paradox (narrows==True yet
        match==False, while int eq:5 fails validate_predicate);
  (12d) multi-cap first-match order sensitivity (QUOTA_EXCEEDED vs ADMIT).

Citations:
  - tools/seallink_verifier.py:749-774 (compute_quota_debit)
  - tools/seallink_verifier.py:15514, 18109 (multi-cap first-match break)
  - tools/seallink_verifier.py:15757-15770 (_match_capability_where)
  - tools/seallink_verifier.py:16113 (config_sha256 check on all ops)
  - tools/seallink_ref.py:3274-3277, 3285, 3342-3346 (predicate validate/match/narrow)
  - profiles/PROFILE-agent-v1.md:104-106
  - profiles/PROFILE-mail-v1.md:63-64, 86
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
    sk = sl.deterministic_privkey(f"poc42:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc42:{label}".encode()).hex()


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


def add_name(ch: dict, name: str, reg: dict, owner_pol: dict, val_obj: dict, first_h: int = 748000, upd_h: int = 749000) -> dict:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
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
    if "contract_id" in gp:
        prep["contract_id"] = gp["contract_id"]
    opret = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    add_tx(ch, txid, height, {}, inputs=(extra_inps if extra_inps is not None else [winp(ch)]), opret=opret)
    return gid


def main() -> None:
    ver = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES, require_jsonschema=True)
    gen = ver.pinned_genesis
    ch = make_chain(gen)

    k_own, k_gr, k_rc, k_ex, k_s = kp("own"), kp("gr"), kp("rc"), kp("ex"), kp("seal")
    reg = {"txid": h32("reg-alice"), "vout": 0}
    add_name(ch, "id/alice12", reg, k_own["owner_pol"], {"link": {"grant": k_gr["xonly"]}})
    epin = {"name": "id/alice12", "registration": reg, "owner_policy": k_own["owner_pol"]}
    ecfg = {"name": "id/alice12", "pin": epin, "self_hosted": True, "key": k_ex["xonly"]}
    ipin = {**epin, "role_policy": {"m": 1, "pks": [k_gr["xonly"]]}}
    s_tx = h32("s-tx")
    add_tx(
        ch,
        s_tx,
        TIP_H - 120,
        {
            "0": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000},
        },
    )

    # ------------------------------------------------------------------
    # (12a) agent/session halt bricked by seallink/duration + 0-debit
    #       checkpoint flood + Class II config_sha256 check on checkpoint
    # ------------------------------------------------------------------
    tgt_sess = "station:id/alice12:sess1"
    cfg_sha = h32("runtime-cfg")
    ecfg_sess = {**ecfg, "runtime_config_sha256": cfg_sha}
    c_salt, cl_salt = h32("c-salt"), h32("cl-salt")
    mterms = {
        "capabilities": [
            {
                "action": "agent/session",
                "target": tgt_sess,
                "where": {},
                "quotas": [
                    {"kind": "seallink/count", "resource": tgt_sess, "unit": "starts", "window": "term", "max": "1"},
                    {"kind": "seallink/duration", "resource": tgt_sess, "unit": "seconds", "window": "term", "max": "60"},
                ],
            }
        ],
        "config_sha256": cfg_sha,
        "not_before_height": TIP_H - 100,
        "not_after_height": TIP_H + 500,
    }
    clause = {"title": "Session", "text": "Agent session.", "machine_terms": mterms}
    c_seal_tx = h32("c-seal")
    add_tx(ch, c_seal_tx, TIP_H - 150, {"0": {"script_pubkey_hex": k_s["spk"], "value_sat": 1000}})
    c_obj = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": gen,
        "profile": "agent-v1",
        "contract_salt": c_salt,
        "config_sha256": cfg_sha,
        "parties": [
            {"party_id": "owner", "role": "issuer", "name_pin": epin, "signing_policy": {"m": 1, "pks": [k_gr["xonly"]]}},
            {"party_id": "agent", "role": "recipient", "signing_policy": {"m": 1, "pks": [k_rc["xonly"]]}},
        ],
        "window": {"not_before_height": TIP_H - 100, "not_after_height": TIP_H + 500},
        "clause_commitments": [sl.clause_commit(cl_salt, clause)],
        "machine_clause_indices": [0],
        "seal": {"txid": c_seal_tx, "vout": 0, "script_policy": k_s["owner_pol"]},
    }
    cid = sl.object_id(c_obj)
    c_anc = h32("c-anc")
    add_tx(ch, c_anc, TIP_H - 90, {}, opret=sl.encode_opreturn(0x07, cid, 0x00).hex())
    a1 = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": gen,
            "target_type": "seallink-contract/1",
            "target_id": cid,
            "party_id": "owner",
            "party_name": "id/alice12",
            "party_role": "issuer",
            "issued_at": ch["block_times"][str(TIP_H - 95)] - 60,
            "expires_at": NOW + 86400,
            "nonce": h32("a1"),
        },
        [k_gr["sk"]],
    )
    a1_tx = h32("a1-tx")
    add_tx(ch, a1_tx, TIP_H - 95, {}, opret=sl.encode_opreturn(0x01, sl.content_addr(a1), 0x00).hex())
    a2 = sl.sign_envelope(
        {
            "type": "seallink-assent/1",
            "network": "main",
            "genesis": gen,
            "target_type": "seallink-contract/1",
            "target_id": cid,
            "party_id": "agent",
            "party_role": "recipient",
            "issued_at": ch["block_times"][str(TIP_H - 95)] - 60,
            "expires_at": NOW + 86400,
            "nonce": h32("a2"),
        },
        [k_rc["sk"]],
    )
    a2_tx = h32("a2-tx")
    add_tx(ch, a2_tx, TIP_H - 95, {}, opret=sl.encode_opreturn(0x01, sl.content_addr(a2), 0x00).hex())

    gp_sess = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": gen,
        "issuer": ipin,
        "recipient": {"mode": "key", "key": k_rc["xonly"]},
        "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
        "contract_id": cid,
        "recent_block": bh(TIP_H - 60),
        "not_before_height": TIP_H - 50,
        "not_after_height": TIP_H + 400,
        "min_depth": 1,
        "revocation": {
            "mode": "seal",
            "construction": "W",
            "kind": "revocable",
            "seal": {"txid": s_tx, "vout": 0, "script_policy": k_s["owner_pol"]},
        },
        "capabilities": mterms["capabilities"],
    }
    g_sess = sl.sign_envelope(gp_sess, [k_gr["sk"]])
    itx_s = h32("itx-s")
    gid_s = anchor_grant(ch, g_sess, itx_s, TIP_H - 40, extra_inps=[winp(ch, s_tx, 1, k_s)])
    bnd_sess = {
        "grants": [g_sess],
        "contract": c_obj,
        "contract_anchor_txid": c_anc,
        "contract_assents": [a1, a2],
        "assent_anchors": {"owner": a1_tx, "agent": a2_tx},
        "disclosed_clauses": {"0": {"salt_hex": cl_salt, "clause": clause}},
    }

    def call_sess(j: sv.FencedJournal, op: str, max_wall: int | None, cfg: str, nonce_lbl: str) -> sv.VerifierResult:
        args: dict = {"op": op, "session_slot": "slot1", "config_sha256": cfg}
        if max_wall is not None:
            args["max_wall_sec"] = str(max_wall)
        inv = sl.sign_envelope(
            {
                "type": "seallink-invocation/1",
                "network": "main",
                "genesis": gen,
                "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
                "proof_path": [{"grant_id": gid_s, "issuance_txid": itx_s}],
                "action": "agent/session",
                "target": tgt_sess,
                "arguments": args,
                "iat": NOW - 5,
                "exp": NOW + 300,
                "nonce": h32(nonce_lbl),
            },
            [k_rc["sk"]],
        )
        return ver.admit_and_reserve(inv, bnd_sess, chain_view(ch), j, ecfg_sess)

    j_12a = sv.FencedJournal(h32("j-12a"), chain_scope=("main", gen))
    r_start = call_sess(j_12a, "start", 60, cfg_sha, "s-start")
    r_halt_omit = call_sess(j_12a, "halt", None, cfg_sha, "s-halt-omit")
    r_halt_1 = call_sess(j_12a, "halt", 1, cfg_sha, "s-halt-1")
    r_halt_0 = call_sess(j_12a, "halt", 0, cfg_sha, "s-halt-0")
    # Class II note: seallink_verifier.py:16113 enforces config_sha256 on checkpoint/halt too,
    # whereas profiles/PROFILE-agent-v1.md:104 specifies checking config_sha256 before op="start".
    r_chk_badcfg = call_sess(j_12a, "checkpoint", 0, h32("wrong-cfg"), "s-chk-badcfg")

    starts_before = [e for e in j_12a.entries if e.get("kind") == "reservation"]
    chk_flood = [(call_sess(j_12a, "checkpoint", 0, cfg_sha, f"s-chk-{i}").verdict, j_12a.pos) for i in range(4)]
    # Verify 0 starts were debited by halt('0') and the 4 checkpoints (starts debit sum stays 1).
    starts_debits = [
        ln["amount"]
        for e in j_12a.entries
        if e.get("kind") == "reservation"
        for ln in e.get("body", {}).get("reservations", [])
        if ln.get("unit") == "starts"
    ]
    print(f"[12a] start(60)            : {r_start.verdict} {r_start.refusal_code}")
    print(f"[12a] halt(omit max_wall)  : {r_halt_omit.verdict} {r_halt_omit.refusal_code} (bricked by default 1s duration debit!)")
    print(f"[12a] halt(max_wall='1')   : {r_halt_1.verdict} {r_halt_1.refusal_code}")
    print(f"[12a] halt(max_wall='0')   : {r_halt_0.verdict} {r_halt_0.refusal_code} (pos-ctrl workaround)")
    print(f"[12a] checkpoint(bad_cfg)  : {r_chk_badcfg.verdict} {r_chk_badcfg.refusal_code} (Class II vs PROFILE-agent-v1:104)")
    print(f"[12a] 4x checkpoint('0')   : {chk_flood} (starts debits={starts_debits}, total={sum(int(d) for d in starts_debits)})")
    assert r_start.verdict == "ADMIT", r_start
    assert r_halt_omit.verdict == "REFUSE" and r_halt_omit.refusal_code == "QUOTA_EXCEEDED", r_halt_omit
    assert r_halt_1.verdict == "REFUSE" and r_halt_1.refusal_code == "QUOTA_EXCEEDED", r_halt_1
    assert r_halt_0.verdict == "ADMIT", r_halt_0
    assert r_chk_badcfg.verdict == "REFUSE" and r_chk_badcfg.refusal_code == "CONTRACT_CONFIG_MISMATCH", r_chk_badcfg
    assert chk_flood == [("ADMIT", 3), ("ADMIT", 4), ("ADMIT", 5), ("ADMIT", 6)], chk_flood
    assert len(starts_before) == 2 and sum(int(d) for d in starts_debits) == 1, starts_debits

    # ------------------------------------------------------------------
    # (12b) mail/read forged arguments.folder="inbox" vs actual_message_meta.folder="receipts"
    # ------------------------------------------------------------------
    tgt_mb = "mailbox:id/alice12:main"
    gp_mr = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": gen,
        "issuer": ipin,
        "recipient": {"mode": "key", "key": k_rc["xonly"]},
        "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
        "recent_block": bh(TIP_H - 60),
        "not_before_height": TIP_H - 50,
        "not_after_height": TIP_H + 400,
        "min_depth": 1,
        "revocation": {
            "mode": "seal",
            "construction": "W",
            "kind": "revocable",
            "seal": {"txid": s_tx, "vout": 0, "script_policy": k_s["owner_pol"]},
        },
        "capabilities": [{"action": "mail/read", "target": tgt_mb, "where": {"folder": {"in": ["inbox", "receipts"]}}}],
    }
    g_mr = sl.sign_envelope(gp_mr, [k_gr["sk"]])
    itx_mr = h32("itx-mr")
    gid_mr = anchor_grant(ch, g_mr, itx_mr, TIP_H - 40, extra_inps=[winp(ch, s_tx, 1, k_s)])
    inv_mr = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
            "proof_path": [{"grant_id": gid_mr, "issuance_txid": itx_mr}],
            "action": "mail/read",
            "target": tgt_mb,
            "arguments": {"folder": "inbox", "message_id": "msg-secret-1"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("mr-forge"),
        },
        [k_rc["sk"]],
    )
    r_mr_exp = ver.admit_and_reserve(
        inv_mr,
        {"grants": [g_mr]},
        chain_view(ch),
        sv.FencedJournal(h32("j-mr-exp"), chain_scope=("main", gen)),
        ecfg,
        actual_message_meta={"folder": "receipts", "sender_domain": "evil.example"},
    )

    # Neg-ctrl: grant narrows folder to eq:"inbox" -> actual_message_meta.folder="receipts" refuses INVOKE_CONSTRAINT_FAILED.
    gp_mr_nc = copy.deepcopy(gp_mr)
    gp_mr_nc["capabilities"][0]["where"] = {"folder": {"eq": "inbox"}}
    g_mr_nc = sl.sign_envelope(gp_mr_nc, [k_gr["sk"]])
    itx_mr_nc = h32("itx-mr-nc")
    gid_mr_nc = anchor_grant(ch, g_mr_nc, itx_mr_nc, TIP_H - 40, extra_inps=[winp(ch, s_tx, 1, k_s)])
    inv_mr_nc = sl.sign_envelope(
        {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
            "proof_path": [{"grant_id": gid_mr_nc, "issuance_txid": itx_mr_nc}],
            "action": "mail/read",
            "target": tgt_mb,
            "arguments": {"folder": "inbox", "message_id": "msg-secret-1"},
            "iat": NOW - 5,
            "exp": NOW + 300,
            "nonce": h32("mr-nc"),
        },
        [k_rc["sk"]],
    )
    r_mr_nc = ver.admit_and_reserve(
        inv_mr_nc,
        {"grants": [g_mr_nc]},
        chain_view(ch),
        sv.FencedJournal(h32("j-mr-nc"), chain_scope=("main", gen)),
        ecfg,
        actual_message_meta={"folder": "receipts", "sender_domain": "evil.example"},
    )
    print(f"[12b] mail/read forged folder='inbox' vs actual='receipts' (in=[inbox,receipts]): {r_mr_exp.verdict} {r_mr_exp.refusal_code}")
    print(f"[12b] mail/read neg-ctrl (where folder eq='inbox')                              : {r_mr_nc.verdict} {r_mr_nc.refusal_code}")
    assert r_mr_exp.verdict == "ADMIT", r_mr_exp
    assert r_mr_nc.verdict == "REFUSE" and r_mr_nc.refusal_code == "INVOKE_CONSTRAINT_FAILED", r_mr_nc

    # ------------------------------------------------------------------
    # (12c) range -> eq/in on uint53 narrowing/matching paradox
    # ------------------------------------------------------------------
    parent_range = {"range": ["1", "10"]}
    eq_str, in_str = {"eq": "5"}, {"in": ["5"]}
    eq_int, in_int = {"eq": 5}, {"in": [5]}

    val_eq_str, nar_eq_str, mat_eq_str = (
        sl.validate_predicate(eq_str),
        sl.narrows_predicate(eq_str, parent_range),
        sl.match_predicate(eq_str, 5),
    )
    val_in_str, nar_in_str, mat_in_str = (
        sl.validate_predicate(in_str),
        sl.narrows_predicate(in_str, parent_range),
        sl.match_predicate(in_str, 5),
    )
    val_eq_int, nar_eq_int, mat_eq_int = (
        sl.validate_predicate(eq_int),
        sl.narrows_predicate(eq_int, parent_range),
        sl.match_predicate(eq_int, 5),
    )
    # Controls: parent range matches uint53 5, and eq:"5" matches string "5".
    mat_parent_int = sl.match_predicate(parent_range, 5)
    mat_eq_str_on_str = sl.match_predicate(eq_str, "5")

    print(f"[12c] eq:'5' vs range['1','10'] on uint53(5): valid={val_eq_str} narrows={nar_eq_str} match_int={mat_eq_str}")
    print(f"[12c] in:['5'] vs range['1','10'] on uint53(5): valid={val_in_str} narrows={nar_in_str} match_int={mat_in_str}")
    print(f"[12c] eq:5 (int) vs range['1','10'] on uint53(5): valid={val_eq_int} narrows={nar_eq_int} match_int={mat_eq_int}")
    print(f"[12c] controls: range matches uint53(5)={mat_parent_int}, eq:'5' matches str('5')={mat_eq_str_on_str}")
    assert val_eq_str is True and nar_eq_str is True and mat_eq_str is False
    assert val_in_str is True and nar_in_str is True and mat_in_str is False
    assert val_eq_int is False and nar_eq_int is False and mat_eq_int is False
    assert mat_parent_int is True and mat_eq_str_on_str is True

    # ------------------------------------------------------------------
    # (12d) Multi-cap first-match order sensitivity
    # ------------------------------------------------------------------
    cap_broad = {
        "action": "mail/read",
        "target": tgt_mb,
        "where": {},
        "quotas": [{"kind": "seallink/count", "resource": tgt_mb, "unit": "reads", "window": "term", "max": "1"}],
    }
    cap_narrow = {
        "action": "mail/read",
        "target": tgt_mb,
        "where": {"folder": {"eq": "inbox"}},
        "quotas": [{"kind": "seallink/count", "resource": tgt_mb, "unit": "reads", "window": "term", "max": "10"}],
    }

    def run_multicap(caps: list[dict], tag: str) -> list[tuple[str, str | None]]:
        gp_mc = copy.deepcopy(gp_mr)
        gp_mc["capabilities"] = caps
        g_mc = sl.sign_envelope(gp_mc, [k_gr["sk"]])
        itx_mc = h32(f"itx-mc-{tag}")
        gid_mc = anchor_grant(ch, g_mc, itx_mc, TIP_H - 40, extra_inps=[winp(ch, s_tx, 1, k_s)])
        j_mc = sv.FencedJournal(h32(f"j-mc-{tag}"), chain_scope=("main", gen))
        results: list[tuple[str, str | None]] = []
        for i in range(2):
            inv_mc = sl.sign_envelope(
                {
                    "type": "seallink-invocation/1",
                    "network": "main",
                    "genesis": gen,
                    "executor": {"name": "id/alice12", "key": k_ex["xonly"]},
                    "proof_path": [{"grant_id": gid_mc, "issuance_txid": itx_mc}],
                    "action": "mail/read",
                    "target": tgt_mb,
                    "arguments": {"folder": "inbox", "message_id": f"m-{i}"},
                    "iat": NOW - 5,
                    "exp": NOW + 300,
                    "nonce": h32(f"mc-{tag}-{i}"),
                },
                [k_rc["sk"]],
            )
            res = ver.admit_and_reserve(
                inv_mc, {"grants": [g_mc]}, chain_view(ch), j_mc, ecfg, actual_message_meta={"folder": "inbox"}
            )
            results.append((res.verdict, res.refusal_code))
        return results

    mc_broad_first = run_multicap([cap_broad, cap_narrow], "broad-first")
    mc_narrow_first = run_multicap([cap_narrow, cap_broad], "narrow-first")
    print(f"[12d] [broad(max=1), narrow(max=10)] : {mc_broad_first}")
    print(f"[12d] [narrow(max=10), broad(max=1)] : {mc_narrow_first}")
    assert mc_broad_first == [("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED")], mc_broad_first
    assert mc_narrow_first == [("ADMIT", None), ("ADMIT", None)], mc_narrow_first

    print("PASS: poc_42_surface5_profile_constraints_mediums")


if __name__ == "__main__":
    main()
