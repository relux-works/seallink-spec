#!/usr/bin/env python3
"""
PoC for P2-S5-01 (New Phase-2 Second-Order Code Bug — Class I, HIGH):
Session-state machine & member_entry_seal immutability defects in `FencedJournal`
(`tools/seallink_verifier.py:1464-1487, 1746-1752`) and `verify_session_open`
(`tools/seallink_verifier.py:19404-19408`, violating `SPEC-06 §5` L184-185 & `§6` L216):

1. Orphan `op="extend"` materialization: `FencedJournal.append("session-state", {"op": "extend", ...})`
   (and `replay_persisted_entries`) skips all state checks when `prev_ss_chk is None` (`L1467`),
   materializing a live unclosed bearer session (`closed=False`, indexed in `sessions_by_id` AND
   `sessions[token_sha256]`) WITHOUT any prior `op="open"`!
2. Duplicate / orphan `op="close"`: `FencedJournal.append("session-state", {"op": "close", ...})`
   accepts `op="close"` on an already-closed session (and on a never-opened session), violating
   monotonic terminal close semantics.
3. End-to-end `member_entry_seal` overwrite on `verify_session_open(op="extend")`: Unlike
   `opener_auth_seal` (locked immutable at `L1747` & `L19397`), `verify_session_open` (`L19404-19408`)
   and `FencedJournal.append` (`L1751-1752`) overwrite `existing["member_entry_seal"]` (`seal_A`)
   with a second operator's `seal_B` during `op="extend"`. When Operator A subsequently revokes
   `seal_A` on-chain, `verify_bearer_session` STILL returns `ADMIT` instead of fast-to-halt
   `SESSION_INVALID`!

Negative controls:
- Duplicate `op="open"` on an existing `session_id` IS rejected (`SESSION_INVALID`).
- `op="extend"` on a closed `session_id` IS rejected (`SESSION_INVALID`).
- `opener_auth_seal` IS preserved immutable across `op="extend"` (`L1747`, `L19397`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ChainView,
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-p2-01:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-p2-01:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    now = 1770000000
    tip_h = 750000
    scope = ("main", GENESIS)

    # =========================================================================
    # VECTOR 1 & 2: FencedJournal orphan op="extend" & duplicate op="close"
    # =========================================================================
    jid = _h32("j-state-machine")
    j = FencedJournal(jid, chain_scope=scope)
    orphan_sid = _h32("never-opened-sid")
    orphan_tok = _h32("orphan-tok")
    orphan_gid = _h32("gid-1")
    seal_a = {"script_policy": _kp("sa")["owner_pol"], "txid": _h32("seal-a"), "vout": 0}
    seal_b = {"script_policy": _kp("sb")["owner_pol"], "txid": _h32("seal-b"), "vout": 0}
    oa_1 = {"script_policy": _kp("oa1")["owner_pol"], "txid": _h32("oa-1"), "vout": 0}
    oa_2 = {"script_policy": _kp("oa2")["owner_pol"], "txid": _h32("oa-2"), "vout": 0}

    # Exploit 1A: Orphan op="extend" with NO prior op="open" materializes a live session!
    j.append(
        "session-state",
        {
            "expires_at": now + 1800,
            "grant_id": orphan_gid,
            "member_entry_seal": seal_a,
            "nonce": _h32("n-orphan-ext"),
            "op": "extend",
            "opener_auth_seal": oa_1,
            "recorded_at": now,
            "request_id": _h32("req-orphan-ext"),
            "session_id": orphan_sid,
            "slot_binding": "slot-orphan",
            "token_sha256": orphan_tok,
        },
    )
    assert orphan_sid in j.sessions_by_id
    assert j.sessions_by_id[orphan_sid]["closed"] is False
    assert orphan_tok in j.sessions and j.sessions[orphan_tok]["session_id"] == orphan_sid

    # Exploit 1B: Direct FencedJournal op="extend" overwrites member_entry_seal (seal_a -> seal_b)
    # while opener_auth_seal IS kept immutable (oa_1 != oa_2) — stark asymmetry!
    j.append(
        "session-state",
        {
            "expires_at": now + 2400,
            "grant_id": orphan_gid,
            "member_entry_seal": seal_b,
            "nonce": _h32("n-overwrite-seal"),
            "op": "extend",
            "opener_auth_seal": oa_2,
            "recorded_at": now + 10,
            "request_id": _h32("req-overwrite-seal"),
            "session_id": orphan_sid,
            "slot_binding": "slot-orphan",
            "token_sha256": orphan_tok,
        },
    )
    assert j.sessions_by_id[orphan_sid]["opener_auth_seal"] == oa_1, "Negative control: opener_auth_seal IS preserved immutable"
    assert j.sessions_by_id[orphan_sid]["member_entry_seal"] == seal_b, "BUG: member_entry_seal WAS overwritten from seal_a to seal_b!"

    # Exploit 2: Close session, then append a SECOND duplicate op="close" on the already-closed session!
    j.append(
        "session-state",
        {
            "expires_at": now + 2400,
            "grant_id": orphan_gid,
            "nonce": _h32("n-close-1"),
            "op": "close",
            "recorded_at": now + 20,
            "request_id": _h32("req-close-1"),
            "session_id": orphan_sid,
            "slot_binding": "slot-orphan",
        },
    )
    pos_after_close1 = j.pos
    j.append(
        "session-state",
        {
            "expires_at": now + 2400,
            "grant_id": orphan_gid,
            "nonce": _h32("n-close-2"),
            "op": "close",
            "recorded_at": now + 30,
            "request_id": _h32("req-close-2"),
            "session_id": orphan_sid,
            "slot_binding": "slot-orphan",
        },
    )
    assert j.pos == pos_after_close1 + 1, "BUG: duplicate op='close' on already-closed session was accepted!"

    # Also verify replay_persisted_entries faithfully replays the orphan extend + overwrite + duplicate close!
    j_replayed = FencedJournal.replay_persisted_entries(
        jid,
        copy.deepcopy(j.entries),
        chain_scope=scope,
        witness_pos=j.pos,
        witness_commitment=j.commitment,
        write_token=j.write_token,
        require_witness=True,
    )
    assert j_replayed.pos == j.pos and j_replayed.sessions_by_id[orphan_sid]["member_entry_seal"] == seal_b

    # Negative Control 1: Duplicate op="open" on existing session_id IS rejected (SESSION_INVALID).
    try:
        j.append(
            "session-state",
            {
                "expires_at": now + 3000,
                "grant_id": orphan_gid,
                "nonce": _h32("n-dup-open"),
                "op": "open",
                "recorded_at": now + 40,
                "request_id": _h32("req-dup-open"),
                "session_id": orphan_sid,
                "slot_binding": "slot-orphan",
                "token_sha256": _h32("fresh-tok-1"),
            },
        )
        raise AssertionError("Expected SESSION_INVALID on duplicate op='open'")
    except ValueError as exc:
        assert str(exc) == "SESSION_INVALID"

    # Negative Control 2: op="extend" on a closed session_id IS rejected (SESSION_INVALID).
    try:
        j.append(
            "session-state",
            {
                "expires_at": now + 3000,
                "grant_id": orphan_gid,
                "nonce": _h32("n-closed-ext"),
                "op": "extend",
                "recorded_at": now + 50,
                "request_id": _h32("req-closed-ext"),
                "session_id": orphan_sid,
                "slot_binding": "slot-orphan",
                "token_sha256": _h32("fresh-tok-2"),
            },
        )
        raise AssertionError("Expected SESSION_INVALID on op='extend' after close")
    except ValueError as exc:
        assert str(exc) == "SESSION_INVALID"

    # =========================================================================
    # VECTOR 3: End-to-end verify_session_open(op="extend") overwrites
    #           member_entry_seal (seal_A -> seal_B), defeating fast-to-halt
    #           when Operator A revokes seal_A on-chain!
    # =========================================================================
    ver = Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "bearer-sessions"},
    )
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("fund")
    fund_txid = _h32("fund-tx")

    k_iss_own = _kp("iss-own")
    k_iss_gr = _kp("iss-gr")
    k_del = _kp("del-key")
    k_cseal_key = _kp("cseal-key")
    k_rcpt_own = _kp("rcpt-own")
    k_rcpt_auth = _kp("rcpt-auth")
    k_rcpt_aseal = _kp("rcpt-aseal")
    k_op_a_own = _kp("op-a-own")
    k_op_b_own = _kp("op-b-own")
    k_exec = _kp("exec")
    k_rseal = _kp("rseal")
    k_stop = _kp("stop")
    k_mseal_a = _kp("mseal-a")
    k_mseal_b = _kp("mseal-b")

    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    iss_pin = {"name": "id/root", "owner_policy": k_iss_own["owner_pol"], "registration": iss_reg}
    rcpt_reg = {"txid": _h32("rcpt-reg"), "vout": 0}
    rcpt_pin = {"name": "id/alice", "owner_policy": k_rcpt_own["owner_pol"], "registration": rcpt_reg}
    op_a_reg = {"txid": _h32("op-a-reg"), "vout": 0}
    op_a_pin = {"name": "id/op-a", "owner_policy": k_op_a_own["owner_pol"], "registration": op_a_reg}
    op_b_reg = {"txid": _h32("op-b-reg"), "vout": 0}
    op_b_pin = {"name": "id/op-b", "owner_policy": k_op_b_own["owner_pol"], "registration": op_b_reg}
    exec_pin = {"name": "id/mail-svc", "owner_policy": k_exec["owner_pol"], "registration": {"txid": _h32("exec-reg"), "vout": 0}}
    exec_cfg = {"actions": ["mail/read"], "key": k_exec["xonly"], "name": "id/mail-svc", "pin": exec_pin, "mailbox_bindings": {"mailbox:id/root:primary": {"name": "id/root", "registration": iss_reg}}}
    root_man = {"network": "main", "owner": "id/root", "providers": [{"label": "primary", "provider": exec_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}

    rseal_txid = _h32("rseal-tx")
    stop_txid = _h32("stop-tx")
    cseal_txid = _h32("cseal-tx")
    aseal_txid = _h32("aseal-tx")
    mseal_a_txid = _h32("mseal-a-tx")
    mseal_b_txid = _h32("mseal-b-tx")
    ranc_txid = _h32("ranc-tx")
    canc_txid = _h32("canc-tx")

    # Recipient auth entry (depth-16)
    auth_entry = {
        "key": k_rcpt_auth["xonly"],
        "label": "alice-auth",
        "network": "main",
        "owner": "id/alice",
        "salt": _h32("auth-salt"),
        "seal": {"script_policy": k_rcpt_aseal["owner_pol"], "txid": aseal_txid, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    aroot, aproofs = sl.build_salted_set_merkle([auth_entry], depth=16, mask_seed=bytes.fromhex(_h32("amask")))
    ahead = {"merkle_root": aroot, "network": "main", "owner": "id/alice", "seq": 1, "set_kind": "auth", "type": "seallink-set-head/1"}
    rcpt_man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ahead)}}, "type": "seallink-manifest/1"}
    rcpt_auth_proof = {"entry": auth_entry, "head": ahead, "proof": aproofs[sl.signing_digest(auth_entry).hex()]}

    # Operator A & Operator B member sets (depth-34) both enrolling id/alice with distinct seals (seal_A vs seal_B)
    mem_a = {
        "name": "id/alice",
        "network": "main",
        "owner": "id/op-a",
        "owner_policy": k_rcpt_own["owner_pol"],
        "registration": rcpt_reg,
        "salt": _h32("mem-a-salt"),
        "seal": {"script_policy": k_mseal_a["owner_pol"], "txid": mseal_a_txid, "vout": 0},
        "type": "seallink-member-entry/1",
    }
    mroot_a, mproofs_a = sl.build_salted_set_merkle([mem_a], depth=34, mask_seed=bytes.fromhex(_h32("mmask-a")))
    mhead_a = {"merkle_root": mroot_a, "network": "main", "owner": "id/op-a", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
    op_a_man = {"network": "main", "owner": "id/op-a", "seq": 1, "sets": {"members": {"seq": 1, "sha256": sl.content_addr(mhead_a)}}, "type": "seallink-manifest/1"}
    mp_a = {"entry": mem_a, "head": mhead_a, "proof": mproofs_a[sl.signing_digest(mem_a).hex()]}

    mem_b = {
        "name": "id/alice",
        "network": "main",
        "owner": "id/op-b",
        "owner_policy": k_rcpt_own["owner_pol"],
        "registration": rcpt_reg,
        "salt": _h32("mem-b-salt"),
        "seal": {"script_policy": k_mseal_b["owner_pol"], "txid": mseal_b_txid, "vout": 0},
        "type": "seallink-member-entry/1",
    }
    mroot_b, mproofs_b = sl.build_salted_set_merkle([mem_b], depth=34, mask_seed=bytes.fromhex(_h32("mmask-b")))
    mhead_b = {"merkle_root": mroot_b, "network": "main", "owner": "id/op-b", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
    op_b_man = {"network": "main", "owner": "id/op-b", "seq": 1, "sets": {"members": {"seq": 1, "sha256": sl.content_addr(mhead_b)}}, "type": "seallink-manifest/1"}
    mp_b = {"entry": mem_b, "head": mhead_b, "proof": mproofs_b[sl.signing_digest(mem_b).hex()]}

    cap_read = {
        "action": "mail/read",
        "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/root:primary", "unit": "messages", "window": "term"}],
        "target": "mailbox:id/root:primary",
        "where": {},
    }
    root_gp = {
        "capabilities": [cap_read],
        "delegate": {
            "child_seal_key": k_cseal_key["pk33"],
            "groups": [
                {
                    "ranges": [{"count": 1, "first": 0, "script_policy": k_stop["owner_pol"], "txid": stop_txid}],
                    "template": {
                        "capabilities": [cap_read],
                        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
                        "notary_mode": "none",
                        "recipient_rule": {"mode": "member_class", "operators": [op_a_pin, op_b_pin]},
                    },
                }
            ],
            "key": k_del["xonly"],
            "pools": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/root:primary", "unit": "messages", "window": "term"}],
        },
        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
        "genesis": GENESIS,
        "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 10,
        "recent_block": _h32(f"blk-{tip_h - 12}"),
        "recipient": {"mode": "key", "key": k_del["xonly"]},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_rseal["owner_pol"], "txid": rseal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    root_env = sl.sign_envelope(root_gp, [k_iss_gr["sk"]])
    root_gid = sl.object_id(root_gp)

    child_gp = {
        "capabilities": [cap_read],
        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
        "genesis": GENESIS,
        "network": "main",
        "not_after_height": tip_h + 500,
        "not_before_height": tip_h - 5,
        "parent": {"grant_id": root_gid, "ordinal": 1},
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"mode": "name", **rcpt_pin},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_cseal_key["owner_pol"], "txid": cseal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    child_env = sl.sign_envelope(child_gp, [k_del["sk"]])
    child_gid = sl.object_id(child_gp)

    r_commit = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(root_env), "grant_id": root_gid, "type": "seallink-issuance/1"}).hex()
    c_commit = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(child_env), "grant_id": child_gid, "type": "seallink-issuance/1"}).hex()

    hists = {
        "id/root": make_name_history("id/root", iss_reg, k_iss_own["owner_pol"], {"link": {"grant": k_iss_gr["xonly"]}, "m": {"h": sl.content_addr(root_man), "s": 1}}, first_height=tip_h - 2000, update_height=tip_h - 1000),
        "id/alice": make_name_history("id/alice", rcpt_reg, k_rcpt_own["owner_pol"], {"m": {"h": sl.content_addr(rcpt_man), "s": 1}}, first_height=tip_h - 2000, update_height=tip_h - 1000),
        "id/op-a": make_name_history("id/op-a", op_a_reg, k_op_a_own["owner_pol"], {"m": {"h": sl.content_addr(op_a_man), "s": 1}}, first_height=tip_h - 2000, update_height=tip_h - 1000),
        "id/op-b": make_name_history("id/op-b", op_b_reg, k_op_b_own["owner_pol"], {"m": {"h": sl.content_addr(op_b_man), "s": 1}}, first_height=tip_h - 2000, update_height=tip_h - 1000),
    }
    for hist in hists.values():
        for u in hist["updates"]:
            u["block_hash"] = _h32(f"blk-{u['confirmed_height']}")
            u["block_time"] = btimes[str(u["confirmed_height"])]

    base_txs = {
        fund_txid: {"block_hash": _h32(f"blk-{tip_h - 2500}"), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000000}}},
        rseal_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_rseal["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
        stop_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_stop["spk"], "value_sat": 1000}}},
        cseal_txid: {"block_hash": _h32(f"blk-{tip_h - 10}"), "block_time": btimes[str(tip_h - 10)], "confirmed_height": tip_h - 10, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_cseal_key["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
        aseal_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_rcpt_aseal["spk"], "value_sat": 1000}}},
        mseal_a_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_mseal_a["spk"], "value_sat": 1000}}},
        mseal_b_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_mseal_b["spk"], "value_sat": 1000}}},
        ranc_txid: {"block_hash": _h32(f"blk-{tip_h - 11}"), "block_time": btimes[str(tip_h - 11)], "confirmed_height": tip_h - 11, "inputs": [make_segwit_input(rseal_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, r_commit).hex(), "value_sat": 0}}},
        canc_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(cseal_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"]), make_segwit_input(stop_txid, 0, witness_extra=[k_stop["pk33"]], prevout_script_pubkey_hex=k_stop["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, c_commit).hex(), "value_sat": 0}}},
    }
    ch_dict = {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _h32(f"blk-{tip_h}"),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}, "end": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": hists, "txs": base_txs,
    }
    ch1 = ChainView(copy.deepcopy(ch_dict))
    j_sess = FencedJournal(_h32("j-sess"), chain_scope=scope)

    ppath = [{"grant_id": root_gid, "issuance_txid": ranc_txid}, {"grant_id": child_gid, "issuance_txid": canc_txid}]
    open_p = {
        "executor": {"key": k_exec["xonly"], "name": "id/mail-svc"},
        "exp": now + 1800,
        "genesis": GENESIS,
        "iat": now - 10,
        "network": "main",
        "nonce": _h32("open-nonce"),
        "op": "open",
        "proof_path": ppath,
        "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/root:primary", "unit": "messages", "window": "term"}],
        "slot_binding": "slot-1",
        "type": "seallink-session-open/1",
    }
    open_env = sl.sign_envelope(open_p, [k_rcpt_auth["sk"]])
    sid_live = sl.object_id(open_p)
    tok_live = "a" * 64

    # Step 1: Open session under Operator A -> pins member_entry_seal = mseal_a_txid!
    bundle_a = {
        "grants": [root_env, child_env],
        "manifests": {"id/alice": rcpt_man, "id/op-a": op_a_man, "id/root": root_man},
        "member_proofs": {"id/op-a": mp_a},
        "recipient_auth_proof": rcpt_auth_proof,
    }
    r_open = ver.verify_session_open(open_env, bundle_a, ch1, j_sess, executor_cfg=exec_cfg, bearer_token=tok_live)
    assert r_open.verdict == "ADMIT", f"open failed: {r_open}"
    assert j_sess.sessions_by_id[sid_live]["member_entry_seal"]["txid"] == mseal_a_txid

    # Step 2: Extend session presenting ONLY Operator B's member_proof -> OVERWRITES member_entry_seal to mseal_b_txid!
    ext_p = {
        **open_p,
        "exp": now + 2400,
        "nonce": _h32("ext-nonce"),
        "op": "extend",
        "session_id": sid_live,
    }
    ext_env = sl.sign_envelope(ext_p, [k_rcpt_auth["sk"]])
    bundle_b = {
        "grants": [root_env, child_env],
        "manifests": {"id/alice": rcpt_man, "id/op-b": op_b_man, "id/root": root_man},
        "member_proofs": {"id/op-b": mp_b},
        "recipient_auth_proof": rcpt_auth_proof,
    }
    r_ext = ver.verify_session_open(ext_env, bundle_b, ch1, j_sess, executor_cfg=exec_cfg, bearer_token=tok_live)
    assert r_ext.verdict == "ADMIT", f"extend failed: {r_ext}"
    assert j_sess.sessions_by_id[sid_live]["member_entry_seal"]["txid"] == mseal_b_txid, "BUG: verify_session_open(op='extend') overwrote member_entry_seal from seal_A to seal_B!"

    # Step 3: Operator A revokes seal_A on-chain -> verify_bearer_session STILL returns ADMIT!
    ch2_dict = copy.deepcopy(ch_dict)
    ch2_dict["txs"][mseal_a_txid]["outputs"]["0"]["spent"] = True
    ch2_dict["txs"][mseal_a_txid]["outputs"]["0"]["spent_by_txid"] = _h32("revoke-a-tx")
    ch2 = ChainView(ch2_dict)
    r_use = ver.verify_bearer_session(
        tok_live,
        "slot-1",
        ch2,
        j_sess,
        grant_env=child_env,
        parent_grant_env=root_env,
        executor_cfg=exec_cfg,
        presented_manifests={"id/root": root_man},
        action="mail/read",
        target="mailbox:id/root:primary",
        arguments={"folder": "INBOX", "message_id": "msg-1"},
        actual_message_meta={"folder": "INBOX", "from": "bob@example.org", "size_bytes": 100},
    )
    assert r_use.verdict == "ADMIT", f"Expected ADMIT after seal_A revoked (due to overwrite to seal_B), got {r_use}"

    print("PASS P2-S5-01 (Class I, HIGH): Orphan op='extend' materializes live session, duplicate op='close' accepted, and verify_session_open(op='extend') overwrites member_entry_seal defeating Operator A revocation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
