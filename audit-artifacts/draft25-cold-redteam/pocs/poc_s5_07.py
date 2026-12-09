#!/usr/bin/env python3
"""
PoC for H-S5-07 (Class II — Confirmed Spec-Only / Clean-Room Divergence, MEDIUM):
`spec/SPEC-06-grants-and-delegation.md §5` L189 enumerates the `verify_bearer_session`
contract checks as `contract.config_sha256 == executor_cfg.runtime_config_sha256` ONLY —
omitting `arguments.config_sha256 == contract.config_sha256` across `agent/session`
(`start`, `checkpoint`, `halt`), contradicting `profiles/PROFILE-agent-v1.md §6` L104 (`F-15B`).

Empirical contrast:
  1. The mismatched-`arguments.config_sha256` payloads on `start`, `checkpoint`, and `halt`
     ALL pass strict Draft 2020-12 `AgentSessionArgs` JSON Schema validation AND satisfy every
     check written in `SPEC-06 §5` L189 (clean-room Go/Rust implementing `SPEC-06 §5` verbatim
     ADMITS them!).
  2. Reference `tools/seallink_verifier.py:20139-20147` + `18051-18059` rejects ALL THREE with
     `CONTRACT_CONFIG_MISMATCH` by delegating `inv_arguments=arguments` into
     `_verify_contract_disclosed_clauses`.
"""
from __future__ import annotations

import re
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
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-07:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-07:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"

    # 1. Verify exact normative prose gap in SPEC-06 §5 vs PROFILE-agent-v1 §6:
    spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    sec5_start = spec06.index("## 5. Bearer Sessions")
    sec6_start = spec06.index("## 6. Anti-Rollback Fenced Journals")
    spec06_s5 = spec06[sec5_start:sec6_start]
    assert "runtime_config_sha256 == contract.config_sha256" in spec06_s5
    assert "arguments.config_sha256" not in spec06_s5, "SPEC-06 §5 unexpectedly mentions arguments.config_sha256"

    prof_agent = (ROOT / "profiles/PROFILE-agent-v1.md").read_text(encoding="utf-8")
    assert "both `contract.config_sha256` and `arguments.config_sha256`" in prof_agent

    # 2. Build a real schema-valid agent/session bearer session with contract.config_sha256 == cfg_good
    ver = Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "bearer-sessions"},
    )
    k_host_own = _kp("host-own")
    k_host_gr = _kp("host-gr")
    k_host_rcpt = _kp("host-rcpt")
    k_ag = _kp("ag")
    k_cseal = _kp("cseal")
    k_gseal = _kp("gseal")
    fund_k = _kp("fund")

    tip_h = 750000
    now = 1770000000
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_txid = _h32("fund-tx")
    cseal_txid = _h32("cseal-tx")
    gseal_txid = _h32("gseal-tx")
    ganc_txid = _h32("ganc-tx")
    a_host_txid = _h32("ah-tx")
    a_ag_txid = _h32("aa-tx")
    cfg_good = _h32("good-cfg")
    cfg_rogue = _h32("rogue-cfg")

    host_reg = {"txid": _h32("host-reg"), "vout": 0}
    host_pin = {"name": "id/station", "owner_policy": k_host_own["owner_pol"], "registration": host_reg}
    target = "station:id/station:slot1"

    c_obj = {
        "clause_commitments": [_h32("cl0")],
        "config_sha256": cfg_good,
        "contract_salt": _h32("csalt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {"name_pin": host_pin, "party_id": "host", "role": "station_host", "signing_policy": {"m": 1, "pks": [k_host_gr["xonly"]]}},
            {"party_id": "agent", "role": "agent", "signing_policy": {"m": 1, "pks": [k_ag["xonly"]]}},
        ],
        "profile": "seallink-agent-v1",
        "seal": {"script_policy": k_cseal["owner_pol"], "txid": cseal_txid, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": tip_h + 2000, "not_before_height": tip_h - 100},
    }
    cid = sl.object_id(c_obj)
    assent_host = sl.sign_envelope(
        {"expires_at": now + 3600, "genesis": GENESIS, "issued_at": now - 7200, "network": "main", "nonce": _h32("nh"), "party_id": "host", "party_name": "id/station", "party_role": "station_host", "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
        [k_host_gr["sk"]],
    )
    assent_ag = sl.sign_envelope(
        {"expires_at": now + 3600, "genesis": GENESIS, "issued_at": now - 7200, "network": "main", "nonce": _h32("na"), "party_id": "agent", "party_role": "agent", "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"},
        [k_ag["sk"]],
    )
    gp = {
        "capabilities": [
            {
                "action": "agent/session",
                "quotas": [
                    {"kind": "seallink/count", "max": "10", "resource": target, "unit": "starts", "window": "term"},
                    {"kind": "seallink/duration", "max": "3600", "resource": target, "unit": "seconds", "window": "term"},
                ],
                "target": target,
                "where": {},
            }
        ],
        "contract_id": cid,
        "executor": {"key": k_host_rcpt["xonly"], "name": "id/station"},
        "genesis": GENESIS,
        "issuer": {**host_pin, "role_policy": {"m": 1, "pks": [k_host_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 5,
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"key": k_ag["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal["owner_pol"], "txid": gseal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g_env = sl.sign_envelope(gp, [k_host_gr["sk"]])
    gid = sl.object_id(gp)
    iss_commit = sl.signing_digest({"contract_id": cid, "genesis": GENESIS, "grant_content_addr": sl.content_addr(g_env), "grant_id": gid, "type": "seallink-issuance/1"}).hex()
    host_hist = make_name_history("id/station", host_reg, k_host_own["owner_pol"], {"link": {"grant": k_host_gr["xonly"]}}, first_height=tip_h - 2000, update_height=tip_h - 1000)
    for u in host_hist["updates"]:
        u["block_hash"] = _h32(f"blk-{u['confirmed_height']}")
        u["block_time"] = btimes[str(u["confirmed_height"])]

    ch = ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _h32(f"blk-{tip_h}"),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}, "end": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": {"id/station": host_hist},
        "txs": {
            fund_txid: {"block_hash": _h32(f"blk-{tip_h - 2500}"), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000000}}},
            cseal_txid: {"block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000}}},
            gseal_txid: {"block_hash": _h32(f"blk-{tip_h - 8}"), "block_time": btimes[str(tip_h - 8)], "confirmed_height": tip_h - 8, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_gseal["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
            ganc_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(gseal_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, iss_commit).hex(), "value_sat": 0}}},
            a_host_txid: {"block_hash": _h32(f"blk-{tip_h - 10}"), "block_time": btimes[str(tip_h - 10)], "confirmed_height": tip_h - 10, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(assent_host)).hex(), "value_sat": 0}}},
            a_ag_txid: {"block_hash": _h32(f"blk-{tip_h - 10}"), "block_time": btimes[str(tip_h - 10)], "confirmed_height": tip_h - 10, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(assent_ag)).hex(), "value_sat": 0}}},
        },
    })
    ecfg = {"name": "id/station", "key": k_host_rcpt["xonly"], "pin": host_pin, "runtime_config_sha256": cfg_good}
    j = FencedJournal(_h32("j"), chain_scope=("main", GENESIS))
    sb = _h32("sb")
    open_p = {
        "executor": {"key": k_host_rcpt["xonly"], "name": "id/station"}, "exp": now + 600, "genesis": GENESIS, "iat": now - 10,
        "network": "main", "nonce": "a" * 64, "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": ganc_txid}],
        "quotas": [
            {"kind": "seallink/count", "max": "10", "resource": target, "unit": "starts", "window": "term"},
            {"kind": "seallink/duration", "max": "3600", "resource": target, "unit": "seconds", "window": "term"},
        ],
        "slot_binding": sb, "type": "seallink-session-open/1",
    }
    r_open = ver.verify_session_open(
        sl.sign_envelope(open_p, [k_ag["sk"]]),
        {"assent_anchors": {"agent": a_ag_txid, "host": a_host_txid}, "contract": c_obj, "contract_assents": [assent_host, assent_ag], "grants": [g_env]},
        ch, j, ecfg,
    )
    assert r_open.verdict == "ADMIT", f"open failed: {r_open}"
    tok = r_open.details["bearer_token"]

    # 3. Positive spec-gap contrast vs reference implementation defense across start/checkpoint/halt:
    bad_args_cases = [
        {"config_sha256": cfg_rogue, "max_wall_sec": "60", "op": "start", "session_slot": "s1"},
        {"config_sha256": cfg_rogue, "max_wall_sec": "60", "op": "checkpoint", "session_slot": "s1"},
        {"config_sha256": cfg_rogue, "op": "halt", "session_slot": "s1"},
    ]
    for bad_args in bad_args_cases:
        # Passes strict Draft 2020-12 AgentSessionArgs schema AND satisfies SPEC-06 §5 L189 (contract.config_sha256 == runtime_config_sha256)!
        assert validate_against_schema("schemas/profile-agent.schema.json#/$defs/AgentSessionArgs", bad_args, require_jsonschema=True) is None
        assert c_obj["config_sha256"] == ecfg["runtime_config_sha256"]
        # Reference tools/seallink_verifier.py:20139-20147 rejects via _verify_contract_disclosed_clauses (undocumented in SPEC-06 §5 L189)!
        r_ref = ver.verify_bearer_session(
            tok, sb, ch, j, grant_env=g_env, contract_env=c_obj,
            action="agent/session", target=target, arguments=bad_args, executor_cfg=ecfg,
        )
        assert r_ref.verdict == "REFUSE" and r_ref.refusal_code == "CONTRACT_CONFIG_MISMATCH", f"ref defense failed: {r_ref}"

    # Negative control: matching arguments.config_sha256 == cfg_good IS admitted!
    r_ok = ver.verify_bearer_session(
        tok, sb, ch, j, grant_env=g_env, contract_env=c_obj,
        action="agent/session", target=target,
        arguments={"config_sha256": cfg_good, "max_wall_sec": "60", "op": "start", "session_slot": "s1"},
        executor_cfg=ecfg,
    )
    assert r_ok.verdict == "ADMIT", f"matching config_sha256 failed: {r_ok}"

    print("PASS H-S5-07 (Class II, MEDIUM): SPEC-06 §5 L189 omits arguments.config_sha256 == contract.config_sha256 (contradicting PROFILE-agent-v1 §6 L104), while reference seallink_verifier.py:20139-20147 defends it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
