#!/usr/bin/env python3
"""
PoC for P2-S5-02 (New Phase-2 Second-Order Code Bug — Class I, MEDIUM):
Three bearer-session specification-vs-implementation defects in `verify_session_open`
(`tools/seallink_verifier.py:19322-19332`) and `verify_bearer_session`
(`tools/seallink_verifier.py:19972-20150`):

1. `verify_session_open` (`L19322-19332`) requires an EXACT 4-tuple `(kind, resource, unit, window)`
   match against `grant_q_caps`, refusing lawful stricter-window `session.quotas` (e.g., narrowing
   grant's `window="term", max="50"` with `window="seconds:60", max="5"`) with `SESSION_INVALID` —
   directly contradicting `SPEC-06 §5` L191 clause `(i)` (`"(sq.kind, sq.resource, sq.unit) appears
   in matched_cap.quotas (different window)"`) and making clause `(i)` unreachable via `verify_session_open`!
2. `verify_bearer_session` (`L19972-20150`) OMITS the `requires_contract` check (`GRANT_CONTRACT_REQUIRED`)
   AND the `agent/session` `config_sha256` gate when `contract_id` is absent — ADMITTING an
   `agent/session` call on a seeded session backed by a unilateral grant with NO `contract_id`!
   (Negative control: `verify_session_open` DOES reject the same unilateral grant with `GRANT_CONTRACT_REQUIRED`.)
3. `verify_bearer_session` (`L20128, L20139`) calls `_verify_contract_disclosed_clauses(..., leaf_gp=gp)`
   WITHOUT passing `root_gp=parent_gp`, completely skipping `D24-FIX-11 (F-06 #b)` (`parent_gp["delegate"]`
   template & `delegate.pools` bounding against contract `machine_terms`, `L18034-18045`) on depth-2
   bearer sessions!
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
    sk = sl.deterministic_privkey(f"poc-s5-p2-02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-p2-02:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    ver = Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "bearer-sessions"},
    )
    tip_h = 750000
    now = 1770000000
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("fund")
    fund_txid = _h32("fund-tx")

    k_iss_own = _kp("iss-own")
    k_iss_gr = _kp("iss-gr")
    k_rcpt = _kp("rcpt")
    k_exec = _kp("exec")
    k_gseal1 = _kp("gseal1")
    k_gseal2 = _kp("gseal2")

    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    iss_pin = {"name": "id/alice", "owner_policy": k_iss_own["owner_pol"], "registration": iss_reg}

    gseal1_txid = _h32("gseal1-tx")
    ganc1_txid = _h32("ganc1-tx")
    gseal2_txid = _h32("gseal2-tx")
    ganc2_txid = _h32("ganc2-tx")

    # --- Grant 1: mail/read with window="term", max="50" ---
    gp1 = {
        "capabilities": [
            {
                "action": "mail/read",
                "quotas": [{"kind": "seallink/count", "max": "50", "resource": "mailbox:id/alice:primary", "unit": "messages", "window": "term"}],
                "target": "mailbox:id/alice:primary",
                "where": {},
            }
        ],
        "executor": {"key": k_exec["xonly"], "name": "id/svc"},
        "genesis": GENESIS,
        "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 5,
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"mode": "key", "key": k_rcpt["xonly"]},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal1["owner_pol"], "txid": gseal1_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g1_env = sl.sign_envelope(gp1, [k_iss_gr["sk"]])
    gid1 = sl.object_id(gp1)
    c1 = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g1_env), "grant_id": gid1, "type": "seallink-issuance/1"}).hex()

    # --- Grant 2: unilateral agent/session grant (NO contract_id! violates requires_contract=true!) ---
    gp2 = {
        "capabilities": [
            {
                "action": "agent/session",
                "quotas": [
                    {"kind": "seallink/count", "max": "5", "resource": "station:id/svc:s1", "unit": "starts", "window": "term"},
                    {"kind": "seallink/duration", "max": "3600", "resource": "station:id/svc:s1", "unit": "seconds", "window": "term"},
                ],
                "target": "station:id/svc:s1",
                "where": {},
            }
        ],
        "executor": {"key": k_exec["xonly"], "name": "id/svc"},
        "genesis": GENESIS,
        "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 5,
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"mode": "key", "key": k_rcpt["xonly"]},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal2["owner_pol"], "txid": gseal2_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g2_env = sl.sign_envelope(gp2, [k_iss_gr["sk"]])
    gid2 = sl.object_id(gp2)
    c2 = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g2_env), "grant_id": gid2, "type": "seallink-issuance/1"}).hex()

    exec_pin = {"name": "id/svc", "owner_policy": k_exec["owner_pol"], "registration": {"txid": _h32("exec-reg"), "vout": 0}}
    alice_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "primary", "provider": exec_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    alice_hist = make_name_history("id/alice", iss_reg, k_iss_own["owner_pol"], {"link": {"grant": k_iss_gr["xonly"]}, "m": {"h": sl.content_addr(alice_man), "s": 1}}, first_height=tip_h - 2000, update_height=tip_h - 1000)
    for u in alice_hist["updates"]:
        u["block_hash"] = _h32(f"blk-{u['confirmed_height']}")
        u["block_time"] = btimes[str(u["confirmed_height"])]

    ch = ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _h32(f"blk-{tip_h}"),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}, "end": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": {"id/alice": alice_hist},
        "txs": {
            fund_txid: {"block_hash": _h32(f"blk-{tip_h - 2500}"), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000000}}},
            gseal1_txid: {"block_hash": _h32(f"blk-{tip_h - 8}"), "block_time": btimes[str(tip_h - 8)], "confirmed_height": tip_h - 8, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_gseal1["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
            ganc1_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(gseal1_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, c1).hex(), "value_sat": 0}}},
            gseal2_txid: {"block_hash": _h32(f"blk-{tip_h - 8}"), "block_time": btimes[str(tip_h - 8)], "confirmed_height": tip_h - 8, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_gseal2["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
            ganc2_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(gseal2_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, c2).hex(), "value_sat": 0}}},
        },
    })
    exec_cfg = {
        "actions": ["mail/read", "agent/session"],
        "key": k_exec["xonly"],
        "name": "id/svc",
        "pin": exec_pin,
        "mailbox_bindings": {"mailbox:id/alice:primary": {"name": "id/alice", "registration": iss_reg}},
        "station_slot_bindings": {"station:id/svc:s1": iss_pin},
    }

    # =========================================================================
    # BUG 1: verify_session_open rejects lawful stricter-window session.quotas
    #        (seconds:60 max="5" narrowing grant's term max="50") -> SESSION_INVALID!
    # =========================================================================
    j1 = FencedJournal(_h32("j1"), chain_scope=("main", GENESIS))
    open_stricter = {
        "executor": {"key": k_exec["xonly"], "name": "id/svc"},
        "exp": now + 1800,
        "genesis": GENESIS,
        "iat": now - 10,
        "network": "main",
        "nonce": _h32("n-strict"),
        "op": "open",
        "proof_path": [{"grant_id": gid1, "issuance_txid": ganc1_txid}],
        "quotas": [
            {"kind": "seallink/count", "max": "50", "resource": "mailbox:id/alice:primary", "unit": "messages", "window": "term"},
            {"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:primary", "unit": "messages", "window": "seconds:60"},
        ],
        "slot_binding": "slot-strict",
        "type": "seallink-session-open/1",
    }
    r_strict = ver.verify_session_open(sl.sign_envelope(open_stricter, [k_rcpt["sk"]]), {"grants": [g1_env], "manifests": {"id/alice": alice_man}}, ch, j1, executor_cfg=exec_cfg, bearer_token="1" * 64)
    assert r_strict.verdict == "REFUSE" and r_strict.refusal_code == "SESSION_INVALID", f"Expected SESSION_INVALID on stricter window, got {r_strict}"

    # Negative Control 1: Exact same session WITHOUT the additional seconds:60 rate limit succeeds!
    open_exact = {**open_stricter, "nonce": _h32("n-exact"), "quotas": [open_stricter["quotas"][0]]}
    r_exact = ver.verify_session_open(sl.sign_envelope(open_exact, [k_rcpt["sk"]]), {"grants": [g1_env], "manifests": {"id/alice": alice_man}}, ch, j1, executor_cfg=exec_cfg, bearer_token="2" * 64)
    assert r_exact.verdict == "ADMIT", f"Negative control exact window failed: {r_exact}"

    # =========================================================================
    # BUG 2: verify_bearer_session OMITS requires_contract gate on agent/session!
    # =========================================================================
    # Negative Control 2: verify_session_open DOES refuse GRANT_CONTRACT_REQUIRED on gp2!
    j2 = FencedJournal(_h32("j2"), chain_scope=("main", GENESIS))
    open_unilat_agent = {
        "executor": {"key": k_exec["xonly"], "name": "id/svc"},
        "exp": now + 1800,
        "genesis": GENESIS,
        "iat": now - 10,
        "network": "main",
        "nonce": _h32("n-unilat"),
        "op": "open",
        "proof_path": [{"grant_id": gid2, "issuance_txid": ganc2_txid}],
        "quotas": gp2["capabilities"][0]["quotas"],
        "slot_binding": "slot-unilat",
        "type": "seallink-session-open/1",
    }
    r_open_u = ver.verify_session_open(sl.sign_envelope(open_unilat_agent, [k_rcpt["sk"]]), {"grants": [g2_env]}, ch, j2, executor_cfg=exec_cfg, bearer_token="3" * 64)
    assert r_open_u.verdict == "REFUSE" and r_open_u.refusal_code == "GRANT_CONTRACT_REQUIRED", f"Expected GRANT_CONTRACT_REQUIRED on verify_session_open, got {r_open_u}"

    # Exploit 2: Seeded/replayed session on unilateral agent/session grant (NO contract_id) -> verify_bearer_session ADMITS!
    tok_u = "4" * 64
    j2.append(
        "session-state",
        {
            "expires_at": now + 1800,
            "grant_id": gid2,
            "nonce": _h32("n-seed-u"),
            "op": "open",
            "proof_path": [{"grant_id": gid2, "issuance_txid": ganc2_txid}],
            "quotas": gp2["capabilities"][0]["quotas"],
            "recorded_at": now,
            "request_id": _h32("req-seed-u"),
            "root_recent_height": tip_h - 10,
            "session_id": _h32("sid-seed-u"),
            "slot_binding": "slot-unilat",
            "token_sha256": sl.sha256(tok_u.encode("utf-8")).hex(),
        },
    )
    r_bs_u = ver.verify_bearer_session(
        tok_u,
        "slot-unilat",
        ch,
        j2,
        grant_env=g2_env,
        executor_cfg=exec_cfg,
        action="agent/session",
        target="station:id/svc:s1",
        arguments={"config_sha256": _h32("arbitrary-unpinned-cfg"), "max_wall_sec": "60", "op": "start", "session_slot": "s1"},
    )
    assert r_bs_u.verdict == "ADMIT", f"BUG: verify_bearer_session should fail closed GRANT_CONTRACT_REQUIRED, got {r_bs_u}"

    # =========================================================================
    # BUG 3: Static verification that verify_bearer_session omits root_gp=parent_gp
    #        when invoking _verify_contract_disclosed_clauses (L20128, L20139)!
    # =========================================================================
    src = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8")
    idx_bs = src.index("def verify_bearer_session(")
    idx_next = src.index("\n    def ", idx_bs + 1)
    bs_body = src[idx_bs:idx_next]
    assert "_verify_contract_disclosed_clauses(" in bs_body
    assert "root_gp=" not in bs_body, "verify_bearer_session omits root_gp=parent_gp on _verify_contract_disclosed_clauses"
    assert "requires_contract" not in bs_body, "verify_bearer_session omits requires_contract check completely"

    print("PASS P2-S5-02 (Class I, MEDIUM): verify_session_open rejects lawful stricter-window session.quotas (breaking SPEC-06 §5 L191(i)); verify_bearer_session omits requires_contract (admitting unilateral agent/session) and omits root_gp=parent_gp on _verify_contract_disclosed_clauses.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
