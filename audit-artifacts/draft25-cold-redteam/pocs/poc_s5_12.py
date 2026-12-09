#!/usr/bin/env python3
"""
PoC for H-S5-12 (Class I — Confirmed Spec + Implementation Exploit, MEDIUM):
1. Inverted `mail/read` `folder` guard in `_match_capability_where` (`seallink_verifier.py:17590-17595`):
   When `cap["where"] == {}` and the client supplies `arguments = {"folder": "inbox", "message_id": "m1"}`
   (required by `MailReadArgs`), passing `actual_message_meta = None` or `{"size_bytes": 100}`
   (missing `"folder"`) FAILS OPEN and returns `ADMIT` — directly contradicting `PROFILE-mail-v1 §4.1` L86
   AND diverging from `max_bytes` / `sender_domain` right below it (L17598, L17612)!
2. `NormalizedResourcePath` (`schemas/profile-agent.schema.json`) permits trailing slash `"/etc/secrets/"`
   and backslash `"/etc\\secrets"`, bypassing `where.resource_path.not_in: ["/etc/secrets"]` on BOTH
   `admit_and_reserve` and `verify_bearer_session`!
3. `mail/read` refusal-code contradiction: when `actual_message_meta.size_bytes > arguments.max_bytes`
   on a grant with a `seallink/bytes` quota, `admit_and_reserve` ALWAYS refuses `INVOKE_CONSTRAINT_FAILED`
   (L17609), leaving `compute_quota_debit` L905 (`QUOTA_EXCEEDED`, mandated by `SPEC-06 §2.2` L69) dead!
"""
from __future__ import annotations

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
    sk = sl.deterministic_privkey(f"poc-s5-12:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-12:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    ver = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    tip_h = 750000
    now = 1770000000
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("fund")
    fund_txid = _h32("fund-tx")

    # Shared mail/read setup
    k_own = _kp("alice-own")
    k_gr = _kp("alice-gr")
    k_rcpt = _kp("rcpt")
    k_exec_own = _kp("exec-own")
    k_exec_key = _kp("exec-key")
    k_gseal = _kp("gseal")
    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "owner_policy": k_own["owner_pol"], "registration": alice_reg}
    exec_reg = {"txid": _h32("exec-reg"), "vout": 0}
    exec_pin = {"name": "id/svc", "owner_policy": k_exec_own["owner_pol"], "registration": exec_reg}

    alice_man = {
        "network": "main",
        "owner": "id/alice",
        "providers": [{"label": "primary", "provider": exec_pin, "service_type": "mail"}],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    alice_hist = make_name_history(
        "id/alice", alice_reg, k_own["owner_pol"],
        {"link": {"grant": k_gr["xonly"]}, "m": {"h": sl.content_addr(alice_man), "s": 1}},
        first_height=tip_h - 2000, update_height=tip_h - 1000,
    )
    for u in alice_hist["updates"]:
        u["block_hash"] = _h32(f"blk-{u['confirmed_height']}")
        u["block_time"] = btimes[str(u["confirmed_height"])]

    mb = "mailbox:id/alice:primary"
    st = "station:id/svc:slot1"
    gseal_txid = _h32("gseal-tx")
    ganc_txid = _h32("ganc-tx")
    tseal_txid = _h32("tseal-tx")
    tanc_txid = _h32("tanc-tx")

    # Mail grant with where={} and seallink/bytes quota
    mail_gp = {
        "capabilities": [
            {
                "action": "mail/read",
                "quotas": [
                    {"kind": "seallink/count", "max": "10", "resource": mb, "unit": "messages", "window": "term"},
                    {"kind": "seallink/bytes", "max": "10000", "resource": mb, "unit": "bytes", "window": "term"},
                ],
                "target": mb,
                "where": {},
            }
        ],
        "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [k_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 5,
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal["owner_pol"], "txid": gseal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    mail_g = sl.sign_envelope(mail_gp, [k_gr["sk"]])
    mail_gid = sl.object_id(mail_gp)
    mail_ic = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(mail_g), "grant_id": mail_gid, "type": "seallink-issuance/1"}).hex()

    # Agent/tool grant with where.resource_path not_in ["/etc/secrets"]
    tool_gp = {
        "capabilities": [
            {
                "action": "agent/tool",
                "quotas": [{"kind": "seallink/count", "max": "10", "resource": st, "unit": "calls", "window": "term"}],
                "target": st,
                "where": {"resource_path": {"not_in": ["/etc/secrets"]}},
            }
        ],
        "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
        "genesis": GENESIS,
        "issuer": {**alice_pin, "role_policy": {"m": 1, "pks": [k_gr["xonly"]]}},
        "network": "main",
        "not_after_height": tip_h + 1000,
        "not_before_height": tip_h - 5,
        "recent_block": _h32(f"blk-{tip_h - 10}"),
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal["owner_pol"], "txid": tseal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    tool_g = sl.sign_envelope(tool_gp, [k_gr["sk"]])
    tool_gid = sl.object_id(tool_gp)
    tool_ic = sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(tool_g), "grant_id": tool_gid, "type": "seallink-issuance/1"}).hex()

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
            gseal_txid: {"block_hash": _h32(f"blk-{tip_h - 8}"), "block_time": btimes[str(tip_h - 8)], "confirmed_height": tip_h - 8, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_gseal["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
            ganc_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(gseal_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, mail_ic).hex(), "value_sat": 0}}},
            tseal_txid: {"block_hash": _h32(f"blk-{tip_h - 8}"), "block_time": btimes[str(tip_h - 8)], "confirmed_height": tip_h - 8, "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": k_gseal["spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000}}},
            tanc_txid: {"block_hash": _h32(f"blk-{tip_h - 6}"), "block_time": btimes[str(tip_h - 6)], "confirmed_height": tip_h - 6, "inputs": [make_segwit_input(tseal_txid, 1, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, tool_ic).hex(), "value_sat": 0}}},
        },
    })
    ecfg = {
        "name": "id/svc",
        "key": k_exec_key["xonly"],
        "pin": exec_pin,
        "mailbox_bindings": {mb: {"name": "id/alice", "registration": alice_reg}},
        "station_slot_bindings": {st: [alice_pin]},
    }

    # --- EXPLOIT 1: Inverted mail/read folder guard FAILS OPEN when actual_message_meta omits "folder"! ---
    j1 = FencedJournal(_h32("j1"), chain_scope=("main", GENESIS))
    inv_m1 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "spoofed-inbox", "max_bytes": "500", "message_id": "m1"},
            "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
            "exp": now + 300, "genesis": GENESIS, "iat": now - 10, "network": "main", "nonce": "1" * 64,
            "proof_path": [{"grant_id": mail_gid, "issuance_txid": ganc_txid}], "target": mb, "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    # actual_message_meta omits "folder" -> SHOULD fail closed INVOKE_CONSTRAINT_FAILED per PROFILE-mail-v1 §4.1 L86,
    # YET unmodified seallink_verifier.py:17590-17595 FAILS OPEN and ADMITS!
    r_m1 = ver.admit_and_reserve(inv_m1, {"grants": [mail_g], "manifests": {"id/alice": alice_man}}, ch, j1, ecfg, actual_message_meta={"size_bytes": 200})
    assert r_m1.verdict == "ADMIT", f"Expected inverted folder check to fail open ADMIT, got {r_m1}"

    # Contrast/Negative Control: actual_message_meta WITH mismatched folder IS refused INVOKE_CONSTRAINT_FAILED,
    # and sender_domain with omitted meta["sender_domain"] DOES fail closed!
    inv_m1_nc = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "spoofed-inbox", "max_bytes": "500", "message_id": "m1", "sender_domain": "a.example"},
            "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
            "exp": now + 300, "genesis": GENESIS, "iat": now - 10, "network": "main", "nonce": "2" * 64,
            "proof_path": [{"grant_id": mail_gid, "issuance_txid": ganc_txid}], "target": mb, "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    r_m1_nc = ver.admit_and_reserve(inv_m1_nc, {"grants": [mail_g], "manifests": {"id/alice": alice_man}}, ch, j1, ecfg, actual_message_meta={"size_bytes": 200})
    assert r_m1_nc.verdict == "REFUSE" and r_m1_nc.refusal_code == "INVOKE_CONSTRAINT_FAILED"

    # --- EXPLOIT 2: NormalizedResourcePath trailing-slash & backslash not_in bypass on agent/tool! ---
    raw_in = b'{"x":1}'
    in_sha = sl.sha256(raw_in).hex()
    j2 = FencedJournal(_h32("j2"), chain_scope=("main", GENESIS))
    for n_idx, bypass_path in enumerate(("/etc/secrets/", "/etc\\secrets"), 3):
        assert validate_against_schema("schemas/profile-agent.schema.json#/$defs/NormalizedResourcePath", bypass_path, require_jsonschema=True) is None
        inv_t = sl.sign_envelope(
            {
                "action": "agent/tool",
                "arguments": {"input_sha256": in_sha, "max_output_bytes": "1024", "resource_path": bypass_path, "tool_name": "cat"},
                "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
                "exp": now + 300, "genesis": GENESIS, "iat": now - 10, "network": "main", "nonce": str(n_idx) * 64,
                "proof_path": [{"grant_id": tool_gid, "issuance_txid": tanc_txid}], "target": st, "type": "seallink-invocation/1",
            },
            [k_rcpt["sk"]],
        )
        r_t = ver.admit_and_reserve(inv_t, {"grants": [tool_g]}, ch, j2, ecfg, raw_input_bytes=raw_in, executed_resource_path=bypass_path)
        assert r_t.verdict == "ADMIT", f"Expected NormalizedResourcePath bypass {bypass_path!r} ADMIT, got {r_t}"
    # Negative control: exact "/etc/secrets" IS rejected INVOKE_CONSTRAINT_FAILED!
    inv_t_nc = sl.sign_envelope(
        {
            "action": "agent/tool",
            "arguments": {"input_sha256": in_sha, "max_output_bytes": "1024", "resource_path": "/etc/secrets", "tool_name": "cat"},
            "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
            "exp": now + 300, "genesis": GENESIS, "iat": now - 10, "network": "main", "nonce": "5" * 64,
            "proof_path": [{"grant_id": tool_gid, "issuance_txid": tanc_txid}], "target": st, "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    r_t_nc = ver.admit_and_reserve(inv_t_nc, {"grants": [tool_g]}, ch, j2, ecfg, raw_input_bytes=raw_in, executed_resource_path="/etc/secrets")
    assert r_t_nc.verdict == "REFUSE" and r_t_nc.refusal_code == "INVOKE_CONSTRAINT_FAILED"

    # --- EXPLOIT 3: Refusal-code clash (SPEC-06 §2.2 QUOTA_EXCEEDED vs PROFILE-mail-v1 & code INVOKE_CONSTRAINT_FAILED) ---
    inv_m3 = sl.sign_envelope(
        {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "max_bytes": "100", "message_id": "m3"},
            "executor": {"key": k_exec_key["xonly"], "name": "id/svc"},
            "exp": now + 300, "genesis": GENESIS, "iat": now - 10, "network": "main", "nonce": "6" * 64,
            "proof_path": [{"grant_id": mail_gid, "issuance_txid": ganc_txid}], "target": mb, "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    r_m3 = ver.admit_and_reserve(inv_m3, {"grants": [mail_g], "manifests": {"id/alice": alice_man}}, ch, j1, ecfg, actual_message_meta={"folder": "inbox", "size_bytes": 500})
    assert r_m3.verdict == "REFUSE" and r_m3.refusal_code == "INVOKE_CONSTRAINT_FAILED", f"got {r_m3}"
    # Even though SPEC-06 §2.2 L69 mandates QUOTA_EXCEEDED on compute_quota_debit when size_bytes > max_bytes!
    spec06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    assert "QUOTA_EXCEEDED" in spec06 and "actual_message_meta.size_bytes" in spec06

    print("PASS H-S5-12 (Class I, MEDIUM): Inverted mail/read folder guard fails open on omitted meta.folder; NormalizedResourcePath trailing-slash/backslash bypasses not_in; max_bytes refusal code clashes with SPEC-06 §2.2.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
