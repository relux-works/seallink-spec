#!/usr/bin/env python3
"""
PoC F-29 (NEW-S5-02 Class I HIGH + H5-04 Class II HIGH):
Permanent FencedJournal Deadlock on Crash During Two-Step recovery Commit,
plus Class II SPEC-06:213-219 Recovery Defenses Verified in Python.

Demonstrates against unmodified tools/seallink_verifier.py + tools/seallink_ref.py:
  (a) NEW-S5-02 (Class I HIGH): Permanent FencedJournal deadlock on crash
      during two-step recovery commit (seallink_verifier.py:1188-1197, 1366).
      When the process crashes after step 1 of append("recovery", ...) (local
      store persists recovery at pos=1 with recovery_boundary_cleared=False)
      BEFORE step 2 advances the external CAS witness (ew.pos=0):
        - On restart, check_continuity() returns "JOURNAL_FENCED" at L1188
          strictly BEFORE L1192 Pending witness completion (ew.pos stays 0!).
        - Calling append("boundary", ...) to clear the fence hits L1366
          (ew_pos 0 != self.pos 1) and raises RuntimeError("JOURNAL_LOST")!
        - Negative control: an identical crash during a normal "nonce" commit
          (store.pos=1, ew.pos=0) recovers cleanly via L1192 (check_continuity()
          returns None and advances ew.pos -> 1).
  (b) H5-04 (Class II HIGH): SPEC-06:213-219 defenses verified in Python:
        1. append("boundary") exemption from recovery_boundary_cleared gate
           (L1361, L1374), while non-exempt "nonce" fails PermissionError.
        2. max(...) cutoff update on boundary (L1648-1652) AND repeated
           recovery with lower cutoff preserving max(...) (L1626-1627).
        3. Burned-quota refund blocking (L1631-1645): recovery moves unsettled
           reservations into terminal_invocations so commit_result(outcome="refused",
           released="1") returns REFUSE INVOKE_REPLAY keeping quotas_used=1.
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
        sk = sl.deterministic_privkey(f"poc29:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def h32(label: str) -> str:
        return sl.sha256(f"poc29:{label}".encode()).hex()

    def bh(h: int) -> str:
        return h32(f"blk-{h}")

    # -------------------------------------------------------------------------
    # (a) NEW-S5-02: Crash after local recovery commit (store.pos=1) before witness advance (ew.pos=0)
    # -------------------------------------------------------------------------
    jid_crash = h32("j-recovery-crash")
    j_orig = sv.FencedJournal(jid_crash, chain_scope=("main", genesis))
    c0 = j_orig.commitment

    # Simulate step 1 persisted locally (store.pos=1, recovery_boundary_cleared=False) before crash prior to CAS step 2
    j_local = sv.FencedJournal(jid_crash, chain_scope=("main", genesis))
    j_local.append(
        "recovery",
        {
            "fenced_at": now - 10000,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 20,
            "boundary_header_time": now - 10000,
        },
    )
    assert j_local.pos == 1 and j_local.recovery_boundary_cleared is False
    persisted_recovery = copy.deepcopy(j_local.entries)

    ew_stale = {
        "journal_id": jid_crash,
        "network": "main",
        "genesis": genesis,
        "pos": 0,
        "commitment": c0,
        "active_write_token": 1,
    }
    j_restart = sv.FencedJournal.replay_persisted_entries(
        jid_crash, persisted_recovery, chain_scope=("main", genesis), external_witness=ew_stale, write_token=1
    )
    cc_restart = j_restart.check_continuity()
    print(f"[a-exploit-1] Crash after local recovery (store.pos=1, ew.pos=0) -> check_continuity={cc_restart}, ew.pos={ew_stale['pos']}")
    assert cc_restart == "JOURNAL_FENCED"
    assert ew_stale["pos"] == 0, "Witness was never advanced because L1188 returned before L1192!"

    boundary_exc: str | None = None
    try:
        j_restart.append("boundary", {"block_height": tip_h - 5, "block_hash": bh(tip_h - 5), "header_time": now - 2000})
    except RuntimeError as exc:
        boundary_exc = f"{type(exc).__name__}: {exc}"
    print(f"[a-exploit-2] append('boundary') to clear fence -> {boundary_exc} (permanent deadlock!)")
    assert boundary_exc is not None and "JOURNAL_LOST" in boundary_exc
    assert ew_stale["pos"] == 0

    # Negative control: identical crash after local "nonce" commit (store.pos=1, ew.pos=0) recovers cleanly!
    jid_ok = h32("j-nonce-crash")
    j_tmp_ok = sv.FencedJournal(jid_ok, chain_scope=("main", genesis))
    c0_ok = j_tmp_ok.commitment
    j_tmp_ok.append(
        "nonce",
        {"expires_at": now + 600, "invocation_id": h32("i1"), "nonce": h32("n1"), "scope": "owner-command"},
    )
    ew_ok = {
        "journal_id": jid_ok,
        "network": "main",
        "genesis": genesis,
        "pos": 0,
        "commitment": c0_ok,
        "active_write_token": 1,
    }
    j_restart_ok = sv.FencedJournal.replay_persisted_entries(
        jid_ok, copy.deepcopy(j_tmp_ok.entries), chain_scope=("main", genesis), external_witness=ew_ok, write_token=1
    )
    cc_ok = j_restart_ok.check_continuity()
    print(f"[a-neg] Crash after local nonce (store.pos=1, ew.pos=0) -> check_continuity={cc_ok}, ew.pos={ew_ok['pos']}")
    assert cc_ok is None
    assert ew_ok["pos"] == 1

    # -------------------------------------------------------------------------
    # (b) H5-04 (Class II HIGH): SPEC-06:213-219 defenses verified in Python
    # -------------------------------------------------------------------------
    # (b-1) boundary exemption + (b-2) max(...) cutoff update
    ew_b: dict = {}
    j_b = sv.FencedJournal(h32("j-b-boundary"), external_witness=ew_b, chain_scope=("main", genesis))
    j_b.append(
        "recovery",
        {
            "fenced_at": now - 10000,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 20,
            "boundary_header_time": now - 10000,
        },
    )
    cc_before = j_b.check_continuity()
    assert cc_before == "JOURNAL_FENCED"

    # Non-exempt entry while recovery boundary is uncleared must fail with PermissionError (JOURNAL_FENCED)
    non_exempt_err: str | None = None
    try:
        j_b.append("nonce", {"expires_at": now + 600, "invocation_id": h32("ix"), "nonce": h32("nx"), "scope": "owner-command"})
    except PermissionError as exc:
        non_exempt_err = str(exc)
    assert non_exempt_err is not None and "JOURNAL_FENCED" in non_exempt_err

    # Exempted boundary entry succeeds AND advances cutoff via max(...)
    j_b.append("boundary", {"block_height": tip_h - 5, "block_hash": bh(tip_h - 5), "header_time": now - 2000})
    cc_after = j_b.check_continuity()
    print(
        f"[b-1/2] boundary exemption & max cutoff: before={cc_before}, non_exempt={non_exempt_err}, "
        f"after={cc_after}, cutoff=({j_b.recovery_boundary_height}, {j_b.recovery_boundary_header_time})"
    )
    assert cc_after is None
    assert (j_b.recovery_boundary_height, j_b.recovery_boundary_header_time) == (tip_h - 5, now - 2000)

    # Repeated recovery with lower cutoff preserves max(...)
    j_max = sv.FencedJournal(h32("j-b-max"), chain_scope=("main", genesis))
    j_max.append(
        "recovery",
        {
            "fenced_at": now - 10000,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 5,
            "boundary_header_time": now - 1000,
        },
    )
    j_max.append(
        "recovery",
        {
            "fenced_at": now - 9000,
            "prev_write_token": 2,
            "new_write_token": 3,
            "boundary_height": tip_h - 50,
            "boundary_header_time": now - 1500,
        },
    )
    print(f"[b-2b] Repeated recovery with lower cutoff kept max: ({j_max.recovery_boundary_height}, {j_max.recovery_boundary_header_time})")
    assert (j_max.recovery_boundary_height, j_max.recovery_boundary_header_time) == (tip_h - 5, now - 1000)

    # (b-3) Burned-quota refund blocking after recovery
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    ch = {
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
    }

    def w_in(prev_txid: str | None = None, prev_vout: int = 0, ki: dict | None = None) -> dict:
        ki = ki or fk
        return sv.make_segwit_input(
            prev_txid or ftx,
            prev_vout,
            sighash=0x01,
            witness_extra=[ki["pk33"]],
            prevout_script_pubkey_hex=ki["p2wpkh_spk"],
        )

    def add_tx(txid: str, h: int, outs: dict, inputs: list | None = None, opret: str | None = None) -> None:
        o = copy.deepcopy(outs)
        if opret is not None and "0" not in o:
            o["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": o,
        }

    def add_name(name: str, reg: dict, opol: dict, val_obj: dict) -> None:
        rec = sv.make_name_history(name, reg, opol, val_obj, first_height=748000, update_height=749000)
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = bh(uh)
                u["block_time"] = btimes[str(uh)]
        ch["names"][name] = rec

    k_vic_own, k_vic_gr = kp("vic-own"), kp("vic-gr")
    k_exec_own, k_exec_rcpt = kp("exec-own"), kp("exec-rcpt")
    k_rcpt, k_qseal, k_link = kp("rcpt"), kp("qseal"), kp("link")
    vic_reg, exec_reg = {"txid": h32("vic-reg"), "vout": 0}, {"txid": h32("exec-reg"), "vout": 0}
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
    add_name("id/victim", vic_reg, k_vic_own["owner_pol"], {"link": {"grant": k_vic_gr["xonly"]}, "m": {"h": sl.content_addr(vic_man), "s": 1}})
    add_name("id/mail-host", exec_reg, k_exec_own["owner_pol"], {})

    tx_qs = h32("tx-qseal")
    add_tx(
        tx_qs,
        tip_h - 15,
        {
            "0": {"script_pubkey_hex": k_qseal["p2wpkh_spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_link["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    gp_q = {
        "capabilities": [
            {
                "action": "mail/send",
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "max": "1",
                        "resource": "mailbox:id/victim:primary",
                        "unit": "messages",
                        "window": "term",
                    }
                ],
                "target": "mailbox:id/victim:primary",
            }
        ],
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
        "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_qseal["owner_pol"], "txid": tx_qs, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    ge_q = sl.sign_envelope(gp_q, [k_vic_gr["sk"]])
    gid_q = sl.object_id(gp_q)
    prep_q = {"genesis": genesis, "grant_content_addr": sl.content_addr(ge_q), "grant_id": gid_q, "type": "seallink-issuance/1"}
    tx_qa = h32("tx-qa")
    add_tx(
        tx_qa,
        tip_h - 10,
        {},
        inputs=[w_in(), w_in(tx_qs, 1, k_link)],
        opret=sl.encode_opreturn(0x01, sl.signing_digest(prep_q).hex(), 0x00).hex(),
    )

    body_b = b"hello"
    inv_q1 = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {
                "body_sha256": sl.sha256(body_b).hex(),
                "size_bytes": str(len(body_b)),
                "subject": "hi",
                "to": "a@example.com",
            },
            "executor": {"key": k_exec_rcpt["xonly"], "name": "id/mail-host"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("nonce-q1"),
            "proof_path": [{"grant_id": gid_q, "issuance_txid": tx_qa}],
            "target": "mailbox:id/victim:primary",
            "type": "seallink-invocation/1",
        },
        [k_rcpt["sk"]],
    )
    ver = sv.Tier1Verifier(pinned_network="main", pinned_genesis=genesis, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    j_burn = sv.FencedJournal(h32("j-b-burn"), chain_scope=("main", genesis))
    r_q1 = ver.admit_and_reserve(
        inv_q1, {"grants": [ge_q], "manifests": {"id/victim": vic_man}}, sv.ChainView(ch), j_burn, exec_cfg, raw_body_bytes=body_b
    )
    assert r_q1.verdict == "ADMIT"

    # Recovery burns unsettled reservation (moves into terminal_invocations)
    j_burn.append(
        "recovery",
        {
            "fenced_at": now - 10000,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 20,
            "boundary_header_time": now - 2000,
        },
    )
    rcpt_ref = sl.sign_envelope(
        {
            "action": "mail/send",
            "executor_name": "id/mail-host",
            "genesis": genesis,
            "grant_id": gid_q,
            "invocation_id": sl.object_id(inv_q1["payload"]),
            "network": "main",
            "outcome": "refused",
            "recorded_at": now,
            "refusal_code": "INVOKE_CONSTRAINT_FAILED",
            "settlements": [
                {
                    "account": "own",
                    "kind": "seallink/count",
                    "released": "1",
                    "reserved": "1",
                    "resource": "mailbox:id/victim:primary",
                    "settled": "0",
                    "unit": "messages",
                    "window": "term",
                }
            ],
            "tip_hash": bh(tip_h),
            "tip_height": tip_h,
            "type": "seallink-receipt/1",
        },
        [k_exec_rcpt["sk"]],
    )
    r_refund = ver.commit_result(rcpt_ref, j_burn, exec_cfg, invocation_id=sl.object_id(inv_q1["payload"]), grant_id=gid_q)
    q_key = (f"own:{gid_q}", ("seallink/count", "mailbox:id/victim:primary", "messages", "term"), "term")
    print(f"[b-3] Burned-quota refund attempt after recovery: {r_refund.verdict} {r_refund.refusal_code}, quotas_used={j_burn.quotas_used[q_key]}")
    assert r_refund.verdict == "REFUSE" and r_refund.refusal_code == "INVOKE_REPLAY"
    assert j_burn.quotas_used[q_key] == 1

    print("PASS: poc_29_fenced_journal_recovery_deadlock")


if __name__ == "__main__":
    main()
