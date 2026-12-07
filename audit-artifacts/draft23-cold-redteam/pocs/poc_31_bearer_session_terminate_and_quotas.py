#!/usr/bin/env python3
"""
PoC F-31 (H5-06 Class I HIGH + Class II MEDIUM):
bearer-sessions Non-Atomic session-terminate Split, Multi-Cap session.quotas Bypass,
R8.5 Refusal Code Contradiction, and Class II slot_binding / extend Controls.

Demonstrates against unmodified tools/seallink_verifier.py + tools/seallink_ref.py:
  (a) session-terminate non-atomic 2-write split (Class I HIGH, L5169 vs L5200):
      verify_owner_command(session-terminate) appends "nonce" (L5169) and then
      "session-state(op=close)" (L5200) as TWO separate CAS writes.
        - Fencing between write #1 and write #2 -> REFUSE JOURNAL_FENCED.
        - Retrying the identical signed session-terminate on the new primary ->
          REFUSE INVOKE_REPLAY (nonce already committed in write #1!).
        - verify_bearer_session still returns ADMIT (session remains alive!).
        - Negative control: un-fenced session-terminate returns ADMIT writing
          ['nonce', 'session-state'], and subsequent verify_bearer_session
          returns REFUSE SESSION_INVALID.
        - Also verifies unknown session_id returns ADMIT writing ['nonce'] only.
  (b) Multi-cap session.quotas bypass (Class I MEDIUM, L17341-17351 vs L18109):
      Grant with cap[0] (folder=vault, quota max=10) + cap[1] (folder=inbox,
      quota-free) admits verify_session_open with session.quotas=[max=1], yet
      verify_bearer_session matching cap[1] writes 0 session-use entries ->
      3x ADMIT! Negative controls: cap[0] DOES debit session-use (1st ADMIT,
      2nd REFUSE QUOTA_EXCEEDED); quota-free single-cap grant with session.quotas
      returns REFUSE SESSION_INVALID at open.
  (c) R8.5 refusal code contradiction inside verify_bearer_session (Class I LOW):
      R8.5 violation returns REFUSE GRANT_CHILD_WIDER (L18221/18227),
      contradicting SPEC-06:190 (SESSION_INVALID).
  (d) Class II defenses verified in Python (SPEC-06:186-190 omissions):
      - cross-slot verify_bearer_session -> REFUSE SESSION_INVALID (L17950) vs
        same-slot -> ADMIT.
      - extend omitting previously declared session.quotas -> REFUSE SESSION_INVALID
        (L17372); window-mismatched session.quotas -> REFUSE SESSION_INVALID (L17348).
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
        sk = sl.deterministic_privkey(f"poc31:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def h32(label: str) -> str:
        return sl.sha256(f"poc31:{label}".encode()).hex()

    def bh(h: int) -> str:
        return h32(f"blk-{h}")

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

    def w_in(ptx: str | None = None, pv: int = 0, ki: dict | None = None) -> dict:
        ki = ki or fk
        return sv.make_segwit_input(
            ptx or ftx,
            pv,
            sighash=0x01,
            witness_extra=[ki["pk33"]],
            prevout_script_pubkey_hex=ki["p2wpkh_spk"],
        )

    def add_tx(txid: str, h: int, outs: dict, ins: list | None = None, opret: str | None = None) -> None:
        o = copy.deepcopy(outs)
        if opret is not None and "0" not in o:
            o["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": ins if ins is not None else [w_in()],
            "outputs": o,
        }

    def add_name(name: str, reg: dict, opol: dict, val: dict) -> None:
        rec = sv.make_name_history(name, reg, opol, val, first_height=tip_h - 200, update_height=tip_h - 100)
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = bh(uh)
                u["block_time"] = btimes[str(uh)]
        ch["names"][name] = rec

    ver = sv.Tier1Verifier(pinned_network="main", pinned_genesis=genesis, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    k_a_own, k_a_gr = kp("a-own"), kp("a-gr")
    k_m_own, k_m_rcpt = kp("m-own"), kp("m-rcpt")
    k_rcpt, k_link = kp("rcpt"), kp("link")
    k_dev1, k_ds1 = kp("dev1"), kp("ds1")

    a_reg, m_reg = {"txid": h32("a-r"), "vout": 0}, {"txid": h32("m-r"), "vout": 0}
    m_pin = {"name": "id/mail-h", "owner_policy": k_m_own["owner_pol"], "registration": m_reg}
    tx_ds1 = h32("tx-ds1")
    add_tx(tx_ds1, tip_h - 15, {"0": {"script_pubkey_hex": k_ds1["p2wpkh_spk"], "value_sat": 1000}})
    dev1_ent = {
        "ceiling": 1,
        "key": k_dev1["xonly"],
        "label": "d1",
        "network": "main",
        "owner": "id/alice",
        "presence": "declared",
        "salt": h32("s-d1"),
        "seal": {"script_policy": k_ds1["owner_pol"], "txid": tx_ds1, "vout": 0},
        "type": "seallink-device-entry/1",
    }
    d1_root, d1_proofs = sl.build_salted_set_merkle([dev1_ent], depth=16, mask_seed=bytes.fromhex(h32("ms-d1")))
    d1_head = {
        "merkle_root": d1_root,
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "set_kind": "devices",
        "type": "seallink-set-head/1",
    }
    a_man = {
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "providers": [{"label": "primary", "provider": m_pin, "service_type": "mail"}],
        "sets": {"devices": {"seq": 1, "sha256": sl.content_addr(d1_head)}},
        "type": "seallink-manifest/1",
    }
    add_name("id/alice", a_reg, k_a_own["owner_pol"], {"link": {"grant": k_a_gr["xonly"]}, "m": {"h": sl.content_addr(a_man), "s": 1}})
    add_name("id/mail-h", m_reg, k_m_own["owner_pol"], {})
    a_pin = {"name": "id/alice", "owner_policy": k_a_own["owner_pol"], "registration": a_reg}
    m_ecfg = {
        "name": "id/mail-h",
        "key": k_m_rcpt["xonly"],
        "pin": m_pin,
        "mailbox_bindings": {"mailbox:id/alice:primary": {"name": "id/alice", "registration": a_reg}},
    }
    d1_proof = {"entry": dev1_ent, "head": d1_head, "proof": d1_proofs[sl.signing_digest(dev1_ent).hex()]}

    def make_mail_grant(caps: list, label: str, delegate: dict | None = None):
        sk_s = kp(f"ms-{label}")
        tx_s = h32(f"tx-ms-{label}")
        add_tx(
            tx_s,
            tip_h - 15,
            {
                "0": {"script_pubkey_hex": sk_s["p2wpkh_spk"], "value_sat": 1000},
                "1": {"script_pubkey_hex": k_link["p2wpkh_spk"], "value_sat": 1000},
            },
        )
        gp = {
            "capabilities": caps,
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "genesis": genesis,
            "issuer": {**a_pin, "role_policy": {"m": 1, "pks": [k_a_gr["xonly"]]}},
            "network": "main",
            "not_after_height": tip_h + 100,
            "not_before_height": tip_h - 10,
            "recent_block": bh(tip_h - 20),
            "recipient": {"key": k_rcpt["xonly"], "mode": "key"},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": sk_s["owner_pol"], "txid": tx_s, "vout": 0},
            },
            "type": "seallink-grant/1",
        }
        if delegate is not None:
            gp["delegate"] = delegate
        ge = sl.sign_envelope(gp, [k_a_gr["sk"]])
        gid = sl.object_id(gp)
        tx_a = h32(f"txa-ms-{label}")
        prep = {"genesis": genesis, "grant_content_addr": sl.content_addr(ge), "grant_id": gid, "type": "seallink-issuance/1"}
        add_tx(
            tx_a,
            tip_h - 10,
            {},
            ins=[w_in(), w_in(tx_s, 1, k_link)],
            opret=sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex(),
        )
        return ge, gid, tx_a

    g_q1, gid_q1, txa_q1 = make_mail_grant(
        [
            {
                "action": "mail/read",
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "max": "10",
                        "resource": "mailbox:id/alice:primary",
                        "unit": "reads",
                        "window": "term",
                    }
                ],
                "target": "mailbox:id/alice:primary",
            }
        ],
        "q1",
    )

    # -------------------------------------------------------------------------
    # (a) session-terminate non-atomic 2-write split: fence between nonce (L5169) & session-state (L5200)
    # -------------------------------------------------------------------------
    so_a = sl.sign_envelope(
        {
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("n-so-a"),
            "op": "open",
            "proof_path": [{"grant_id": gid_q1, "issuance_txid": txa_q1}],
            "quotas": [
                {
                    "kind": "seallink/count",
                    "max": "2",
                    "resource": "mailbox:id/alice:primary",
                    "unit": "reads",
                    "window": "term",
                }
            ],
            "slot_binding": "slotA",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    ew_a: dict = {}
    j_a = sv.FencedJournal(h32("j-a"), external_witness=ew_a, chain_scope=("main", genesis))
    r_open_a = ver.verify_session_open(so_a, {"grants": [g_q1], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_a, m_ecfg)
    assert r_open_a.verdict == "ADMIT"
    sid_a, tok_a = r_open_a.details["session_id"], r_open_a.details["bearer_token"]

    # Unknown session_id terminate -> ADMIT writing only ['nonce']
    cmd_unk = sl.sign_envelope(
        {
            "arguments": {"reason": "cleanup", "session_id": h32("unknown-sid")},
            "command": "session-terminate",
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "level": 1,
            "network": "main",
            "nonce": h32("n-term-unk"),
            "owner": "id/alice",
            "target_executor": "id/mail-h",
            "type": "seallink-owner-command/1",
        },
        [k_dev1["sk"]],
    )
    r_unk = ver.verify_owner_command(
        cmd_unk, d1_proof, False, sv.ChainView(ch), trust_root_pin=a_pin, owner_manifest=a_man, journal=j_a, expected_target_executor="id/mail-h"
    )
    unk_writes = [w["entry"]["kind"] for w in r_unk.journal_writes]
    print(f"[a-unk] session-terminate unknown sid: {r_unk.verdict} writes={unk_writes}")
    assert r_unk.verdict == "ADMIT" and unk_writes == ["nonce"]

    # Known session_id terminate with CAS fencing injected between write #1 (nonce) and write #2 (session-state close)
    cmd_term = sl.sign_envelope(
        {
            "arguments": {"reason": "compromised", "session_id": sid_a},
            "command": "session-terminate",
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "level": 1,
            "network": "main",
            "nonce": h32("n-term-known"),
            "owner": "id/alice",
            "target_executor": "id/mail-h",
            "type": "seallink-owner-command/1",
        },
        [k_dev1["sk"]],
    )
    orig_append = j_a.append
    write_calls: list[str] = []

    def fence_before_close(kind: str, body: dict, **kw):
        write_calls.append(kind)
        if kind == "session-state" and body.get("op") == "close":
            ew_a["active_write_token"] = 999
        return orig_append(kind, body, **kw)

    j_a.append = fence_before_close  # type: ignore[method-assign]
    r_fenced = ver.verify_owner_command(
        cmd_term, d1_proof, False, sv.ChainView(ch), trust_root_pin=a_pin, owner_manifest=a_man, journal=j_a, expected_target_executor="id/mail-h"
    )
    # New primary (write_token=999) replays persisted entries (nonce committed; session-state close never committed)
    j_a_retry = sv.FencedJournal.replay_persisted_entries(
        h32("j-a"), copy.deepcopy(j_a.entries), chain_scope=("main", genesis), external_witness=ew_a, write_token=999
    )
    r_retry = ver.verify_owner_command(
        cmd_term, d1_proof, False, sv.ChainView(ch), trust_root_pin=a_pin, owner_manifest=a_man, journal=j_a_retry, expected_target_executor="id/mail-h"
    )
    r_alive = ver.verify_bearer_session(
        tok_a,
        "slotA",
        sv.ChainView(ch),
        j_a_retry,
        grant_env=g_q1,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "inbox", "message_id": "alive"},
        executor_cfg=m_ecfg,
    )
    print(
        f"[a-exploit] session-terminate non-atomic split: writes_attempted={write_calls}, "
        f"fenced=({r_fenced.verdict}, {r_fenced.refusal_code}), "
        f"retry=({r_retry.verdict}, {r_retry.refusal_code}), "
        f"session_still_alive={r_alive.verdict}"
    )
    assert write_calls == ["nonce", "session-state"]
    assert r_fenced.verdict == "REFUSE" and r_fenced.refusal_code == "JOURNAL_FENCED"
    assert r_retry.verdict == "REFUSE" and r_retry.refusal_code == "INVOKE_REPLAY"
    assert r_alive.verdict == "ADMIT" and r_alive.refusal_code is None

    # (a) Negative control: unfenced session-terminate closes session -> verify_bearer_session REFUSE SESSION_INVALID
    j_a_ctrl = sv.FencedJournal(h32("j-a-ctrl"), chain_scope=("main", genesis))
    r_open_ctrl = ver.verify_session_open(so_a, {"grants": [g_q1], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_a_ctrl, m_ecfg)
    sid_ctrl, tok_ctrl = r_open_ctrl.details["session_id"], r_open_ctrl.details["bearer_token"]
    cmd_term_ctrl = sl.sign_envelope(
        {
            "arguments": {"reason": "compromised", "session_id": sid_ctrl},
            "command": "session-terminate",
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "level": 1,
            "network": "main",
            "nonce": h32("n-term-ctrl"),
            "owner": "id/alice",
            "target_executor": "id/mail-h",
            "type": "seallink-owner-command/1",
        },
        [k_dev1["sk"]],
    )
    r_term_ctrl = ver.verify_owner_command(
        cmd_term_ctrl, d1_proof, False, sv.ChainView(ch), trust_root_pin=a_pin, owner_manifest=a_man, journal=j_a_ctrl, expected_target_executor="id/mail-h"
    )
    ctrl_writes = [w["entry"]["kind"] for w in r_term_ctrl.journal_writes]
    r_after_ctrl = ver.verify_bearer_session(
        tok_ctrl,
        "slotA",
        sv.ChainView(ch),
        j_a_ctrl,
        grant_env=g_q1,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "inbox", "message_id": "dead"},
        executor_cfg=m_ecfg,
    )
    print(f"[a-neg] Unfenced session-terminate: {r_term_ctrl.verdict} writes={ctrl_writes}, post_close={r_after_ctrl.verdict} {r_after_ctrl.refusal_code}")
    assert r_term_ctrl.verdict == "ADMIT" and ctrl_writes == ["nonce", "session-state"]
    assert r_after_ctrl.verdict == "REFUSE" and r_after_ctrl.refusal_code == "SESSION_INVALID"

    # -------------------------------------------------------------------------
    # (b) Multi-cap grant: cap[0] quota + cap[1] quota-free -> session.quotas=[max=1] bypassed on cap[1] (3x ADMIT, 0 writes)
    # -------------------------------------------------------------------------
    g_mc, gid_mc, txa_mc = make_mail_grant(
        [
            {
                "action": "mail/read",
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "max": "10",
                        "resource": "mailbox:id/alice:primary",
                        "unit": "reads",
                        "window": "term",
                    }
                ],
                "target": "mailbox:id/alice:primary",
                "where": {"folder": {"eq": "vault"}},
            },
            {
                "action": "mail/read",
                "target": "mailbox:id/alice:primary",
                "where": {"folder": {"eq": "inbox"}},
            },
        ],
        "mc",
    )
    j_b = sv.FencedJournal(h32("j-b"), chain_scope=("main", genesis))
    so_mc = sl.sign_envelope(
        {
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("n-so-mc"),
            "op": "open",
            "proof_path": [{"grant_id": gid_mc, "issuance_txid": txa_mc}],
            "quotas": [
                {
                    "kind": "seallink/count",
                    "max": "1",
                    "resource": "mailbox:id/alice:primary",
                    "unit": "reads",
                    "window": "term",
                }
            ],
            "slot_binding": "slotMC",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    r_mc_open = ver.verify_session_open(so_mc, {"grants": [g_mc], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_b, m_ecfg)
    assert r_mc_open.verdict == "ADMIT"
    tok_mc = r_mc_open.details["bearer_token"]

    mc_cap1_uses = []
    for i in range(3):
        r_u = ver.verify_bearer_session(
            tok_mc,
            "slotMC",
            sv.ChainView(ch),
            j_b,
            grant_env=g_mc,
            presented_manifests={"id/alice": a_man},
            action="mail/read",
            target="mailbox:id/alice:primary",
            arguments={"folder": "inbox", "message_id": f"m{i}"},
            actual_message_meta={"folder": "inbox"},
            executor_cfg=m_ecfg,
        )
        mc_cap1_uses.append((r_u.verdict, len(r_u.journal_writes)))
    print(f"[b-exploit] Multi-cap session.quotas=[max=1] on quota-free cap[1] (3 uses): {mc_cap1_uses}")
    assert mc_cap1_uses == [("ADMIT", 0), ("ADMIT", 0), ("ADMIT", 0)]

    # (b) Negative control 1: calling cap[0] (folder=vault) DOES debit session-use (1st ADMIT with write, 2nd QUOTA_EXCEEDED)
    r_v1 = ver.verify_bearer_session(
        tok_mc,
        "slotMC",
        sv.ChainView(ch),
        j_b,
        grant_env=g_mc,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "vault", "message_id": "v1"},
        actual_message_meta={"folder": "vault"},
        executor_cfg=m_ecfg,
    )
    r_v2 = ver.verify_bearer_session(
        tok_mc,
        "slotMC",
        sv.ChainView(ch),
        j_b,
        grant_env=g_mc,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "vault", "message_id": "v2"},
        actual_message_meta={"folder": "vault"},
        executor_cfg=m_ecfg,
    )
    print(f"[b-neg1] Multi-cap cap[0] (folder=vault) debits session.quotas=[max=1]: v1=({r_v1.verdict}, writes={len(r_v1.journal_writes)}), v2=({r_v2.verdict}, {r_v2.refusal_code})")
    assert r_v1.verdict == "ADMIT" and len(r_v1.journal_writes) == 1
    assert r_v2.verdict == "REFUSE" and r_v2.refusal_code == "QUOTA_EXCEEDED"

    # (b) Negative control 2: quota-free single-cap grant + session.quotas -> REFUSE SESSION_INVALID
    g_qf, gid_qf, txa_qf = make_mail_grant([{"action": "mail/read", "target": "mailbox:id/alice:primary"}], "qf")
    so_qf = sl.sign_envelope(
        {
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("n-so-qf"),
            "op": "open",
            "proof_path": [{"grant_id": gid_qf, "issuance_txid": txa_qf}],
            "quotas": [
                {
                    "kind": "seallink/count",
                    "max": "5",
                    "resource": "mailbox:id/alice:primary",
                    "unit": "reads",
                    "window": "term",
                }
            ],
            "slot_binding": "slotA",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    r_qf = ver.verify_session_open(so_qf, {"grants": [g_qf], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_b, m_ecfg)
    print(f"[b-neg2] Quota-free single-cap grant + session.quotas: {r_qf.verdict} {r_qf.refusal_code}")
    assert r_qf.verdict == "REFUSE" and r_qf.refusal_code == "SESSION_INVALID"

    # -------------------------------------------------------------------------
    # (c) R8.5 inside verify_bearer_session returns GRANT_CHILD_WIDER (contradicting SPEC-06:190 SESSION_INVALID)
    # -------------------------------------------------------------------------
    k_del6, k_cs6, k_r6 = kp("d6"), kp("cs6"), kp("r6")
    tx_r6 = h32("tx-r6")
    add_tx(
        tx_r6,
        tip_h - 25,
        {
            "0": {"script_pubkey_hex": k_r6["p2wpkh_spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_r6["p2wpkh_spk"], "value_sat": 1000},
        },
    )
    g_bad_r85, gid_r85, txa_r85 = make_mail_grant(
        [
            {
                "action": "mail/read",
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "max": "5",
                        "resource": "mailbox:id/alice:primary",
                        "unit": "reads",
                        "window": "term",
                    }
                ],
                "target": "mailbox:id/alice:primary",
            }
        ],
        "badr85",
        delegate={
            "child_seal_key": k_cs6["pk33"],
            "key": k_del6["xonly"],
            "pools": [
                {
                    "kind": "seallink/count",
                    "max": "10",  # > root cap 5 -> R8.5 failure!
                    "resource": "mailbox:id/alice:primary",
                    "unit": "reads",
                    "window": "term",
                }
            ],
            "groups": [
                {
                    "ranges": [{"count": 2, "first": 0, "script_policy": k_r6["owner_pol"], "txid": tx_r6}],
                    "template": {
                        "capabilities": [
                            {
                                "action": "mail/read",
                                "quotas": [
                                    {
                                        "kind": "seallink/count",
                                        "max": "5",
                                        "resource": "mailbox:id/alice:primary",
                                        "unit": "reads",
                                        "window": "term",
                                    }
                                ],
                                "target": "mailbox:id/alice:primary",
                            }
                        ],
                        "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
                        "notary_mode": "none",
                        "recipient_rule": {"key": k_rcpt["xonly"], "mode": "exact_key"},
                    },
                }
            ],
        },
    )
    tok_r85 = h32("tok-r85")
    j_r85 = sv.FencedJournal(h32("j-r85"), chain_scope=("main", genesis))
    j_r85.append(
        "session-state",
        {
            "expires_at": now + 600,
            "grant_id": gid_r85,
            "nonce": h32("nr85"),
            "op": "open",
            "proof_path": [{"grant_id": gid_r85, "issuance_txid": txa_r85}],
            "quotas": [],
            "recorded_at": now - 5,
            "request_id": h32("reqr85"),
            "root_recent_height": tip_h - 20,
            "session_id": h32("sidr85"),
            "slot_binding": "slotR",
            "token_sha256": sl.sha256(tok_r85.encode()).hex(),
        },
    )
    r_c = ver.verify_bearer_session(
        tok_r85,
        "slotR",
        sv.ChainView(ch),
        j_r85,
        grant_env=g_bad_r85,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "inbox", "message_id": "m1"},
        executor_cfg=m_ecfg,
    )
    print(f"[c-divergence] R8.5 inside verify_bearer_session (contradicts SPEC-06:190 SESSION_INVALID): {r_c.verdict} {r_c.refusal_code}")
    assert r_c.verdict == "REFUSE" and r_c.refusal_code == "GRANT_CHILD_WIDER"

    # -------------------------------------------------------------------------
    # (d) Class II defenses verified in Python: slot_binding per-use check & extend omit defense
    # -------------------------------------------------------------------------
    j_d = sv.FencedJournal(h32("j-d"), chain_scope=("main", genesis))
    r_d_open = ver.verify_session_open(so_a, {"grants": [g_q1], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_d, m_ecfg)
    assert r_d_open.verdict == "ADMIT"
    sid_d, tok_d = r_d_open.details["session_id"], r_d_open.details["bearer_token"]

    # Window-mismatch session.quotas (blocks:10 vs grant's term) -> REFUSE SESSION_INVALID
    so_wm = sl.sign_envelope(
        {
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "exp": now + 600,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("n-so-wm"),
            "op": "open",
            "proof_path": [{"grant_id": gid_q1, "issuance_txid": txa_q1}],
            "quotas": [
                {
                    "kind": "seallink/count",
                    "max": "5",
                    "resource": "mailbox:id/alice:primary",
                    "unit": "reads",
                    "window": "blocks:10",
                }
            ],
            "slot_binding": "slotA",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    r_wm = ver.verify_session_open(so_wm, {"grants": [g_q1], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_d, m_ecfg)
    assert r_wm.verdict == "REFUSE" and r_wm.refusal_code == "SESSION_INVALID"

    # extend omitting previously declared session.quotas -> REFUSE SESSION_INVALID (L17372)
    so_ext_omit = sl.sign_envelope(
        {
            "executor": {"key": k_m_rcpt["xonly"], "name": "id/mail-h"},
            "exp": now + 700,
            "genesis": genesis,
            "iat": now - 10,
            "network": "main",
            "nonce": h32("n-so-ext"),
            "op": "extend",
            "proof_path": [{"grant_id": gid_q1, "issuance_txid": txa_q1}],
            "quotas": [],
            "session_id": sid_d,
            "slot_binding": "slotA",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    r_ext_omit = ver.verify_session_open(so_ext_omit, {"grants": [g_q1], "manifests": {"id/alice": a_man}}, sv.ChainView(ch), j_d, m_ecfg)
    assert r_ext_omit.verdict == "REFUSE" and r_ext_omit.refusal_code == "SESSION_INVALID"

    # slot_binding per-use check (L17950): cross-slot -> SESSION_INVALID vs same-slot -> ADMIT
    r_slot_bad = ver.verify_bearer_session(
        tok_d,
        "slotB",
        sv.ChainView(ch),
        j_d,
        grant_env=g_q1,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "inbox", "message_id": "m1"},
        executor_cfg=m_ecfg,
    )
    r_slot_ok = ver.verify_bearer_session(
        tok_d,
        "slotA",
        sv.ChainView(ch),
        j_d,
        grant_env=g_q1,
        presented_manifests={"id/alice": a_man},
        action="mail/read",
        target="mailbox:id/alice:primary",
        arguments={"folder": "inbox", "message_id": "m1"},
        executor_cfg=m_ecfg,
    )
    print(
        f"[d-cls2] window_mismatch=({r_wm.verdict}, {r_wm.refusal_code}), "
        f"extend_omit=({r_ext_omit.verdict}, {r_ext_omit.refusal_code}), "
        f"cross_slot=({r_slot_bad.verdict}, {r_slot_bad.refusal_code}), "
        f"same_slot={r_slot_ok.verdict}"
    )
    assert r_slot_bad.verdict == "REFUSE" and r_slot_bad.refusal_code == "SESSION_INVALID"
    assert r_slot_ok.verdict == "ADMIT" and r_slot_ok.refusal_code is None

    print("PASS: poc_31_bearer_session_terminate_and_quotas")


if __name__ == "__main__":
    main()
