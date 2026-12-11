#!/usr/bin/env python3
"""PoC for H-54 [Class I — HIGH]:
`verify_session_open` (`seallink_verifier.py` L21652, L21820) hardcodes `risk_class=2` (5400s
freshness bound), while `verify_contract_assents` (L11059) hardcodes `risk_class=1` (3600s).
At `tip_age = 4000s`:
  (1) Class-1 `mail/send` `verify_session_open(op="open")` returns ADMIT (bypassing Class-1 3600s
      freshness; negative control: direct `admit_and_reserve` returns REFUSE CHAIN_TIP_STALE);
  (2) Contract-bound `agent/session` `verify_session_open(op="open")` returns REFUSE CHAIN_TIP_STALE
      (contradicting SPEC-06 §5(1)(1) `risk_class=2`; negative control: at `tip_age=60s` returns ADMIT).
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h54:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h54-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_age: int) -> dict:
    tip_h, now = 750000, 1770000000
    tip_t = now - tip_age
    tip_mtp = tip_t - 300
    fk = kp("f")
    ftx = h32("ftx")
    return {
        "best_header_height": tip_h,
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): tip_mtp - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "clock_watermark": now - 100,
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "credible_utc_interval": [now - 10, now + 10],
        "genesis": GENESIS, "in_ibd": False, "names": {}, "network": "main", "node_reachable": True,
        "now": now,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": bh(tip_h)}, "end": {"height": tip_h, "hash": bh(tip_h)}},
        "tip_first_sight": tip_t, "tip_hash": bh(tip_h), "tip_header_time": tip_t, "tip_height": tip_h,
        "tip_median_time_past": tip_mtp, "txindex": True,
        "txs": {ftx: {"block_hash": bh(tip_h - 2999), "block_time": tip_mtp - 2999 * 600, "confirmed_height": tip_h - 2999, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
        "_ftx": ftx, "_fk": fk,
    }


def w_in(ch: dict, ptx: str | None = None, pv: int = 0, ki: dict | None = None) -> dict:
    return sv.make_segwit_input(ptx or ch["_ftx"], pv, sighash=0x01, witness_extra=[(ki or ch["_fk"])["pk33"]], prevout_script_pubkey_hex=(ki or ch["_fk"])["p2wpkh_spk"])


def add_tx(ch: dict, txid: str, h: int, outs: dict, inputs: list | None = None, opr: str | None = None) -> None:
    o = copy.deepcopy(outs)
    if opr is not None and "0" not in o:
        o["0"] = {"script_pubkey_hex": opr, "value_sat": 0}
    ch["txs"][txid] = {"block_hash": bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h, "inputs": inputs or [w_in(ch)], "outputs": o}


def clean_ch(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})


def mk_journal(lbl: str) -> sv.FencedJournal:
    jid = h32(lbl)
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ew["commitment"] = j.commitment
    return j


def main() -> int:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ao, ag, ex, dv = kp("ao"), kp("ag"), kp("ex"), kp("dv")
    areg = {"txid": h32("areg"), "vout": 0}
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}

    # --- Part 1: Class-1 mail/send at tip_age = 4000s ---
    ch4k = make_chain(tip_age=4000)
    rec = sv.make_name_history("d/alice", areg, ao["owner_pol"], {"link": {"grant": ag["xonly"]}}, first_height=748000, update_height=749000)
    for u in rec["updates"]:
        if u.get("confirmed_height") is not None:
            u["block_hash"] = bh(u["confirmed_height"])
            u["block_time"] = ch4k["block_times"][str(u["confirmed_height"])]
    ch4k["names"]["d/alice"] = rec
    stx, lk = h32("s-mail"), kp("lk-mail")
    add_tx(ch4k, stx, 749400, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}})
    q_mail = [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"}]
    gp_mail = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "recipient": {"mode": "key", "key": dv["xonly"]},
        "capabilities": [{"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": q_mail}],
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
    }
    g_mail = sl.sign_envelope(gp_mail, [ag["sk"]])
    gid_mail = sl.object_id(gp_mail)
    itx_mail = h32("itx-mail")
    add_tx(ch4k, itx_mail, 749600, {}, inputs=[w_in(ch4k, stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g_mail), "grant_id": gid_mail, "type": "seallink-issuance/1"}).hex()).hex())
    ecfg_mail = {"name": "d/alice", "key": ex["xonly"], "self_hosted": True, "pin": apin}

    so_mail = sl.sign_envelope({
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "proof_path": [{"grant_id": gid_mail, "issuance_txid": itx_mail}],
        "op": "open", "slot_binding": "slot-1", "quotas": q_mail,
        "nonce": h32("so-m"), "iat": 1769999900, "exp": 1770000900,
    }, [dv["sk"]])
    r_so_mail = v.verify_session_open(so_mail, {"grants": [g_mail]}, clean_ch(ch4k), mk_journal("j1"), ecfg_mail)
    assert r_so_mail.verdict == "ADMIT", f"Expected ADMIT on Class-1 mail/send session-open at tip_age=4000s, got {r_so_mail}"

    body = b"hi"
    inv_mail = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex["xonly"]}, "action": "mail/send", "target": "mailbox:d/alice:primary",
        "arguments": {"to": "bob@example.com", "subject": "hi", "body_sha256": sl.sha256(body).hex(), "size_bytes": str(len(body))},
        "proof_path": [{"grant_id": gid_mail, "issuance_txid": itx_mail}],
        "nonce": h32("inv-m"), "iat": 1769999900, "exp": 1770000900,
    }, [dv["sk"]])
    r_inv_mail = v.admit_and_reserve(inv_mail, {"grants": [g_mail]}, clean_ch(ch4k), mk_journal("j2"), ecfg_mail, raw_body_bytes=body)
    assert r_inv_mail.verdict == "REFUSE" and r_inv_mail.refusal_code == "CHAIN_TIP_STALE", f"Expected CHAIN_TIP_STALE on direct mail/send at 4000s, got {r_inv_mail}"
    print(f"PASS [positive 1 + neg ctrl]: mail/send @ tip_age=4000s -> verify_session_open={r_so_mail.verdict} (bypasses 3600s Class-1 bound) vs admit_and_reserve={r_inv_mail.refusal_code}")

    # --- Part 2: Contract-bound agent/session at tip_age = 4000s vs tip_age = 60s ---
    def setup_contract_agent(ch_in):
        rec_c = sv.make_name_history("d/alice", areg, ao["owner_pol"], {"link": {"grant": ag["xonly"]}}, first_height=748000, update_height=749000)
        for u in rec_c["updates"]:
            if u.get("confirmed_height") is not None:
                u["block_hash"] = bh(u["confirmed_height"])
                u["block_time"] = ch_in["block_times"][str(u["confirmed_height"])]
        ch_in["names"]["d/alice"] = rec_c
        cfg, csalt = h32("cfg54"), h32("csalt54")
        cl0 = {"kind": "agent-terms", "config_sha256": cfg}
        ct_stx = h32("ct-s54")
        add_tx(ch_in, ct_stx, 749950, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}})
        ct = {
            "type": "seallink-contract/1", "network": "main", "genesis": GENESIS, "profile": "agent",
            "contract_salt": csalt, "config_sha256": cfg,
            "clause_commitments": [sl.clause_commit(csalt, cl0)],
            "parties": [
                {"party_id": "p1", "role": "principal", "name_pin": apin, "signing_policy": {"m": 1, "pks": [ag["xonly"]]}},
                {"party_id": "p2", "role": "agent", "signing_policy": {"m": 1, "pks": [dv["xonly"]]}},
            ],
            "seal": {"txid": ct_stx, "vout": 0, "script_policy": ao["owner_pol"]},
            "window": {"not_before_height": 749970, "not_after_height": 760000},
        }
        cid = sl.object_id(ct)
        t_a = ch_in["block_times"]["749980"]
        a1 = sl.sign_envelope({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p1", "party_role": "principal", "party_name": "d/alice", "issued_at": t_a - 100, "expires_at": ch_in["now"] + 10000, "nonce": h32("a1")}, [ag["sk"]])
        a2 = sl.sign_envelope({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p2", "party_role": "agent", "issued_at": t_a - 100, "expires_at": ch_in["now"] + 10000, "nonce": h32("a2")}, [dv["sk"]])
        atx1, atx2 = h32("atx1"), h32("atx2")
        add_tx(ch_in, atx1, 749980, {}, opr=sl.encode_opreturn(0x01, sl.content_addr(a1)).hex())
        add_tx(ch_in, atx2, 749980, {}, opr=sl.encode_opreturn(0x01, sl.content_addr(a2)).hex())
        gstx, glk = h32("gs54"), kp("glk54")
        add_tx(ch_in, gstx, 749960, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": glk["p2wpkh_spk"], "value_sat": 1000}})
        qa = [{"kind": "seallink/count", "resource": "station:d/exec:r1", "unit": "starts", "window": "seconds:60", "max": "1"}]
        gp = {
            "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
            "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
            "executor": {"name": "d/exec", "key": ex["xonly"]}, "recipient": {"mode": "key", "key": dv["xonly"]},
            "contract_id": cid, "capabilities": [{"action": "agent/session", "target": "station:d/exec:r1", "quotas": qa}],
            "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": gstx, "vout": 0, "script_policy": ao["owner_pol"]}},
            "recent_block": bh(749970), "not_before_height": 749970, "not_after_height": 760000, "min_depth": 1,
        }
        g = sl.sign_envelope(gp, [ag["sk"]])
        gid = sl.object_id(gp)
        itx = h32("itx54-a")
        add_tx(ch_in, itx, 749990, {}, inputs=[w_in(ch_in, gstx, 1, glk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"contract_id": cid, "genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())
        so = sl.sign_envelope({
            "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
            "executor": {"name": "d/exec", "key": ex["xonly"]}, "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "op": "open", "slot_binding": "slot-1", "quotas": qa, "nonce": h32("so-a"), "iat": 1769999900, "exp": 1770000900,
        }, [dv["sk"]])
        bun = {"grants": [g], "contract": ct, "contract_assents": [a1, a2], "assent_anchors": {"p1": atx1, "p2": atx2}, "disclosed_clauses": {"0": cl0}}
        ecfg = {"name": "d/exec", "key": ex["xonly"], "runtime_config_sha256": cfg, "station_slot_bindings": {"station:d/exec:r1": apin}}
        return so, bun, ecfg

    ch_c4k = make_chain(tip_age=4000)
    so_a, bun_a, ecfg_a = setup_contract_agent(ch_c4k)
    r_c4k = v.verify_session_open(so_a, bun_a, clean_ch(ch_c4k), mk_journal("j3"), ecfg_a)
    assert r_c4k.verdict == "REFUSE" and r_c4k.refusal_code == "CHAIN_TIP_STALE", f"Expected CHAIN_TIP_STALE on contract session-open @ 4000s, got {r_c4k}"

    ch_c60 = make_chain(tip_age=60)
    so_a2, bun_a2, ecfg_a2 = setup_contract_agent(ch_c60)
    r_c60 = v.verify_session_open(so_a2, bun_a2, clean_ch(ch_c60), mk_journal("j4"), ecfg_a2)
    assert r_c60.verdict == "ADMIT", f"Expected ADMIT on contract session-open @ 60s, got {r_c60}"
    print(f"PASS [positive 2 + neg ctrl]: contract-bound verify_session_open @ tip_age=4000s -> {r_c4k.refusal_code} (contradicts SPEC-06 §5(1)(1) risk_class=2) vs @ tip_age=60s -> {r_c60.verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
