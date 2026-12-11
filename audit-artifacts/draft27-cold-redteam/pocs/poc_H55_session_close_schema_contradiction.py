#!/usr/bin/env python3
"""PoC for H-55 [Class I — HIGH]:
Direct schema-vs-spec contradiction on `verify_session_open(op="close")`:
  (1) SPEC-06 §5(1)(6d) L185 and `seallink_verifier.py` L21864/L22003 explicitly allow omitting
      `quotas` on `op="close"`, YET `schemas/invocation.schema.json` L132 unconditionally requires
      `quotas` across all `op`, causing strict Draft 2020-12 verification to refuse WIRE_MEMBER!
  (2) `seallink_verifier.py` L21946 ADMITs `op="close"` on an already-expired session
      (`decision_now >= existing.exp`), unspecified in SPEC-06 §5(1) L188 ("live non-closed").
  (3) Negative controls: supplying `quotas: []` on `op="close"` (including root-issuer close on
      `recipient.mode="name"` without `recipient_auth_proof` per L21756) returns ADMIT.
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h55:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h55-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def main() -> int:
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao, ag, bo, bg, ex, dv = kp("f"), kp("ao"), kp("ag"), kp("bo"), kp("bg"), kp("ex"), kp("dv")
    ftx = h32("ftx")
    ch = {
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
    }

    def w_in(ptx=ftx, pv=0, ki=fk):
        return sv.make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid, h, outs, inputs=None, opr=None):
        o = copy.deepcopy(outs)
        if opr is not None and "0" not in o:
            o["0"] = {"script_pubkey_hex": opr, "value_sat": 0}
        ch["txs"][txid] = {"block_hash": bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h, "inputs": inputs or [w_in()], "outputs": o}

    def add_name(name, reg, ok, gk):
        rec = sv.make_name_history(name, reg, ok["owner_pol"], {"link": {"grant": gk["xonly"]}}, first_height=748000, update_height=749000)
        for u in rec["updates"]:
            if u.get("confirmed_height") is not None:
                u["block_hash"] = bh(u["confirmed_height"])
                u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
        ch["names"][name] = rec

    areg, breg = {"txid": h32("areg"), "vout": 0}, {"txid": h32("breg"), "vout": 0}
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}
    add_name("d/alice", areg, ao, ag)
    add_name("d/bob", breg, bo, bg)

    stx, lk = h32("s55"), kp("lk55")
    add_tx(stx, 749400, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}})
    qm = [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"}]
    gp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "recipient": {"mode": "name", "name": "d/bob", "registration": breg, "owner_policy": bo["owner_pol"]},
        "capabilities": [{"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": qm}],
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
    }
    g = sl.sign_envelope(gp, [ag["sk"]])
    gid = sl.object_id(gp)
    itx = h32("itx55")
    add_tx(itx, 749600, {}, inputs=[w_in(stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())
    ecfg = {"name": "d/alice", "key": ex["xonly"], "self_hosted": True, "pin": apin}
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    def mk_j_with_sess(lbl, exp_ts):
        jid, sid = h32(lbl), h32(f"sid-{lbl}")
        ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
        j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        ew["commitment"] = j.commitment
        j.append("session-state", {
            "expires_at": exp_ts, "grant_id": gid, "nonce": h32(f"sn-{lbl}"), "op": "open",
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "quotas": qm,
            "recorded_at": now - 200, "request_id": sid, "root_recent_height": 749500,
            "session_id": sid, "slot_binding": "slot-1", "token_sha256": h32(f"tok-{lbl}"),
        })
        return j, sid

    # POSITIVE EXPLOIT 1: op="close" omitting `quotas` (permitted by SPEC-06 §5(1)(6d)) -> REFUSE WIRE_MEMBER!
    j1, sid1 = mk_j_with_sess("j1", now + 900)
    so_omit = sl.sign_envelope({
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "op": "close", "session_id": sid1, "slot_binding": "slot-1",
        "nonce": h32("c-omit"), "iat": now - 100, "exp": now + 900,
    }, [ag["sk"]])
    r_omit = v.verify_session_open(so_omit, {"grants": [g]}, sv.ChainView(ch), j1, ecfg)
    assert r_omit.verdict == "REFUSE" and r_omit.refusal_code == "WIRE_MEMBER", f"Expected WIRE_MEMBER on omitted quotas, got {r_omit}"
    print(f"PASS [positive 1]: op='close' omitting quotas (allowed by SPEC-06 §5(1)(6d)) rejected -> {r_omit.verdict} {r_omit.refusal_code}")

    # POSITIVE EXPLOIT 2: op="close" on already-EXPIRED session (decision_now >= existing.exp) -> ADMIT!
    j2, sid2 = mk_j_with_sess("j2", now - 50)  # expired 50s ago!
    so_exp = sl.sign_envelope({
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "op": "close", "session_id": sid2, "slot_binding": "slot-1", "quotas": [],
        "nonce": h32("c-exp"), "iat": now - 100, "exp": now + 900,
    }, [ag["sk"]])
    r_exp = v.verify_session_open(so_exp, {"grants": [g]}, sv.ChainView(ch), j2, ecfg)
    assert r_exp.verdict == "ADMIT", f"Expected ADMIT on expired-session close, got {r_exp}"
    print(f"PASS [positive 2]: op='close' on already-expired session (exp < decision_now) ADMITted -> {r_exp.verdict}")

    # NEGATIVE CONTROL: Passing `quotas: []` on live session (root-issuer close on recipient.mode="name" without recipient_auth_proof) -> ADMIT!
    so_ok = sl.sign_envelope({
        "type": "seallink-session-open/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex["xonly"]},
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "op": "close", "session_id": sid1, "slot_binding": "slot-1", "quotas": [],
        "nonce": h32("c-ok"), "iat": now - 100, "exp": now + 900,
    }, [ag["sk"]])
    r_ok = v.verify_session_open(so_ok, {"grants": [g]}, sv.ChainView(ch), j1, ecfg)
    assert r_ok.verdict == "ADMIT", f"Expected ADMIT with quotas=[], got {r_ok}"
    print(f"PASS [negative control]: identical op='close' with quotas=[] (root-issuer closing mode='name' w/o recipient_auth_proof) -> {r_ok.verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
