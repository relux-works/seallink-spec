#!/usr/bin/env python3
"""PoC for H-56 [Class I + Class II — HIGH]:
In `_validate_session_backing_grant` (`seallink_verifier.py` L22358 vs L22426):
  (1) Class I: `verify_notary_act` executes BEFORE `proof_path` live-anchor verification AND emits
      refusal codes (`NOTARY_REQUIRED`, `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED`, etc.) outside
      SPEC-06 §5(2) L189's exhaustive refusal set. A bearer session with a corrupted/reorged
      `proof_path` and `notary_act=None` leaks `REFUSE NOTARY_REQUIRED` instead of `SESSION_INVALID`!
  (2) Negative controls (and Class II spec gap): `tools/` DOES preserve `proof_path` &
      `root_recent_height` across `extend` & replay and enforces `root_recent_height` mismatch ->
      `SESSION_INVALID` (even though `invocation.schema.json` L786-804 leaves both optional and
      SPEC-06 §5(1)-(2) omits preserving them on `extend`).
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h56:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h56-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def main() -> int:
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao, ag, ex, dv, dl, cs, rk, no, ng, nr = (kp(s) for s in ("f", "ao", "ag", "ex", "dv", "dl", "cs", "rk", "no", "ng", "nr"))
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

    def add_name(name, reg, ok, gk, extra=None):
        val = {"link": {"grant": gk["xonly"]}}
        if extra:
            val["link"].update(extra)
        rec = sv.make_name_history(name, reg, ok["owner_pol"], val, first_height=748000, update_height=749000)
        for u in rec["updates"]:
            if u.get("confirmed_height") is not None:
                u["block_hash"] = bh(u["confirmed_height"])
                u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
        ch["names"][name] = rec

    areg, nreg = {"txid": h32("areg"), "vout": 0}, {"txid": h32("nreg"), "vout": 0}
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}
    npin = {"name": "d/notary", "registration": nreg, "owner_policy": no["owner_pol"]}
    add_name("d/alice", areg, ao, ag)
    add_name("d/notary", nreg, no, ng, {"notary": nr["xonly"]})

    rtx = h32("row-tx")
    add_tx(rtx, 749350, {"0": {"script_pubkey_hex": rk["p2wpkh_spk"], "value_sat": 1000}})
    rstx, rlk = h32("rseal"), kp("rlk")
    add_tx(rstx, 749400, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": rlk["p2wpkh_spk"], "value_sat": 1000}})
    qm = [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"}]
    caps = [{"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": qm}]
    rgp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/alice", "key": ex["xonly"]}, "recipient": {"mode": "key", "key": dv["xonly"]},
        "capabilities": caps,
        "delegate": {
            "key": dl["xonly"], "child_seal_key": cs["pk33"], "notaries": [npin], "pools": qm,
            "groups": [{
                "ranges": [{"txid": rtx, "first": 0, "count": 1, "script_policy": rk["owner_pol"]}],
                "template": {"executor": {"name": "d/alice", "key": ex["xonly"]}, "recipient_rule": {"mode": "exact_key", "key": dv["xonly"]}, "capabilities": caps, "notary_mode": "required_act", "notary_name": "d/notary"},
            }],
        },
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": rstx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
    }
    rg = sl.sign_envelope(rgp, [ag["sk"]])
    rgid = sl.object_id(rgp)
    ritx = h32("ritx")
    add_tx(ritx, 749600, {}, inputs=[w_in(rstx, 1, rlk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(rg), "grant_id": rgid, "type": "seallink-issuance/1"}).hex()).hex())

    cstx, clk = h32("cseal"), kp("clk")
    add_tx(cstx, 749550, {"0": {"script_pubkey_hex": cs["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": clk["p2wpkh_spk"], "value_sat": 1000}})
    cgp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "parent": {"grant_id": rgid, "ordinal": 1},
        "executor": {"name": "d/alice", "key": ex["xonly"]}, "recipient": {"mode": "key", "key": dv["xonly"]},
        "capabilities": caps,
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": cstx, "vout": 0, "script_policy": cs["owner_pol"]}},
        "recent_block": bh(749550), "not_before_height": 749550, "not_after_height": 760000, "min_depth": 1,
    }
    cg = sl.sign_envelope(cgp, [dl["sk"]])
    cgid = sl.object_id(cgp)
    citx = h32("citx")
    add_tx(citx, 749650, {}, inputs=[w_in(cstx, 1, clk), w_in(rtx, 0, rk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(cg), "grant_id": cgid, "type": "seallink-issuance/1"}).hex()).hex())

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ecfg = {"name": "d/alice", "key": ex["xonly"], "self_hosted": True, "pin": apin}
    body = b"hi"
    args = {"to": "bob@example.com", "subject": "hi", "body_sha256": sl.sha256(body).hex(), "size_bytes": str(len(body))}

    def mk_j(lbl, pp_seed, rrh):
        jid, sid, tok = h32(lbl), h32(f"sid-{lbl}"), h32(f"tok-{lbl}")
        ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
        j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        ew["commitment"] = j.commitment
        j.append("session-state", {
            "expires_at": now + 900, "grant_id": cgid, "nonce": h32(f"sn-{lbl}"), "op": "open",
            "proof_path": pp_seed, "quotas": qm, "recorded_at": now - 100, "request_id": sid,
            "root_recent_height": rrh, "session_id": sid, "slot_binding": "slot-1",
            "token_sha256": sl.sha256(tok.encode()).hex(),
        })
        return j, tok

    # POSITIVE EXPLOIT: Corrupted/reorged proof_path + notary_act=None -> verify_notary_act runs BEFORE
    # proof_path check (L22358 < L22426), returning NOTARY_REQUIRED (violating SPEC-06 §5(2) exhaustive set)!
    j_pos, tok_pos = mk_j("pos", [{"grant_id": rgid, "issuance_txid": h32("forged-root-itx")}, {"grant_id": cgid, "issuance_txid": citx}], 749500)
    r_pos = v.verify_bearer_session(
        tok_pos, "slot-1", sv.ChainView(ch), j_pos,
        grant_env=cg, parent_grant_env=rg, action="mail/send", target="mailbox:d/alice:primary",
        arguments=args, raw_body_bytes=body, executor_cfg=ecfg, notary_act=None,
    )
    assert r_pos.verdict == "REFUSE" and r_pos.refusal_code == "NOTARY_REQUIRED", f"Expected NOTARY_REQUIRED leak before proof_path, got {r_pos}"
    print(f"PASS [positive]: corrupted proof_path hits verify_notary_act BEFORE L22426 proof_path check -> {r_pos.verdict} {r_pos.refusal_code} (outside SPEC-06 §5(2) exhaustive set)")

    # NEGATIVE CONTROL: Mismatched root_recent_height (749499 != 749500) runs BEFORE L22358 notary check -> SESSION_INVALID!
    j_neg, tok_neg = mk_j("neg", [{"grant_id": rgid, "issuance_txid": ritx}, {"grant_id": cgid, "issuance_txid": citx}], 749499)
    r_neg = v.verify_bearer_session(
        tok_neg, "slot-1", sv.ChainView(ch), j_neg,
        grant_env=cg, parent_grant_env=rg, action="mail/send", target="mailbox:d/alice:primary",
        arguments=args, raw_body_bytes=body, executor_cfg=ecfg, notary_act=None,
    )
    assert r_neg.verdict == "REFUSE" and r_neg.refusal_code == "SESSION_INVALID", f"Expected SESSION_INVALID on mismatched root_recent_height, got {r_neg}"
    print(f"PASS [negative control]: mismatched root_recent_height (749499 != 749500) checked before notary -> {r_neg.verdict} {r_neg.refusal_code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
