#!/usr/bin/env python3
"""PoC for H-61 [Class I + Class II — HIGH]:
`verify_federation_disclosure` Phase-1 screening (`seallink_verifier.py` L24280-24353):
  (1) Class I DoS (L24328): A schema-valid grant with 3 capabilities x 22 quotas = 66 distinct
      4-tuples fails Phase-1 call #1 with `REFUSE QUOTA_EXCEEDED` (`len(scr_res_lines) > 64`)!
  (2) Class I flat +1 non-count amplification (L24314-24326): A `seallink/bytes` (`max="10000"`)
      screening grant charges `"amount": "1"` per call regardless of payload size (10,000x
      amplification) and leaves perpetually unsettled reservations (`len(unsettled_reservations) == 2`)!
  (3) Class II spec gap: synthetic `reservation` fields (`scr_inv_id`, `scr_nonce`, `expires_at`,
      `action` at L24333-24346) are unspecified in SPEC-07 §3, guaranteeing Go/Rust/Python
      `journal_commitment` divergence.
  (4) Negative control: `seallink/count` (`max="1"`) allows call #1 and refuses call #2 with
      `QUOTA_EXCEEDED`.
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h61:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h61-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def build_fed_grant(ch, areg, ao, ag, breg, bo, ex, caps, lbl):
    def w_in(ptx=ch["_ftx"], pv=0, ki=ch["_fk"]):
        return sv.make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    stx, lk = h32(f"s-{lbl}"), kp(f"lk-{lbl}")
    ch["txs"][stx] = {
        "block_hash": bh(749400), "block_time": ch["block_times"]["749400"], "confirmed_height": 749400,
        "inputs": [w_in()], "outputs": {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}},
    }
    gp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"], "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/exec", "key": ex["xonly"]},
        "recipient": {"mode": "name", "name": "d/peer", "registration": breg, "owner_policy": bo["owner_pol"]},
        "capabilities": caps,
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
    }
    g = sl.sign_envelope(gp, [ag["sk"]])
    gid = sl.object_id(gp)
    itx = h32(f"itx-{lbl}")
    ch["txs"][itx] = {
        "block_hash": bh(749600), "block_time": ch["block_times"]["749600"], "confirmed_height": 749600,
        "inputs": [w_in(stx, 1, lk)],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex(), "value_sat": 0}},
    }
    return g, gid, itx


def mk_j(lbl: str) -> sv.FencedJournal:
    jid = h32(lbl)
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ew["commitment"] = j.commitment
    return j


def main() -> int:
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao, ag, bo, bg, ex = (kp(s) for s in ("f", "ao", "ag", "bo", "bg", "ex"))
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
        "_ftx": ftx, "_fk": fk,
    }
    areg, breg = {"txid": h32("areg"), "vout": 0}, {"txid": h32("breg"), "vout": 0}
    for nm, rg, ok, gk in (("d/alice", areg, ao, ag), ("d/peer", breg, bo, bg)):
        rec = sv.make_name_history(nm, rg, ok["owner_pol"], {"link": {"grant": gk["xonly"]}}, first_height=748000, update_height=749000)
        for u in rec["updates"]:
            if u.get("confirmed_height") is not None:
                u["block_hash"] = bh(u["confirmed_height"])
                u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
        ch["names"][nm] = rec

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}
    pol = {"trusted_peers": ["d/peer"], "local_executor_name": "d/exec", "local_executor_key": ex["xonly"], "trust_root_pin": apin}

    # POSITIVE 1: Schema-valid grant with 3 caps x 22 quotas = 66 distinct 4-tuples -> fails call #1 QUOTA_EXCEEDED!
    caps66 = [
        {
            "action": "mail/read",
            "target": f"mailbox:d/alice:box{c}",
            "quotas": [
                {"kind": "seallink/count", "resource": f"mailbox:d/alice:box{c}", "unit": "reads", "window": f"seconds:{60 + i}", "max": "10"}
                for i in range(22)
            ],
        }
        for c in range(3)
    ]
    g66, gid66, itx66 = build_fed_grant(ch, areg, ao, ag, breg, bo, ex, caps66, "g66")
    assert sv.validate_against_schema("schemas/grant.schema.json", g66) is None, "66-quota grant must be schema-valid!"
    cv = sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})
    r66 = v.verify_federation_disclosure(pol, {"phase": "screening", "peer_id": "d/peer", "issuance_txid": itx66}, g66, cv, journal=mk_j("j66"))
    assert r66.verdict == "REFUSE" and r66.refusal_code == "QUOTA_EXCEEDED", f"Expected QUOTA_EXCEEDED DoS on 66-quota grant, got {r66}"
    print(f"PASS [positive 1 — 66-quota lawful grant DoS]: schema-valid 3x22=66-quota grant refused on call #1 -> {r66.verdict} {r66.refusal_code}")

    # POSITIVE 2: `seallink/bytes` (max="10000") charges flat amount="1" per call + leaves unsettled reservations!
    caps_bytes = [{"action": "mail/read", "target": "mailbox:d/alice:primary", "quotas": [{"kind": "seallink/bytes", "resource": "mailbox:d/alice:primary", "unit": "bytes", "window": "term", "max": "10000"}]}]
    gb, gidb, itxb = build_fed_grant(ch, areg, ao, ag, breg, bo, ex, caps_bytes, "gb")
    cv = sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})
    jb = mk_j("jb")
    rb1 = v.verify_federation_disclosure(pol, {"phase": "screening", "peer_id": "d/peer", "issuance_txid": itxb}, gb, cv, journal=jb)
    rb2 = v.verify_federation_disclosure(pol, {"phase": "screening", "peer_id": "d/peer", "issuance_txid": itxb}, gb, cv, journal=jb)
    assert rb1.verdict == "ADMIT" and rb2.verdict == "ADMIT", f"Expected ADMIT on bytes screening, got {rb1} / {rb2}"
    debited = jb.entries[0]["body"]["reservations"][0]["amount"]
    assert debited == "1" and len(jb.unsettled_reservations) == 2
    print(f"PASS [positive 2 — flat +1 bytes metering & unsettled leak]: seallink/bytes(max=10000) debits amount={debited!r}/call; unsettled_reservations={len(jb.unsettled_reservations)} after 2 calls")

    # NEGATIVE CONTROL: `seallink/count` (max="1") allows call #1 and refuses call #2 with QUOTA_EXCEEDED!
    caps_neg = [{"action": "mail/read", "target": "mailbox:d/alice:primary", "quotas": [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "reads", "window": "term", "max": "1"}]}]
    gn, gidn, itxn = build_fed_grant(ch, areg, ao, ag, breg, bo, ex, caps_neg, "gn")
    cv = sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})
    jn = mk_j("jn")
    rn1 = v.verify_federation_disclosure(pol, {"phase": "screening", "peer_id": "d/peer", "issuance_txid": itxn}, gn, cv, journal=jn)
    rn2 = v.verify_federation_disclosure(pol, {"phase": "screening", "peer_id": "d/peer", "issuance_txid": itxn}, gn, cv, journal=jn)
    assert rn1.verdict == "ADMIT" and rn2.verdict == "REFUSE" and rn2.refusal_code == "QUOTA_EXCEEDED"
    print(f"PASS [negative control]: seallink/count(max=1) call #1={rn1.verdict}, call #2={rn2.verdict} {rn2.refusal_code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
