#!/usr/bin/env python3
"""PoC for H-52 [Class II — HIGH, Spec-Only / Clean-Room Divergence]:
SPEC-06 §2.2(1) L69, SPEC-06 §5(2) L194, and PROFILE-agent-v1 §6(2) L107 normatively key
`zero_debit_halt_counts` on the 6-tuple `(account, grant_id, [row_ordinal], resource, window, bucket_id)`
(OMITTING `quota_kind` and `unit`) with a single capability-level `starts_ceiling`.
A literal spec-conforming Go/Rust clean-room implementation therefore:
  (A) Collides `seallink/count(starts, max=1)` and `seallink/duration(seconds, max=3600)` on the
      identical 6-tuple in a single `op="halt"` reservation, incrementing the shared counter twice
      and BRICKING even the 1st emergency `halt` (or bricking after 1 line)!
  (B) Applies a single `max(starts_ceiling)=100` from `(term, max=100)` to a tighter `(seconds:60, max=1)`
      bucket, allowing 100 halts/60s instead of 1!
Meanwhile `tools/seallink_verifier.py` (L1886-1898, L1936-1944, L19992-20012, L23026-23083) deviates
from the spec prose by keying on the full 8-tuple `(scope, (quota_kind, resource, unit, window), bucket_id)`
and enforcing per-quota `max(1, ceiling)` with clean `commit_result(outcome="refused")` decrement.
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def literal_spec_zero_debit_halt_admit(counts_6tuple: dict, quotas: list[dict], gid: str) -> bool:
    """Literal implementation of SPEC-06 §2.2(1) L69 6-tuple keying + single capability starts_ceiling."""
    starts_ceilings = [int(q["max"]) for q in quotas if q["kind"] == "seallink/count" and q["unit"] == "starts"]
    starts_ceiling = max(starts_ceilings) if starts_ceilings else None
    planned = dict(counts_6tuple)
    for q in quotas:
        # Literal 6-tuple key from SPEC-06 §2.2(1) L69: omits quota_kind and unit!
        k6 = ("own", gid, None, q["resource"], q["window"], "bkt")
        cap = max(1, starts_ceiling) if starts_ceiling is not None else 1
        if planned.get(k6, 0) + 1 > cap:
            return False
        planned[k6] = planned.get(k6, 0) + 1
    counts_6tuple.clear()
    counts_6tuple.update(planned)
    return True


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h52:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h52-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def build_agent_fixture(quotas: list[dict]):
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao, ag, ex, dv = kp("f"), kp("ao"), kp("ag"), kp("ex"), kp("dv")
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

    areg = {"txid": h32("areg"), "vout": 0}
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}
    rec = sv.make_name_history("d/alice", areg, ao["owner_pol"], {"link": {"grant": ag["xonly"]}}, first_height=748000, update_height=749000)
    for u in rec["updates"]:
        if u.get("confirmed_height") is not None:
            u["block_hash"] = bh(u["confirmed_height"])
            u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"]["d/alice"] = rec

    cfg = h32("cfg52")
    csalt = h32("csalt")
    clause0 = {"kind": "agent-terms", "config_sha256": cfg}
    ct_seal_tx = h32("ct-seal")
    add_tx(ct_seal_tx, 749950, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}})
    ct = {
        "type": "seallink-contract/1", "network": "main", "genesis": GENESIS, "profile": "agent",
        "contract_salt": csalt, "config_sha256": cfg,
        "clause_commitments": [sl.clause_commit(csalt, clause0)],
        "parties": [
            {"party_id": "p1", "role": "principal", "name_pin": apin, "signing_policy": {"m": 1, "pks": [ag["xonly"]]}},
            {"party_id": "p2", "role": "agent", "signing_policy": {"m": 1, "pks": [dv["xonly"]]}},
        ],
        "seal": {"txid": ct_seal_tx, "vout": 0, "script_policy": ao["owner_pol"]},
        "window": {"not_before_height": 749970, "not_after_height": 760000},
    }
    cid = sl.object_id(ct)
    t_a = ch["block_times"]["749980"]
    a1 = sl.sign_envelope({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p1", "party_role": "principal", "party_name": "d/alice", "issued_at": t_a - 100, "expires_at": now + 10000, "nonce": h32("a1")}, [ag["sk"]])
    a2 = sl.sign_envelope({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p2", "party_role": "agent", "issued_at": t_a - 100, "expires_at": now + 10000, "nonce": h32("a2")}, [dv["sk"]])
    atx1, atx2 = h32("atx1"), h32("atx2")
    add_tx(atx1, 749980, {}, opr=sl.encode_opreturn(0x01, sl.content_addr(a1)).hex())
    add_tx(atx2, 749980, {}, opr=sl.encode_opreturn(0x01, sl.content_addr(a2)).hex())
    stx, lk = h32("gseal"), kp("lk")
    add_tx(stx, 749960, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}})
    gp = {
        "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
        "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag["xonly"]]}},
        "executor": {"name": "d/exec", "key": ex["xonly"]},
        "recipient": {"mode": "key", "key": dv["xonly"]},
        "contract_id": cid,
        "capabilities": [{"action": "agent/session", "target": "station:d/exec:runner1", "quotas": quotas}],
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749970), "not_before_height": 749970, "not_after_height": 760000, "min_depth": 1,
    }
    g = sl.sign_envelope(gp, [ag["sk"]])
    gid = sl.object_id(gp)
    itx = h32("itx")
    add_tx(itx, 749990, {}, inputs=[w_in(stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"contract_id": cid, "genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())
    ecfg = {"name": "d/exec", "key": ex["xonly"], "runtime_config_sha256": cfg, "station_slot_bindings": {"station:d/exec:runner1": apin}}
    bundle = {"grants": [g], "contract": ct, "contract_assents": [a1, a2], "assent_anchors": {"p1": atx1, "p2": atx2}, "disclosed_clauses": {"0": clause0}}
    return ch, bundle, ecfg, gid, itx, ex, dv, cfg


def main() -> int:
    # POSITIVE EXPLOIT (A): Literal SPEC-06 6-tuple collides starts(max=1)+duration(max=3600) on same window -> bricks 1st halt!
    q_collide = [
        {"kind": "seallink/count", "resource": "station:d/exec:runner1", "unit": "starts", "window": "seconds:60", "max": "1"},
        {"kind": "seallink/duration", "resource": "station:d/exec:runner1", "unit": "seconds", "window": "seconds:60", "max": "3600"},
    ]
    c6_a: dict = {}
    lit_a = literal_spec_zero_debit_halt_admit(c6_a, q_collide, h32("gid"))
    assert lit_a is False, "Expected literal 6-tuple spec impl to brick 1st emergency halt"
    print(f"PASS [positive A — literal spec bricks 1st halt]: 6-tuple collision on starts(max=1)+duration(max=3600) -> admit={lit_a}")

    # POSITIVE EXPLOIT (B): Literal single starts_ceiling=100 from term window allows 2+ halts/60s on seconds:60(max=1)!
    q_dual = [
        {"kind": "seallink/count", "resource": "station:d/exec:runner1", "unit": "starts", "window": "seconds:60", "max": "1"},
        {"kind": "seallink/count", "resource": "station:d/exec:runner1", "unit": "starts", "window": "term", "max": "100"},
    ]
    c6_b: dict = {}
    assert literal_spec_zero_debit_halt_admit(c6_b, q_dual, h32("gid")) is True
    lit_b2 = literal_spec_zero_debit_halt_admit(c6_b, q_dual, h32("gid"))
    assert lit_b2 is True, "Expected literal single-starts_ceiling spec impl to allow 2nd halt in seconds:60(max=1)"
    print(f"PASS [positive B — literal spec amplifies halts]: single starts_ceiling=100 admits 2nd halt in seconds:60(max=1) -> admit={lit_b2}")

    # NEGATIVE CONTROL (Class II divergence): tools/seallink_verifier.py uses 8-tuple + per-quota ceiling
    # AND cleanly decrements zero_debit_halt_counts on commit_result(outcome="refused")!
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch, bundle, ecfg, gid, itx, ex, dv, cfg = build_agent_fixture(q_collide)
    jid = h32("j52")
    ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
    j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ew["commitment"] = j.commitment

    def mk_halt(lbl):
        return sl.sign_envelope({
            "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
            "executor": {"name": "d/exec", "key": ex["xonly"]}, "action": "agent/session", "target": "station:d/exec:runner1",
            "arguments": {"op": "halt", "session_slot": "slot-1", "config_sha256": cfg},
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "nonce": h32(lbl), "iat": 1769999900, "exp": 1770000900,
        }, [dv["sk"]])

    inv1 = mk_halt("h1")
    r1 = v.admit_and_reserve(inv1, bundle, sv.ChainView(ch), j, ecfg)
    assert r1.verdict == "ADMIT", f"tools/ must ADMIT 1st halt (8-tuple key), got {r1}"
    # 2nd halt while 1st is unsettled -> QUOTA_EXCEEDED
    r2_blocked = v.admit_and_reserve(mk_halt("h2-blocked"), bundle, sv.ChainView(ch), j, ecfg)
    assert r2_blocked.verdict == "REFUSE" and r2_blocked.refusal_code == "QUOTA_EXCEEDED", f"Expected QUOTA_EXCEEDED on 2nd halt, got {r2_blocked}"
    # Settle 1st halt as outcome="refused" -> decrements zero_debit_halt_counts -> retry succeeds!
    inv1_id = sl.object_id(inv1["payload"])
    rcpt_ref = sl.sign_envelope({
        "type": "seallink-receipt/1", "network": "main", "genesis": GENESIS, "executor_name": "d/exec",
        "invocation_id": inv1_id, "grant_id": gid, "action": "agent/session", "outcome": "refused",
        "refusal_code": "INVOKE_CONSTRAINT_FAILED",
        "settlements": [
            {"account": "own", "kind": "seallink/count", "resource": "station:d/exec:runner1", "unit": "starts", "window": "seconds:60", "reserved": "0", "settled": "0", "released": "0"},
            {"account": "own", "kind": "seallink/duration", "resource": "station:d/exec:runner1", "unit": "seconds", "window": "seconds:60", "reserved": "0", "settled": "0", "released": "0"},
        ],
        "tip_height": 750000, "tip_hash": bh(750000), "recorded_at": 1770000000,
    }, [ex["sk"]])
    cr = v.commit_result(rcpt_ref, j, ecfg, invocation_id=inv1_id, grant_id=gid)
    assert cr.verdict == "ADMIT", f"commit_result(refused) failed: {cr}"
    r2_ok = v.admit_and_reserve(mk_halt("h2-ok"), bundle, sv.ChainView(ch), j, ecfg)
    assert r2_ok.verdict == "ADMIT", f"Retry halt after refused settlement should ADMIT, got {r2_ok}"
    print(f"PASS [negative control — tools/ divergence]: 8-tuple keying ADMITs halt#1, refuses halt#2 ({r2_blocked.refusal_code}), decrements on refused receipt, and ADMITs retry")
    return 0


if __name__ == "__main__":
    sys.exit(main())
