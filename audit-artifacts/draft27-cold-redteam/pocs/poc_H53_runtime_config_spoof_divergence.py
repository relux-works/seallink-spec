#!/usr/bin/env python3
"""PoC for H-53 [Class II — MEDIUM, Spec-Only / Clean-Room Divergence]:
`schemas/runner-contract.schema.json` L613 (`Bundle`) and L1019 (`FederationPeerCtx`) declare
`runtime_config_sha256` on untrusted presenter inputs without a normative ban in SPEC-06 §4 Step 8
or SPEC-07 §3. A clean-room Go/Rust runner falling back to `bundle.runtime_config_sha256` or
`peer_ctx.runtime_config_sha256` allows a caller to spoof `config_sha256` whenever local config
is omitted or mismatched.
`tools/seallink_verifier.py` L20573 & L24202 strictly read `executor_cfg.get("runtime_config_sha256")`
and refuse `CONTRACT_CONFIG_MISMATCH`.
"""
from __future__ import annotations

import copy
import json
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h53:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h53-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def main() -> int:
    # POSITIVE EXPLOIT (Spec/Schema Trap): Verify schemas/runner-contract.schema.json exposes
    # `runtime_config_sha256` on untrusted Bundle AND FederationPeerCtx, and demonstrate that a
    # clean-room fallback reading `bundle.get("runtime_config_sha256")` accepts a spoofed config!
    rc_schema = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    bundle_props = rc_schema["$defs"]["Bundle"]["properties"]
    peer_props = rc_schema["$defs"]["FederationPeerCtx"]["properties"]
    assert "runtime_config_sha256" in bundle_props, "Expected runtime_config_sha256 in Bundle schema"
    assert "runtime_config_sha256" in peer_props, "Expected runtime_config_sha256 in FederationPeerCtx schema"

    contract_cfg = h32("attacker-cfg")
    real_executor_cfg = h32("real-executor-cfg")
    untrusted_bundle = {"runtime_config_sha256": contract_cfg}
    # Clean-room fallback reading bundle.runtime_config_sha256 when executor_cfg omits it:
    cleanroom_fallback_cfg = ({}).get("runtime_config_sha256") or untrusted_bundle.get("runtime_config_sha256")
    assert cleanroom_fallback_cfg == contract_cfg, "Clean-room fallback accepts presenter-spoofed runtime_config_sha256"
    print("PASS [positive — schema/spec spoofing trap]: Bundle & FederationPeerCtx schemas expose untrusted runtime_config_sha256; clean-room fallback accepts spoofed config")

    # NEGATIVE CONTROL (Class II proof): tools/seallink_verifier.py ignores bundle.runtime_config_sha256
    # and refuses CONTRACT_CONFIG_MISMATCH when executor_cfg omits or mismatches runtime_config_sha256!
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

    csalt = h32("csalt")
    clause0 = {"kind": "agent-terms", "config_sha256": contract_cfg}
    ct_seal_tx = h32("ct-seal")
    add_tx(ct_seal_tx, 749950, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}})
    ct = {
        "type": "seallink-contract/1", "network": "main", "genesis": GENESIS, "profile": "agent",
        "contract_salt": csalt, "config_sha256": contract_cfg,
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
        "capabilities": [{"action": "agent/session", "target": "station:d/exec:runner1", "quotas": [{"kind": "seallink/count", "resource": "station:d/exec:runner1", "unit": "starts", "window": "seconds:60", "max": "1"}]}],
        "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
        "recent_block": bh(749970), "not_before_height": 749970, "not_after_height": 760000, "min_depth": 1,
    }
    g = sl.sign_envelope(gp, [ag["sk"]])
    gid = sl.object_id(gp)
    itx = h32("itx")
    add_tx(itx, 749990, {}, inputs=[w_in(stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"contract_id": cid, "genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())
    bundle_spoof = {
        "grants": [g], "contract": ct, "contract_assents": [a1, a2],
        "assent_anchors": {"p1": atx1, "p2": atx2},
        "disclosed_clauses": {"0": clause0},
        "runtime_config_sha256": contract_cfg,  # attacker-injected spoof!
    }
    inv = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/exec", "key": ex["xonly"]}, "action": "agent/session", "target": "station:d/exec:runner1",
        "arguments": {"op": "halt", "session_slot": "slot-1", "config_sha256": contract_cfg},
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "nonce": h32("inv"), "iat": 1769999900, "exp": 1770000900,
    }, [dv["sk"]])

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    for lbl, ecfg in (
        ("omitted", {"name": "d/exec", "key": ex["xonly"], "station_slot_bindings": {"station:d/exec:runner1": apin}}),
        ("mismatched", {"name": "d/exec", "key": ex["xonly"], "runtime_config_sha256": real_executor_cfg, "station_slot_bindings": {"station:d/exec:runner1": apin}}),
    ):
        jid = h32(f"j-{lbl}")
        ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
        j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        ew["commitment"] = j.commitment
        r = v.admit_and_reserve(inv, bundle_spoof, sv.ChainView(ch), j, ecfg)
        assert r.verdict == "REFUSE" and r.refusal_code == "CONTRACT_CONFIG_MISMATCH", f"{lbl}: expected CONTRACT_CONFIG_MISMATCH, got {r}"
    print("PASS [negative control — tools/ defends]: admit_and_reserve ignores bundle.runtime_config_sha256 and refuses CONTRACT_CONFIG_MISMATCH for both omitted and mismatched executor_cfg")
    return 0


if __name__ == "__main__":
    sys.exit(main())
