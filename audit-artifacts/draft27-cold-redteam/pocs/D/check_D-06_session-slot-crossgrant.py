#!/usr/bin/env python3
"""D-06 quick check (Class III): agent/session `session_slot` is not bound to the starting grant.

Setup: one 3-party contract (client-1 = id/alice, worker-1 = R1, worker-2 = R2, same config_sha256),
two grants from id/alice on the SAME station target `station:id/station-a:slot1`
(G1 -> R1, G2 -> R2), each with its own revocable seal + 0x01 issuance, one shared host journal.

Observed (informational): R1 `start s` and then R2 `halt|checkpoint|start s` are all ADMITTED by the
unmodified reference — it keeps no session registry (the start reservation carries no op/slot owner).
This is the spec's target-scoped authority model (PROFILE-agent-v1.md:49, :75; SPEC-01 §6.2), not a
verifier defect: R2's grant itself authorises agent/session on that target for any session_slot.

Defences confirmed:
  (1) issuer-side partition: G2 with where.session_slot eq "r2-own" -> R2 `halt s` refused
      INVOKE_CONSTRAINT_FAILED, `halt r2-own` admitted;
  (2) isolation unit is the station target binding: an issuer not listed in
      station_slot_bindings[target] is refused GRANT_TARGET_UNAUTHORIZED.

Exit 1 = defence confirmed (Class III), 0 = defence NOT confirmed (review), 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
TGT = "station:id/station-a:slot1"
CFG = U.h32("d06-cfg-agreed")


def build(g2_where: dict | None = None) -> dict:
    f = U.base_inv_fx()
    k = f["_keys"]
    r2 = U.kp("d06-agent-req-2")
    f["executor_cfg"]["name"] = "id/station-a"
    f["executor_cfg"].pop("pin", None)
    f["executor_cfg"]["station_slot_bindings"] = {
        TGT: [{"name": "id/alice", "owner_policy": f["_alice_owner_pol"], "registration": f["_alice_reg"]}]
    }
    f["executor_cfg"]["runtime_config_sha256"] = CFG
    sess_cap = {"action": "agent/session", "target": TGT,
                "quotas": [{"kind": "seallink/count", "max": "5", "resource": TGT, "unit": "starts", "window": "term"}]}
    c0 = {"machine_terms": {"capabilities": [sess_cap]}, "text": "Isolated session terms"}
    c_salt = U.h32("d06-c0-salt")
    ca, cb = U.kp("d06-cseal-a"), U.kp("d06-cseal-b")
    cseal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(ca["comp"], cb["comp"])}
    c_obj = {
        "clause_commitments": [sl.clause_commit(c_salt, c0)],
        "config_sha256": CFG,
        "contract_salt": U.h32("d06-cs-root"),
        "genesis": U.GENESIS_MAIN,
        "machine_clause_indices": [0],
        "network": "main",
        "parties": [
            {"party_id": "client-1", "role": "client", "signing_policy": {"m": 1, "pks": [k["alice_gr"]["xonly"]]}},
            {"party_id": "worker-1", "role": "worker", "signing_policy": {"m": 1, "pks": [k["agent_req"]["xonly"]]}},
            {"party_id": "worker-2", "role": "worker", "signing_policy": {"m": 1, "pks": [r2["xonly"]]}},
        ],
        "profile": "org.seallink/agent-session-v1",
        "seal": {"script_policy": cseal_pol, "txid": U.h32("d06-cseal-tx"), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 770000, "not_before_height": 749000},
    }
    cid = sl.object_id(c_obj)
    assents, anchors = [], {}
    for pid, role, sk in (("client-1", "client", k["alice_gr"]["sk"]), ("worker-1", "worker", k["agent_req"]["sk"]),
                          ("worker-2", "worker", r2["sk"])):
        a = sl.sign_envelope({"expires_at": 1795400000, "genesis": U.GENESIS_MAIN, "issued_at": 1795219000, "network": "main",
                              "nonce": U.h32("d06-ca-" + pid), "party_id": pid, "party_role": role, "target_id": cid,
                              "target_type": "seallink-contract/1", "type": "seallink-assent/1"}, [sk])
        atx = U.h32("d06-ca-0x07-tx-" + pid)
        f["chain"]["txs"][atx] = {"block_time": 1795219485, "confirmed_height": 749500,
                                  "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(a)).hex(), "outputs": {}}
        assents.append(a)
        anchors[pid] = {"txid": atx}
    f["chain"]["txs"][U.h32("d06-cseal-tx")] = {"block_time": 1795218980, "confirmed_height": 749000,
                                                "outputs": {"0": {"script_pubkey_hex": U.spk_hex(cseal_pol)}}}
    gp1 = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp1["executor"] = {"key": k["host_rcpt"]["xonly"], "name": "id/station-a"}
    gp1["contract_id"] = cid
    gp1["capabilities"] = [sess_cap]
    U.reanchor_grant(f, gp1)
    g1_env = f["bundle"]["grants"][0]
    g1_id = sl.object_id(gp1)
    seal2 = U.kp("d06-seal2")
    seal2_pol = {"kind": "key", "pk": seal2["comp"]}
    seal2_tx, iss2_tx = U.h32("d06-seal2-tx"), U.h32("d06-iss2-tx")
    gp2 = copy.deepcopy(gp1)
    gp2["recipient"] = {"key": r2["xonly"], "mode": "key"}
    gp2["revocation"] = {"construction": "W", "kind": "revocable", "mode": "seal",
                         "seal": {"script_policy": seal2_pol, "txid": seal2_tx, "vout": 0}}
    cap2 = copy.deepcopy(sess_cap)
    if g2_where is not None:
        cap2["where"] = g2_where
    gp2["capabilities"] = [cap2]
    g2_env = sl.sign_envelope(gp2, [k["alice_gr"]["sk"]])
    g2_id = sl.object_id(gp2)
    prep2 = {"contract_id": cid, "genesis": U.GENESIS_MAIN, "grant_content_addr": sl.content_addr(g2_env),
             "grant_id": g2_id, "type": "seallink-issuance/1"}
    f["chain"]["txs"][seal2_tx] = {"confirmed_height": 749995, "inputs": [sv.make_segwit_input(U.h32("d06-fund2-tx"), 0)],
                                   "outputs": {"0": {"script_pubkey_hex": U.spk_hex(seal2_pol)},
                                               "1": {"script_pubkey_hex": U.spk_hex(f["_alice_owner_pol"])}}}
    f["chain"]["txs"][iss2_tx] = {"confirmed_height": 749998,
                                  "inputs": [sv.make_segwit_input(seal2_tx, 1, witness_extra=[k["alice_own"]["comp"]])],
                                  "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep2).hex(), 0x00).hex(),
                                  "outputs": {}}
    f["bundle"].update(copy.deepcopy({"contract": c_obj, "contract_assents": assents, "assent_anchors": anchors,
                                      "disclosed_clauses": {"0": {"salt_hex": c_salt, "clause": c0}}}))
    f.pop("actual_message_meta", None)
    inp = U.normalize_inputs(f)
    base_inv = inp["invocation"]["payload"]

    def inv(signer: bytes, gid: str, itx: str, op: str, slot: str, n: str) -> dict:
        p = copy.deepcopy(base_inv)
        p["action"] = "agent/session"
        p["executor"] = gp1["executor"]
        p["target"] = TGT
        p["arguments"] = {"config_sha256": CFG, "op": op, "session_slot": slot}
        p["nonce"] = U.h32("d06-n-" + n)
        p["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
        return sl.sign_envelope(p, [signer])

    b1 = copy.deepcopy(inp["bundle"])
    b1["grants"] = [g1_env]
    b2 = copy.deepcopy(inp["bundle"])
    b2["grants"] = [g2_env]
    return {"inp": inp, "b1": b1, "b2": b2,
            "inv_r1": lambda op, slot, n: inv(k["agent_req"]["sk"], g1_id, U.h32("alice-iss-tx"), op, slot, "r1-" + n),
            "inv_r2": lambda op, slot, n: inv(r2["sk"], g2_id, iss2_tx, op, slot, "r2-" + n)}


def run(S: dict, v, j, env: dict, bundle: dict, ecfg: dict | None = None):
    r = v.verify_invocation(env, bundle, sv.ChainView(S["inp"]["chain"]), j, ecfg or S["inp"]["executor_cfg"])
    return r.verdict, r.refusal_code


def main() -> int:
    lines, ok = [], True

    def chk(label, got, want, info=False):
        nonlocal ok
        good = got == want
        if not info:
            ok &= good
        lines.append(f"  [{'PASS' if good else 'FAIL'}]{' (info)' if info else ''} {label}: got={got} want={want}")

    S = build()
    v = U.verifier()
    j = U.journal(v, S["inp"]["journal"])
    chk("R1 start session_slot=s (G1)", run(S, v, j, S["inv_r1"]("start", "s", "1"), S["b1"]), ("ADMIT", None))
    res = [e["body"] for e in j.entries if e["kind"] == "reservation"]
    chk("journal after R1 start carries no session owner (no op/slot binding in reservation)",
        bool(res) and all("op" not in b and "session_slot" not in str(b) for b in res), True, info=True)
    chk("R2 halt s (co-grantee, unconstrained session_slot)", run(S, v, j, S["inv_r2"]("halt", "s", "1"), S["b2"]), ("ADMIT", None), info=True)
    chk("R2 checkpoint s", run(S, v, j, S["inv_r2"]("checkpoint", "s", "2"), S["b2"]), ("ADMIT", None), info=True)
    chk("R2 start s (slot already running under R1)", run(S, v, j, S["inv_r2"]("start", "s", "3"), S["b2"]), ("ADMIT", None), info=True)

    P = build(g2_where={"session_slot": {"eq": "r2-own"}})
    vp = U.verifier()
    jp = U.journal(vp, P["inp"]["journal"])
    chk("[defence 1] R1 start s", run(P, vp, jp, P["inv_r1"]("start", "s", "1"), P["b1"]), ("ADMIT", None))
    chk("[defence 1] G2 where.session_slot eq r2-own: R2 halt s refused",
        run(P, vp, jp, P["inv_r2"]("halt", "s", "1"), P["b2"]), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk("[defence 1] R2 halt r2-own admitted", run(P, vp, jp, P["inv_r2"]("halt", "r2-own", "2"), P["b2"]), ("ADMIT", None))

    T = build()
    vt = U.verifier()
    jt = U.journal(vt, T["inp"]["journal"])
    ecfg = copy.deepcopy(T["inp"]["executor_cfg"])
    ecfg["station_slot_bindings"] = {TGT: [{"name": "id/mail-host-a", "owner_policy": {"kind": "key", "pk": U.kp("host-owner")["comp"]},
                                            "registration": {"txid": U.h32("host-reg"), "vout": 0}}]}
    chk("[defence 2] issuer not in station_slot_bindings[target] -> GRANT_TARGET_UNAUTHORIZED",
        run(T, vt, jt, T["inv_r2"]("halt", "s", "9"), T["b2"], ecfg), ("REFUSE", "GRANT_TARGET_UNAUTHORIZED"))

    print("== D-06")
    for ln in lines:
        print(ln)
    print("  - spec: PROFILE-agent-v1.md:49 (target authority per station target / station_slot_bindings[target]),"
          " :75 (session_slot eq/in/prefix/hash_eq), :104 (config hash per op); no session-ownership rule anywhere")
    print("  - code: tools/seallink_verifier.py:19152-19165 (station target authority), :20149-20152 (where on arguments),"
          " :20573-20582 (single per-host runtime_config_sha256)")
    if ok:
        print("RESULT D-06: CLASS III (defended) — NOT REPRODUCED")
        return 1
    print("RESULT D-06: DEFENCE NOT CONFIRMED — REVIEW")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
