#!/usr/bin/env python3
"""GRANTS-02 PoC: `op = "extend"` signed by a DIFFERENT enrolled sets.auth key silently replaces the
session's `opener_auth_seal`, so revoking the opener's auth key no longer halts the bearer token
(D19-DEC-8C "instant mempool Fast-to-Halt" is defeated; reference contradicts SPEC-06 §5).

Normative citations
-------------------
* spec/SPEC-06-grants-and-delegation.md:180  open: persist `opener_auth_seal` (Seal from verified recipient_auth_proof.entry.seal)
* spec/SPEC-06-grants-and-delegation.md:181  extend: "... carries forward `opener_auth_seal` when present ..."
* spec/SPEC-06-grants-and-delegation.md:183  per use: any mempool/confirmed spend of `opener_auth_seal` MUST refuse SESSION_INVALID
* CHANGELOG.md:17 (D19-DEC-8)                "stored opener_auth_seal in session-state for instant mempool Fast-to-Halt revocation"
* tools/seallink_verifier.py:14227-14231     `eff_opener_seal = opener_auth_seal` (the seal of whoever signed THIS request);
                                             the stored opener seal is used only when the current request produced none

Scenario (recipient.mode = "name", id/agent-x enrols two auth keys, each with its own revocation seal)
-----------------------------------------------------------------------------------------------------
1. device-A signs `open`  -> bearer token T is handed to device-A's harness; opener_auth_seal = seal_A.
2. device-B (e.g. an orchestrator that keeps sessions alive) signs `extend` for the same session.
3. device-A is compromised; the owner broadcasts tx_revoke spending seal_A (mempool).
4. The thief keeps using token T.
   Prose (carry forward seal_A)  -> SESSION_INVALID on first use.
   Reference                      -> ADMIT (session now tracks seal_B), and device-B can keep extending.
A control run without step 2 shows the fast-halt works when nobody else extends.
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32, _kp, _spk = rm._h32, rm._kp, rm._spk_hex


def iss_digest(g):
    gp = g["payload"]
    return sl.signing_digest({"genesis": gp["genesis"], "grant_content_addr": sl.content_addr(g), "grant_id": sl.object_id(gp), "type": "seallink-issuance/1"}).hex()


def build():
    fx = rm._base_invocation_fixture()
    ag_own = _kp("poc2-ag-own")
    ag_pol = {"kind": "key", "pk": ag_own["comp"]}
    ag_reg = {"txid": _h32("poc2-ag-reg"), "vout": 0}
    k_a = fx["_keys"]["agent_req"]
    k_b = _kp("poc2-device-B")
    seal_a = {"script_policy": {"kind": "key", "pk": _kp("poc2-auth-seal-A")["comp"]}, "txid": _h32("poc2-auth-seal-A-tx"), "vout": 0}
    seal_b = {"script_policy": {"kind": "key", "pk": _kp("poc2-auth-seal-B")["comp"]}, "txid": _h32("poc2-auth-seal-B-tx"), "vout": 0}
    for s in (seal_a, seal_b):
        fx["chain"]["txs"][s["txid"]] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk(s["script_policy"])}}}
    head, proofs = rm.make_salted_auth_set("id/agent-x", [
        {"alg": "bip340", "key": k_a["xonly"], "label": "device-A", "seal": seal_a},
        {"alg": "bip340", "key": k_b["xonly"], "label": "device-B", "seal": seal_b},
    ])
    man = {"network": "main", "owner": "id/agent-x", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(head)}}, "type": "seallink-manifest/1"}
    man_h = sl.content_addr(man)
    fx["chain"]["names"]["id/agent-x"] = sv.make_name_history("id/agent-x", ag_reg, ag_pol, {"m": {"h": man_h, "s": 1}}, first_height=748000, update_height=749000)
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {"mode": "name", "name": "id/agent-x", "owner_policy": ag_pol, "registration": ag_reg}
    g = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, iss_digest(g)).hex()
    rm.normalize_chain_fixture(fx["chain"])
    pf_a = next(p for p in proofs if p["entry"]["key"] == k_a["xonly"])
    pf_b = next(p for p in proofs if p["entry"]["key"] == k_b["xonly"])
    mans = {**fx["bundle"]["manifests"], man_h: man}
    return fx, g, sl.object_id(gp), itx, mans, (k_a, pf_a, seal_a), (k_b, pf_b, seal_b)


def session_open(fx, gid, itx, op, nonce, sk, sid=None):
    now0 = fx["chain"]["now"]
    p = {
        "executor": {"key": fx["executor_cfg"]["key"], "name": fx["executor_cfg"]["name"]},
        "exp": now0 + 300, "genesis": G, "iat": now0 - 10, "network": "main", "nonce": _h32(nonce), "op": op,
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "quotas": [], "slot_binding": "slot:poc2", "type": "seallink-session-open/1",
    }
    if sid:
        p["session_id"] = sid
    return sl.sign_envelope(p, [sk])


def scenario(extend_by_b: bool):
    fx, g, gid, itx, mans, (k_a, pf_a, seal_a), (k_b, pf_b, seal_b) = build()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal(_h32("poc2-j-%d" % extend_by_b), chain_scope=("main", G))
    r = v.verify_session_open(session_open(fx, gid, itx, "open", "poc2-open", k_a["sk"]),
                              {"grants": [g], "manifests": mans, "recipient_auth_proof": pf_a}, sv.ChainView(fx["chain"]), j, fx["executor_cfg"])
    assert r.verdict == "ADMIT", (r.verdict, r.refusal_code)
    tok, sid = r.details["bearer_token"], r.details["session_id"]
    print(f"  open by device-A            -> {r.verdict}; journaled opener_auth_seal = {j.sessions_by_id[sid]['opener_auth_seal']['txid'][:12]}.. (seal_A={seal_a['txid'][:12]}.. seal_B={seal_b['txid'][:12]}..)")
    if extend_by_b:
        r = v.verify_session_open(session_open(fx, gid, itx, "extend", "poc2-extend", k_b["sk"], sid),
                                  {"grants": [g], "manifests": mans, "recipient_auth_proof": pf_b}, sv.ChainView(fx["chain"]), j, fx["executor_cfg"])
        ent = j.entries[-1]["body"]
        print(f"  extend by device-B          -> {r.verdict} {r.refusal_code}; session-state(extend).opener_auth_seal = {ent.get('opener_auth_seal', {}).get('txid', '')[:12]}..")
    ch = copy.deepcopy(fx["chain"])
    sp = _h32("poc2-A-tx-revoke")
    ch["txs"][seal_a["txid"]]["outputs"]["0"]["spent_by_txid"] = sp
    ch["txs"][sp] = {"in_mempool": True, "inputs": [rm.make_policy_input(seal_a["txid"], 0, seal_a["script_policy"])], "outputs": {}}
    r = v.verify_bearer_session(tok, "slot:poc2", sv.ChainView(ch), j, grant_env=g, presented_manifests=mans, action="mail/read",
                                target="mailbox:id/alice:work", arguments={"folder": "Invoices", "message_id": "m1"},
                                actual_message_meta={"folder": "Invoices"}, executor_cfg=fx["executor_cfg"])
    print(f"  seal_A spent (mempool); bearer use with device-A's token -> {r.verdict} {r.refusal_code}")
    if extend_by_b:
        # device-B (not revoked) can keep the stolen token alive for as long as it keeps extending
        r_e2 = v.verify_session_open(session_open(fx, gid, itx, "extend", "poc2-extend-2", k_b["sk"], sid),
                                     {"grants": [g], "manifests": mans, "recipient_auth_proof": pf_b}, sv.ChainView(ch), j, fx["executor_cfg"])
        r_u2 = v.verify_bearer_session(tok, "slot:poc2", sv.ChainView(ch), j, grant_env=g, presented_manifests=mans, action="mail/read",
                                       target="mailbox:id/alice:work", arguments={"folder": "Invoices", "message_id": "m2"},
                                       actual_message_meta={"folder": "Invoices"}, executor_cfg=fx["executor_cfg"])
        print(f"  after the revocation: another extend by device-B -> {r_e2.verdict} {r_e2.refusal_code}; device-A's token again -> {r_u2.verdict} {r_u2.refusal_code}")
    return r.verdict, r.refusal_code, j.sessions_by_id[sid]["opener_auth_seal"]["txid"] == seal_b["txid"]


def main() -> int:
    print("control: open by A, nobody extends, A's auth seal is revoked")
    ctl = scenario(False)
    print("attack path: open by A, extend by B, A's auth seal is revoked")
    atk = scenario(True)
    if ctl[:2] == ("REFUSE", "SESSION_INVALID") and atk[0] == "ADMIT" and atk[2]:
        print("CONFIRMED: extend by another enrolled auth key overwrites opener_auth_seal; the opener's token survives revocation of the opener's auth seal")
        return 0
    print(f"NOT REPRODUCED: control={ctl} attack={atk}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
