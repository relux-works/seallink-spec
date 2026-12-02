#!/usr/bin/env python3
"""PoC: bearer session opened by a named recipient (recipient.mode = "name", sets.auth key K)
keeps working after K's per-entry revocation seal is spent (fast revocation of a stolen auth key),
because SPEC-06 §5.2 per-use re-verification never re-checks the opener's AuthEntry/seal.
Signed invocations with K refuse SEAL_SPENT immediately; extend refuses; the bearer token
continues until session.exp (<= 3600 s per open/extend).
"""
import argparse
import copy
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

GEN = rm.GENESIS_MAIN
H = rm._h32
fx = rm._base_invocation_fixture()
k = fx["_keys"]
agent_name = "id/alice-acct-agent"
agent_rec = fx["chain"]["names"][agent_name]
agent_reg = {"txid": H("agent-reg"), "vout": 0}
agent_pol = {"kind": "key", "pk": k["agent_own"]["comp"]}

# named-recipient grant (mail/read allows bearer sessions)
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["recipient"] = {"mode": "name", "name": agent_name, "owner_policy": agent_pol, "registration": agent_reg}
rm._reanchor_grant(fx, gp)
g_env = fx["bundle"]["grants"][0]
gid = sl.object_id(gp)
iss_tx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
rm.normalize_chain_fixture(fx["chain"])

v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
                     enabled_modules=["core", "bearer-sessions"])
J = sv.FencedJournal(H("poc-sess-j"), chain_scope=("main", GEN))
ch = sv.ChainView(fx["chain"])
now = fx["chain"]["now"]
open_env = sl.sign_envelope({
    "type": "seallink-session-open/1", "network": "main", "genesis": GEN,
    "executor": {"name": fx["executor_cfg"]["name"], "key": fx["executor_cfg"]["key"]},
    "proof_path": [{"grant_id": gid, "issuance_txid": iss_tx}], "op": "open", "slot_binding": "tls-chan-1",
    "quotas": [], "nonce": H("poc-sess-open-nonce"), "iat": now, "exp": now + 3600,
}, [k["agent_req"]["sk"]])
r_open = v.verify_session_open(open_env, fx["bundle"], ch, J, fx["executor_cfg"])
print("session open (named recipient, sets.auth key K) ->", r_open.verdict, r_open.refusal_code)
tok = r_open.details.get("bearer_token")

use_kw = dict(grant_env=g_env, presented_manifests=fx["bundle"]["manifests"], action="mail/read",
              target="mailbox:id/alice:work", arguments={"folder": "Invoices", "message_id": "msg-1"},
              actual_message_meta={"folder": "Invoices"}, executor_cfg=fx["executor_cfg"])
r_use1 = v.verify_bearer_session(tok, "tls-chan-1", ch, J, **use_kw)
print("bearer use before revocation                  ->", r_use1.verdict, r_use1.refusal_code)

# Holder revokes stolen auth key K: spend its sets.auth entry seal (mempool is enough per SPEC-02 §6.1)
aseal = fx["bundle"]["recipient_auth_proof"]["entry"]["seal"]
chain2 = copy.deepcopy(fx["chain"])
rev_tx = H("poc-auth-seal-revoke")
chain2["txs"][aseal["txid"]]["outputs"][str(aseal["vout"])]["spent_by_txid"] = rev_tx
chain2["txs"][rev_tx] = {"in_mempool": True, "inputs": [sv.make_segwit_input(aseal["txid"], aseal["vout"])], "outputs": {}}
ch2 = sv.ChainView(chain2)

r_inv = v.verify_invocation(fx["invocation"], fx["bundle"], ch2, J, fx["executor_cfg"], actual_message_meta={"folder": "Invoices"})
print("signed invocation with K after revocation     ->", r_inv.verdict, r_inv.refusal_code)
ext_env = sl.sign_envelope({**open_env["payload"], "op": "extend", "session_id": r_open.details["session_id"],
                            "nonce": H("poc-sess-ext-nonce")}, [k["agent_req"]["sk"]])
r_ext = v.verify_session_open(ext_env, fx["bundle"], ch2, J, fx["executor_cfg"])
print("session extend with K after revocation        ->", r_ext.verdict, r_ext.refusal_code)
r_use2 = v.verify_bearer_session(tok, "tls-chan-1", ch2, J, **use_kw)
print("bearer use AFTER K revoked                    ->", r_use2.verdict, r_use2.refusal_code)

if r_open.verdict == "ADMIT" and r_use1.verdict == "ADMIT" and r_inv.refusal_code == "SEAL_SPENT" and r_use2.verdict == "ADMIT":
    print("RESULT: CONFIRMED bearer session outlives revocation of the named recipient's sets.auth key (until session.exp)")
else:
    print("RESULT: NOT CONFIRMED")
