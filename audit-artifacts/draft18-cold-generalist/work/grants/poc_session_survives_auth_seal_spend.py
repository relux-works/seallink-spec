#!/usr/bin/env python3
"""PoC: a bearer session opened by a `recipient.mode = "name"` key keeps working after that key's `sets.auth`
entry seal is spent (the fast-revocation path for a compromised auth key), while signed invocations and `extend`
are correctly halted.

Normative basis:
  * SPEC-06 §1.2 / §4 Step 5.5: a named recipient is authorised by an enrolled `AuthEntry` whose `entry.seal` must be
    unspent (SEAL_SPENT); SL-ARCH-003 "Revocation via seal spend acts upon first validated observation".
  * SPEC-06 §5.2 per-use recheck list (root issuer link.grant, 0x0b, origin/ward, backing grant seal/window/anchor,
    parent row/stop coin, contract, executor_ref, where, required_quotas) contains NO recipient / AuthEntry seal check,
    and the `session-state` JournalEntry schema has no field that could carry the AuthEntry outpoint, so a restarted
    executor could not re-check it even if it wanted to.  The "Honest boundary" (§5.3) only discloses missing
    non-repudiation / retry idempotency.
Exposure: up to `exp <= decision_now + 3600` per session (extend is blocked), i.e. a compromised-and-revoked auth key
keeps spending own/row/session quotas for up to an hour.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_session_survives_auth_seal_spend.py
"""
from __future__ import annotations

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_draft10_suite as bd10  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
_h32 = rm._h32
s06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text()
per_use = s06[s06.index("2. **Per-use in-session verification"):s06.index("3. **Honest boundary:**")]
print(f"[spec] §5.2 per-use text mentions recipient/AuthEntry/sets.auth/recipient_auth_proof: "
      f"{[w for w in ('recipient', 'AuthEntry', 'sets.auth', 'recipient_auth_proof', 'entry.seal') if w in per_use]}")
js = json.loads((ROOT / "schemas/invocation.schema.json").read_text())["$defs"]["JournalEntry"]["oneOf"]
ss_fields = sorted(next(b for b in js if b["properties"]["kind"].get("const") == "session-state")["properties"]["body"]["properties"])
print(f"[schema] session-state body fields: {ss_fields}")

fx = rm._base_invocation_fixture()
keys = fx["_keys"]
agent_reg = {"txid": _h32("agent-reg"), "vout": 0}
agent_pol = {"kind": "key", "pk": keys["agent_own"]["comp"]}
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": agent_pol, "registration": agent_reg}
gp["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Invoices"]}},
                       "quotas": [{"kind": "seallink/count", "max": "50", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]}]
g_env, gid = bd10._reanchor(fx, gp)
itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
now = fx["chain"]["now"]
so_p = {"executor": gp["executor"], "exp": now + 3000, "genesis": GEN, "iat": now - 10, "network": "main",
        "nonce": _h32("poc-sa-n1"), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "quotas": gp["capabilities"][0]["quotas"], "slot_binding": "slot-sa", "type": "seallink-session-open/1"}
so = sl.sign_envelope(so_p, [keys["agent_req"]["sk"]])
tok = _h32("poc-sa-token")
v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
j = sv.FencedJournal(_h32("poc-sa-j"), chain_scope=("main", GEN))
ch = sv.ChainView(copy.deepcopy(fx["chain"]))
r_open = v.verify_session_open(so, fx["bundle"], ch, j, fx["executor_cfg"], bearer_token=tok)
print(f"\n[1] session open by named recipient (auth key enrolled, auth seal unspent): {r_open.verdict} {r_open.refusal_code}")


def use(chain_view, label):
    r = v.verify_bearer_session(tok, "slot-sa", chain_view, j, grant_env=g_env, presented_manifests=fx["bundle"]["manifests"],
                                action="mail/read", target="mailbox:id/alice:work", arguments={"folder": "Invoices", "message_id": "m-" + label},
                                actual_message_meta={"folder": "Invoices"}, executor_cfg=fx["executor_cfg"])
    print(f"    bearer use [{label}]: {r.verdict} {r.refusal_code} writes={[w['entry']['kind'] for w in r.journal_writes]}")
    return r


r_u1 = use(ch, "before-spend")
# Compromised auth key is revoked the fast way: its sets.auth entry seal is spent (mempool is enough per SPEC-02 §6.1).
aseal = fx["bundle"]["recipient_auth_proof"]["entry"]["seal"]
spent = copy.deepcopy(fx["chain"])
spent["txs"][aseal["txid"]]["outputs"][str(aseal["vout"])]["spent_by_txid"] = _h32("poc-sa-revoke")
ch2 = sv.ChainView(spent)
print(f"\n[2] auth entry seal {aseal['txid'][:12]}..:{aseal['vout']} now spent (fast revocation of the auth key)")
r_u2 = use(ch2, "after-spend-1")
r_u3 = use(ch2, "after-spend-2")
inv_p = copy.deepcopy(fx["invocation"]["payload"])
inv_p["nonce"] = _h32("poc-sa-inv-n")
inv = sl.sign_envelope(inv_p, [keys["agent_req"]["sk"]])
j_inv = sv.FencedJournal(_h32("poc-sa-j-inv"), chain_scope=("main", GEN))
r_inv = v.verify_invocation(inv, fx["bundle"], ch2, j_inv, fx["executor_cfg"], actual_message_meta={"folder": "Invoices"})
print(f"    signed invocation with the same key: {r_inv.verdict} {r_inv.refusal_code}")
ext = sl.sign_envelope({**so_p, "op": "extend", "session_id": sl.object_id(so_p), "nonce": _h32("poc-sa-n2"), "exp": now + 3400},
                       [keys["agent_req"]["sk"]])
r_ext = v.verify_session_open(ext, fx["bundle"], ch2, j, fx["executor_cfg"])
print(f"    session extend with the same key:    {r_ext.verdict} {r_ext.refusal_code}")
used = j.quotas_used.get((f"own:{gid}", ("seallink/count", "mailbox:id/alice:work", "reads", "term"), "term"))
print(f"    own-account usage after revocation: {used}")

if (r_open.verdict == "ADMIT" and r_u1.verdict == "ADMIT" and r_u2.verdict == "ADMIT" and r_u3.verdict == "ADMIT"
        and r_inv.refusal_code == "SEAL_SPENT" and r_ext.verdict == "REFUSE" and "recipient" not in per_use
        and not any("auth" in f for f in ss_fields)):
    print("\nCONFIRMED: spending a named recipient's sets.auth entry seal halts invocations/extend but NOT an already-open bearer "
          "session, which keeps debiting quota until exp (<= 3600 s); the per-use recheck list and session-state schema have no recipient check")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
