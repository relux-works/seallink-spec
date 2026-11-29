#!/usr/bin/env python3
"""
SESS-03 (MEDIUM) - Phase-1 screening does not enforce the "Data & Tool Boundary".

Spec (SPEC-07 §3 table, Phase 1, SL-SERV-004): "Zero PII and zero external mutation tools inside
the screening context. Explicit per-peer quotas required (`FEDERATION_POLICY_DENIED` if missing)."
The phase is "Autonomous within bounded screening quotas" (no human gate); PII requires Phase 2
with a single-use L2 `approve-pii-disclosure` owner command.
`registry/actions.json` carries the machine-readable properties: `mail/send`
`external_mutation = true`; `mail/read` / `mail/list` `discloses_data = true`.

Code (tools/seallink_verifier.py, verify_federation_disclosure, `phase == "screening"`):
    scr_ok = (rcpt_ok
              and any(bool(c.get("quotas")) for c in gp.get("capabilities", []))
              and peer_id in set(policy.get("trusted_peers", [])))
No capability/action property is inspected, and ONE quota-bearing capability is enough
(`any`, not `all`).

Shown here:
  1. screening grant whose only capability is `mail/send` (external mutation)      -> ADMIT
  2. screening grant mixing a bounded and an UNBOUNDED capability                   -> ADMIT
  3. the very grant that Phase 2 refuses without an L2 approval (named recipient,
     `mail/read` on the holder's mailbox) is admitted when the request is simply
     labelled `phase = "screening"` - no approval command, no device proof, no route check.

Exit 0 iff the vulnerability reproduces.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32
TARGET = "mailbox:id/alice:work"


def quota(unit: str) -> list[dict]:
    return [{"kind": "seallink/count", "max": "5", "resource": TARGET, "unit": unit, "window": "term"}]


def fixture(mutate) -> dict:
    fx = brm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    mutate(gp)
    brm._reanchor_grant(fx, gp)
    return fx


def fed(fx: dict, ctx_over: dict) -> tuple[str, str | None, int]:
    v = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])
    j = sv.FencedJournal.from_dict({"journal_id": H("poc-sess-03-journal")})
    ctx = {"peer_id": "id/peer-b", "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"], **ctx_over}
    r = v.verify_federation_disclosure(
        {"trusted_peers": ["id/peer-b"]}, ctx, fx["bundle"]["grants"][0], chain=sv.ChainView(copy.deepcopy(fx["chain"])), journal=j
    )
    return r.verdict, r.refusal_code, len(j.entries)


def main() -> int:
    props = {a["action"]: a for a in json.loads((ROOT / "registry" / "actions.json").read_text(encoding="utf-8"))["actions"]}
    print(f"registry: mail/send external_mutation={props['mail/send']['external_mutation']}, "
          f"mail/read discloses_data={props['mail/read']['discloses_data']}, "
          f"agent/brief external_mutation={props['agent/brief']['external_mutation']}/discloses_data={props['agent/brief']['discloses_data']}")

    # ---- controls ----------------------------------------------------------------------------
    def m_brief_bounded(gp):
        # agent/brief: external_mutation = false, discloses_data = false, quota-bounded
        st = "station:id/mail-host-a:slot1"
        gp["capabilities"] = [{"action": "agent/brief", "target": st, "quotas": [{"kind": "seallink/count", "max": "5", "resource": st, "unit": "starts", "window": "term"}]}]
    pos = fed(fixture(m_brief_bounded), {"phase": "screening"})
    print(f"[positive control] bounded non-mutating screening grant (agent/brief): {pos[:2]}")

    def m_unbounded(gp):
        gp["capabilities"] = [{"action": "mail/list", "target": TARGET}]
    neg = fed(fixture(m_unbounded), {"phase": "screening"})
    print(f"[negative control] grant with no quotas at all                   : {neg[:2]}")

    # ---- attack 1: external-mutation tool inside the screening context ---------------------------
    def m_send(gp):
        gp["capabilities"] = [{"action": "mail/send", "target": TARGET, "quotas": quota("messages")}]
    a1 = fed(fixture(m_send), {"phase": "screening"})
    print(f"[ATTACK 1] screening grant = mail/send (external_mutation=true)  : {a1[:2]}   journal writes={a1[2]}")
    print("           spec-expected: REFUSE FEDERATION_POLICY_DENIED ('zero external mutation tools inside the screening context')")

    # ---- attack 2: one bounded + one unbounded capability ----------------------------------------
    def m_mixed(gp):
        gp["capabilities"] = [
            {"action": "mail/read", "target": TARGET, "quotas": quota("reads")},
            {"action": "mail/list", "target": TARGET},  # unbounded
        ]
    a2 = fed(fixture(m_mixed), {"phase": "screening"})
    print(f"[ATTACK 2] bounded mail/read + UNBOUNDED mail/list               : {a2[:2]}")
    print("           spec-expected: REFUSE FEDERATION_POLICY_DENIED ('Explicit per-peer quotas required')")

    # ---- attack 3: PII grant admitted under phase='screening' without the L2 human gate -----------
    def m_pii(gp):
        gp["recipient"] = {
            "mode": "name",
            "name": "id/peer-b",
            "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-03-peer-b-owner")["comp"]},
            "registration": {"txid": H("poc-sess-03-peer-b-reg"), "vout": 0},
        }
        gp["capabilities"] = [{"action": "mail/read", "target": TARGET, "quotas": quota("reads")}]
    fx_pii = fixture(m_pii)
    p2 = fed(fx_pii, {"phase": "pii_disclosure", "fields_sha256": H("poc-sess-03-fields"), "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}]})
    print(f"[negative control] Phase 2 on that grant WITHOUT L2 approval     : {p2[:2]}")
    a3 = fed(fx_pii, {"phase": "screening"})
    print(f"[ATTACK 3] same grant, request labelled phase='screening'        : {a3[:2]}")
    print("           spec-expected: REFUSE ('Zero PII ... inside the screening context'; PII needs Phase 2 + L2 approval)")

    if not (pos[:2] == ("ADMIT", None) and neg[:2] == ("REFUSE", "FEDERATION_POLICY_DENIED") and p2[:2] == ("REFUSE", "FEDERATION_POLICY_DENIED")):
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    if a1[:2] == ("ADMIT", None) and a2[:2] == ("ADMIT", None):
        extra = " and a data-disclosing named-recipient grant without L2 approval" if a3[:2] == ("ADMIT", None) else ""
        print(f"RESULT: VULNERABLE - Phase-1 screening admitted an external-mutation tool and an unbounded capability{extra}")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
