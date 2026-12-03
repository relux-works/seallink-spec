#!/usr/bin/env python3
"""GRANTS-13 PoC: a bearer session opened on a depth-2 `member_class` child grant keeps working after the
operator revokes the recipient's membership (member-entry seal spent), although SPEC-06 §5 says every
per-use check "MUST re-run live §4 backing-grant verification" and §3 makes LIVE unspent membership a
condition of the child grant.  D19-DEC-8C added a per-use fast-halt for the opener's `sets.auth` seal
only; the equally "fast-revocation" member-entry seal (SPEC-02 §6.3) has no counterpart, and the
per-use interface (RUNNERS `bearer_session` inputs) cannot even carry a MemberEntryProof.

Normative citations
-------------------
* spec/SPEC-06-grants-and-delegation.md:117   member_class = "live unspent membership ... + unspent `seal` at >= operator_min_depth"
* spec/SPEC-06-grants-and-delegation.md:183   per use: "MUST re-run live §4 backing-grant verification against the current grant_env"
* spec/SPEC-06-grants-and-delegation.md:184-187  the enumerated per-use re-checks (no recipient_rule / membership item)
* spec/SPEC-02-ledger-and-names.md:301        "Fast-revocation seals for devices, auth keys, and member entries"
* vectors/RUNNERS.md:208                      `bearer_session` optional inputs: no member_proof(s)
* tools/seallink_verifier.py:14382-14674      _validate_session_backing_grant: no recipient_rule / member proof evaluation
* tools/seallink_verifier.py:13435-13493      the Step 9 membership check that signed invocations and open/extend DO run

Scenario: published positive fixture d7-b06-member-class-valid-members-list-admit (child of id/alice's delegation,
recipient id/bob-member admitted through operator id/alice's sets.members).  Bob opens a session, the operator then
broadcasts the member-entry revocation (mempool).  Signed invocation and `extend` are refused GRANT_CHILD_WIDER;
the already-issued bearer token is still ADMITted (and debited) until exp (<= 3600 s).
"""
from __future__ import annotations

import copy
import json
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
_h32, _kp = rm._h32, rm._kp


def main() -> int:
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        case = next(c for c in json.load(fh)["cases"] if c["id"] == "d7-b06-member-class-valid-members-list-admit")
    inp = copy.deepcopy(case["inputs"])
    bob = _kp("d7-mc-bob-req")                      # deterministic fixture key of the child recipient (tools/build_draft7_suite.py)
    inv_p = inp["invocation"]["payload"]
    parent_env, child_env = inp["bundle"]["grants"]
    rule = parent_env["payload"]["delegate"]["groups"][0]["template"]["recipient_rule"]
    quota = child_env["payload"]["capabilities"][0]["quotas"][0]
    now = inp["chain"]["now"]
    print(f"parent template recipient_rule.mode = {rule['mode']} (operator {rule['operators'][0]['name']}); child recipient = {child_env['payload']['recipient']['name']}")

    def so(op, nonce, sid=None):
        p = {"executor": inv_p["executor"], "exp": now + 300, "genesis": G, "iat": now - 10, "network": "main", "nonce": _h32(nonce), "op": op,
             "proof_path": inv_p["proof_path"], "quotas": [quota], "slot_binding": "slot:poc13", "type": "seallink-session-open/1"}
        if sid:
            p["session_id"] = sid
        return sl.sign_envelope(p, [bob["sk"]])

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal(_h32("poc13-j"), chain_scope=("main", G))
    r_open = v.verify_session_open(so("open", "poc13-open"), inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"])
    tok, sid = r_open.details.get("bearer_token"), r_open.details.get("session_id")
    print(f"session open by the member                         -> {r_open.verdict} {r_open.refusal_code}")

    revoked = copy.deepcopy(inp["chain"])
    mseal, mpol = _h32("d7-mc-bob-seal-tx"), {"kind": "key", "pk": _kp("d7-mc-bob-seal")["comp"]}
    proof_seal = next(iter(inp["bundle"]["member_proofs"].values()))["entry"]["seal"]
    assert proof_seal["txid"] == mseal, "fixture drift"
    revoked["txs"][mseal]["outputs"]["0"]["spent_by_txid"] = _h32("poc13-member-revoke")
    revoked["txs"][_h32("poc13-member-revoke")] = {"in_mempool": True, "inputs": [rm.make_policy_input(mseal, 0, mpol)], "outputs": {}}

    def use(chain):
        r = v.verify_bearer_session(tok, "slot:poc13", sv.ChainView(chain), j, grant_env=child_env, parent_grant_env=parent_env,
                                    presented_manifests=inp["bundle"]["manifests"], action=inv_p["action"], target=inv_p["target"],
                                    arguments=inv_p["arguments"], executor_cfg=inp["executor_cfg"])
        return r.verdict, r.refusal_code

    u_live = use(inp["chain"])
    u_rev = use(revoked)
    r_inv = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(revoked), sv.FencedJournal(_h32("poc13-j2"), chain_scope=("main", G)), inp["executor_cfg"])
    r_ext = v.verify_session_open(so("extend", "poc13-ext", sid), inp["bundle"], sv.ChainView(revoked), j, inp["executor_cfg"])
    uses = sum(1 for e in j.entries if e["kind"] == "session-use")
    print(f"bearer use, member-entry seal unspent              -> {u_live}")
    print(f"member-entry seal spent (mempool):")
    print(f"  signed invocation by the same recipient          -> {(r_inv.verdict, r_inv.refusal_code)}")
    print(f"  session extend by the same recipient             -> {(r_ext.verdict, r_ext.refusal_code)}")
    print(f"  bearer use with the already-issued token         -> {u_rev}   (session-use entries journaled: {uses})")
    ok = (r_open.verdict == "ADMIT" and u_live == ("ADMIT", None) and u_rev == ("ADMIT", None)
          and (r_inv.verdict, r_inv.refusal_code) == ("REFUSE", "GRANT_CHILD_WIDER") and (r_ext.verdict, r_ext.refusal_code) == ("REFUSE", "GRANT_CHILD_WIDER"))
    if ok:
        print("CONFIRMED: per-use bearer verification does not re-check member_class membership; a revoked member's token stays valid until session exp")
        return 0
    print("NOT REPRODUCED: " + repr((r_open.verdict, u_live, u_rev, (r_inv.verdict, r_inv.refusal_code), (r_ext.verdict, r_ext.refusal_code))))
    return 1


if __name__ == "__main__":
    sys.exit(main())
