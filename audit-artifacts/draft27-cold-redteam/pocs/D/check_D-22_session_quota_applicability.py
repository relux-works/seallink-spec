#!/usr/bin/env python3
"""D-22 Class III check: opener-declared session ceilings are not silently ignored.

Hypothesis: session.quotas=[{seallink/count,"global","calls",term,10}] (3-tuple on no capability) passes `open`
but is never debited (SPEC-06:194 applicability rules (i)-(iii) all fail), so an untrusted SDK makes unlimited calls;
and the token reaches every quota-free action of the backing grant (no action allowlist in SessionOpen).

Check (UNMODIFIED reference; base fixture re-issued as a two-capability grant: agent/tool on a station slot bound to
the issuer via executor_cfg.station_slot_bindings + quota-free mail/read; key-mode recipient; enabled_modules =
{core, bearer-sessions}):
  1. open carrying the non-applicable global count quota -> refused SESSION_INVALID (open-time step 6(d)).
  2. open with an applicable session cap of 2 tool calls -> ADMIT; tool uses 1,2 ADMIT, 3rd QUOTA_EXCEEDED (ceiling real).
  INFO 3. the same token performs 25 quota-free mail/read uses with zero session-use writes: by design the session
     inherits the whole backing grant (SPEC-06:185 6(b) requires every capability to allow bearer sessions); the token
     never exceeds the grant (the same reads are possible with signed invocations). Least-privilege gap only.
Exit 1 = defence confirmed; exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _util as U  # noqa: E402

    sl, sv, rm, h32 = U.sl, U.sv, U.rm, U.h32
    fx = rm._base_invocation_fixture()
    now0 = fx["chain"]["now"]
    tgt = "station:id/mail-host-a:worker"
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [
        {"action": "agent/tool", "quotas": [{"kind": "seallink/count", "max": "100", "resource": tgt, "unit": "calls", "window": "term"}], "target": tgt, "where": {}},
        {"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Invoices"]}}},
    ]
    g = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": U.GENESIS_MAIN, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex()
    cfg = {**fx["executor_cfg"], "station_slot_bindings": {tgt: [{"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}]}}
    bundle = {**fx["bundle"], "grants": [g]}
    ch = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(ch, wire_context={"bundle": bundle, "executor_cfg": cfg}, upgrade_witness_w=True, strip_bare_opreturn=True)
    agent = fx["_keys"]["agent_req"]
except Exception as exc:  # pragma: no cover
    print(f"RESULT D-22: HARNESS ERROR {exc!r}")
    sys.exit(2)

R = U.Result("D-22")
v = U.verifier(enabled_modules=["core", "bearer-sessions"])


def J():
    return sv.FencedJournal.from_dict({"journal_id": h32("poc-d22-j")}, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)


def mk_open(quotas, nonce):
    return sl.sign_envelope({"executor": fx["invocation"]["payload"]["executor"], "exp": now0 + 600, "genesis": U.GENESIS_MAIN, "iat": now0 - 10,
                             "network": "main", "nonce": h32(nonce), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
                             "quotas": quotas, "slot_binding": "slot:d22", "type": "seallink-session-open/1"}, [agent["sk"]])


try:
    tool_q = {"kind": "seallink/count", "max": "2", "resource": tgt, "unit": "calls", "window": "term"}
    glob_q = {"kind": "seallink/count", "max": "10", "resource": "global", "unit": "calls", "window": "term"}
    j = J()
    r = v.verify_session_open(mk_open([tool_q, glob_q], "poc-d22-a"), bundle, sv.ChainView(ch), j, cfg, bearer_token=h32("poc-d22-tok-a"))
    R.check("1. open with non-applicable ('global' calls) session quota is refused", (r.verdict, r.refusal_code, len(j.entries)), ("REFUSE", "SESSION_INVALID", 0))
    j = J()
    tok = h32("poc-d22-tok-b")
    r = v.verify_session_open(mk_open([tool_q], "poc-d22-b"), bundle, sv.ChainView(ch), j, cfg, bearer_token=tok)
    R.check("2. open with applicable 2-call session ceiling", (r.verdict, r.refusal_code), ("ADMIT", None))
    inb = b"tool-input"
    tools = [
        (lambda rr: (rr.verdict, rr.refusal_code))(v.verify_bearer_session(
            tok, "slot:d22", sv.ChainView(ch), j, grant_env=g, presented_manifests=bundle["manifests"], action="agent/tool", target=tgt,
            arguments={"input_sha256": sl.sha256(inb).hex(), "max_output_bytes": "1024", "tool_name": "grep"}, raw_input_bytes=inb, executor_cfg=cfg))
        for _ in range(3)
    ]
    R.check("2. session ceiling enforced on tool calls", tools, [("ADMIT", None), ("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED")])
    n0 = len(j.entries)
    reads = [v.verify_bearer_session(tok, "slot:d22", sv.ChainView(ch), j, grant_env=g, presented_manifests=bundle["manifests"], action="mail/read",
                                     target="mailbox:id/alice:work", arguments={"folder": "Invoices", "message_id": f"m{i}"},
                                     actual_message_meta={"folder": "Invoices"}, executor_cfg=cfg).verdict for i in range(25)]
    info = (reads.count("ADMIT"), len(j.entries) - n0)
except Exception as exc:  # pragma: no cover
    print(f"RESULT D-22: HARNESS ERROR {exc!r}")
    sys.exit(2)

print("== D-22")
for line in R.lines:
    print(line)
print(f"  - INFO 3: same token -> {info[0]}/25 quota-free mail/read uses ADMITTED, {info[1]} session-use entries (no session ceiling"
      " can apply: any session quota must match a grant quota tuple, and the grant has none on mail/read). Design: session ="
      " whole backing grant; PROFILE-agent:110 'restricted strictly to compute/tool quotas' is not mechanised (no SessionOpen actions[]).")
print("  - Spec: SPEC-06:185 step 6(d) (session ceiling must be <= the grant cap on the matching tuple or narrow its window);"
      " published vectors d26m-s12h-sopen-quota-wrong-unit-refuse / -wrong-resource-refuse pin the refusal.")
print("  - Code: tools/seallink_verifier.py:21928-21941 + :21964-21965 (_sess_q_bounded requires a matching grant (kind,resource,unit) and a"
      " narrowing window -> SESSION_INVALID), :22970-22986 (extra_sess_qs applicability).")
if R.ok:
    print("RESULT D-22: CLASS III (defended) — NOT REPRODUCED")
    sys.exit(1)
print("RESULT D-22: CHECK FAILED (defence not confirmed; investigate)")
sys.exit(2)
