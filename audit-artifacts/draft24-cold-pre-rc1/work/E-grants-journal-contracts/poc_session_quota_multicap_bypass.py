"""E-02: R23-3 F-31(b) multi-capability `session.quotas` bypass still reproduces at draft.24 (claimed fixed by D24-FIX-12).

SPEC-06:195 (draft.24) now requires the bearer use to debit `session` "whenever mirrored in `session.quotas` AND any
additional applicable `session.quotas` entry matching `target` (or non-target-scoped cost/token/byte/duration resource)
even when the matched capability itself declares no quotas (D24-FIX-12 / F-31)".

Fixture = the published d24-fix12-f31-session-quotas-cap-enforced-refuse builder (tools/build_draft24_suite.py:1440-1547,
rm._base_invocation_fixture) with ONE change: the grant carries two mail/read capabilities on the same target,
cap[0] (where folder eq "Vault", quota count/reads on the TARGET resource, max 5) and cap[1] (where folder eq
"Invoices", quota-free). The session opens with session.quotas = [count/reads on the target, max 1]
(mirrors cap[0]). Three bearer uses read folder "Invoices" (they match only cap[1]).

  text  : use-1 ADMIT (session debit 1/1), use-2 and use-3 REFUSE QUOTA_EXCEEDED
  ref   : three ADMITs with zero `session-use` journal entries (the reference skips any session quota whose
          (kind, resource, unit) also appears on ANOTHER capability, tools/seallink_verifier.py:19589-19615)
Controls: (1) the published single-capability F-31 vector still passes (non-discriminating for multi-cap);
          (2) the same copy with cap[1] removed refuses the 2nd use QUOTA_EXCEEDED.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, make_case, quote, ref_modules, run, run_case, security_cases  # noqa: E402

TARGET = "mailbox:id/alice:work"


def build(two_caps: bool, uses: list[tuple[str, str | None]]) -> dict:
    _, rm, sl, _ = ref_modules()
    h32 = rm._h32
    fx = rm._base_invocation_fixture()
    now = fx["chain"]["now"]
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    base_cap = copy.deepcopy(gp["capabilities"][0])
    cap0 = {**copy.deepcopy(base_cap), "quotas": [{"kind": "seallink/count", "max": "5", "resource": TARGET, "unit": "reads", "window": "term"}],
            "where": {"folder": {"eq": "Vault"}}}
    cap1 = {k: v for k, v in copy.deepcopy(base_cap).items() if k != "quotas"}
    cap1["where"] = {"folder": {"eq": "Invoices"}}
    gp["capabilities"] = [cap0, cap1] if two_caps else [{**cap0, "where": {"folder": {"in": ["Invoices", "Vault"]}}}]
    rm._reanchor_grant(fx, gp)
    g_env = fx["bundle"]["grants"][0]
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    so = sl.sign_envelope(
        {
            "executor": fx["invocation"]["payload"]["executor"], "exp": now + 1200, "genesis": rm.GENESIS_MAIN,
            "iat": now, "network": "main", "nonce": h32(f"e02-open-{two_caps}"), "op": "open",
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "quotas": [{"kind": "seallink/count", "max": "1", "resource": TARGET, "unit": "reads", "window": "term"}],
            "slot_binding": "slot-e02", "type": "seallink-session-open/1",
        },
        [fx["_keys"]["agent_req"]["sk"]],
    )
    steps = [{"bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "expect_bearer_token": True, "kind": "session_open",
              "label": "open", "session_open": so, "want_verdict": "ADMIT"}]
    for i, (wv, wr) in enumerate(uses):
        st = {"action": "mail/read", "actual_message_meta": {"folder": "Invoices"},
              "arguments": {"folder": "Invoices", "message_id": f"m{i}"}, "chain": copy.deepcopy(fx["chain"]),
              "grant_env": g_env, "kind": "bearer_session", "label": f"use-{i + 1}", "slot_binding": "slot-e02",
              "target": TARGET, "token": "__FROM_OPEN__", "want_verdict": wv}
        if wr:
            st["want_refusal"] = wr
        steps.append(st)
    return make_case(f"e02-multicap-{two_caps}", "session_lifecycle",
                     {"executor_cfg": fx["executor_cfg"], "journal": {"journal_id": sl.sha256(f"e02-j-{two_caps}-{len(uses)}".encode()).hex()},
                      "steps": steps}, module="bearer-sessions")


def main() -> None:
    print("Normative text (draft.24):")
    t = quote("spec/SPEC-06-grants-and-delegation.md",
              "**AND any additional applicable `session.quotas` entry matching `target` (or non-target-scoped cost/token/byte/duration resource) even when the matched capability itself declares no quotas (`D24-FIX-12` / `F-31`)**")
    quote("CHANGELOG.md", "committed `session-state(op=\"close\")` atomically & enforced `session.quotas` (`F-31`, `M-10`, `L-15`)")

    pub = security_cases()["d24-fix12-f31-session-quotas-cap-enforced-refuse"]
    caps_pub = pub["inputs"]["steps"][0]["bundle"]["grants"][0]["payload"]["capabilities"]
    v_pub = run_case(pub)
    print(f"\n(1) published F-31 vector: {len(caps_pub)} capability(ies), session quota mirrors it -> reference {v_pub}")

    text_wants = [("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED"), ("REFUSE", "QUOTA_EXCEEDED")]
    exploit = build(True, text_wants)
    v_exp = run_case(exploit)
    print(f"(2) two-capability copy, steps wanting the SPEC-06:195 outcome {text_wants}: reference -> {v_exp}")
    ref_wants = [("ADMIT", None), ("ADMIT", None), ("ADMIT", None)]
    v_exp_ref = run_case(build(True, ref_wants))
    print(f"    same copy, steps wanting 3x ADMIT: reference -> {v_exp_ref}")

    # direct look at the journal: zero session-use entries across 3 bearer uses (call the reference directly)
    bss, rm, sl, sv = ref_modules()
    case = build(True, ref_wants)
    inp = case["inputs"]
    ver = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, enforce_schemas=True,
                           require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", rm.GENESIS_MAIN))
    st0 = inp["steps"][0]
    r_open = ver.verify_session_open(st0["session_open"], st0["bundle"], sv.ChainView(st0["chain"]), j, inp["executor_cfg"])
    tok = r_open.details.get("bearer_token")
    pos_after_open = j.pos
    res = []
    for st in inp["steps"][1:]:
        r = ver.verify_bearer_session(tok, st["slot_binding"], sv.ChainView(st["chain"]), j, grant_env=st["grant_env"],
                                      action=st["action"], target=st["target"], arguments=st["arguments"],
                                      actual_message_meta=st["actual_message_meta"], executor_cfg=inp["executor_cfg"])
        res.append((r.verdict, r.refusal_code, len(r.journal_writes)))
    su = [e for e in j.entries if e["kind"] == "session-use"]
    print(f"    direct reference run: open={r_open.verdict}, uses={res}, journal pos {pos_after_open}->{j.pos}, session-use entries={len(su)}")

    ctl = build(False, text_wants)
    v_ctl = run_case(ctl)
    print(f"(3) control, single capability (cap[0] widened to folder in [Invoices, Vault]): steps wanting the text outcome -> reference {v_ctl}")

    # optional diagnostic: the published F-31 vector against the draft.23 reference (prior audit clone, read-only, -B)
    d23 = "/home/agent/seallink-spec-d23-cold-cc2b6a85"
    if os.path.isfile(os.path.join(d23, "tools", "seallink_verifier.py")):
        import subprocess, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(pub, fh)
            tmp = fh.name
        code = ("import sys,json,os; os.chdir(%r); sys.path.insert(0,'tools'); import build_security_suite as b; "
                "print(b.execute_security_case(json.load(open(%r))))") % (d23, tmp)
        pr = subprocess.run([sys.executable, "-P", "-s", "-B", "-c", code], capture_output=True, text=True, timeout=1800)
        os.unlink(tmp)
        print(f"    diagnostic: published F-31 vector on the draft.23 reference ({d23}, pre-fix) -> {pr.stdout.strip()[-80:]}")

    ok = (t and v_pub == ("ADMIT", None) and v_exp[0] == "REFUSE" and "use-2" in str(v_exp[1])
          and v_exp_ref == ("ADMIT", None) and res == [("ADMIT", None, 0)] * 3 and not su and v_ctl == ("ADMIT", None))
    finish(ok, "multi-capability session.quotas bypass persists: session quota (resource == target, max 1) is never debited when the "
               "bearer use matches the quota-free capability; 3 ADMITs, 0 session-use entries; SPEC-06:195 requires the debit; "
               "the published F-31 vector is single-capability and cannot detect it" if ok else "bypass not reproduced")


run(main)
