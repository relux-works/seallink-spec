#!/usr/bin/env python3
"""GRANTS-06 PoC: whole normative grant/mail features have ZERO positive (and sometimes zero) vectors in
all 9 published suites, so the "100% of vectors, byte-identical NDJSON" Go/Rust gate says nothing about them:

  1. `revocation.mode = "window_only"` (SL-GRNT-004 #2) - never ADMITted anywhere.
  2. `agent/brief` - the only registered action with `mechanical = false` (terms_text allowed, SL-GRNT-005)
     and `require_seal = false` (the only action usable with window_only) - never the action of any
     invocation or bearer use.
  3. `mail/send` (SL-MAIL-004: external mutation, mandatory `seallink/count` reservation) - never ADMITted,
     neither as a signed invocation nor as a bearer-session use.
  4. `mail/list` signed invocation - never ADMITted; snapshot pagination / provider cut-over (SL-MAIL-005):
     the string "snapshot_id" does not occur in any vector, and the reference keeps no snapshot state, so a
     page >= 1 request with a made-up snapshot_id is ADMITted where PROFILE-mail §5.4 requires
     INVOKE_CONSTRAINT_FAILED.

The PoC also drives the reference through 1-3 to show the paths exist and work (so a vector is possible).

Normative citations
-------------------
* spec/SPEC-06-grants-and-delegation.md:46    window_only mode (root-only, <= 12 blocks, executor opt-in)
* spec/SPEC-06-grants-and-delegation.md:50    terms_text allowed only for cognitive work (e.g. agent/brief)
* registry/actions.json                       agent/brief: "require_seal": false, "mechanical": false ; mail/send: required_quotas
* profiles/PROFILE-mail-v1.md:6               "Evidence / Maturity: vectors (trace-01..., refusal-coverage-matrix.json)"
* profiles/PROFILE-mail-v1.md:86              mail/send mandatory quota reservation before SMTP submission
* profiles/PROFILE-mail-v1.md:92-95           snapshot pagination; foreign snapshot_id -> INVOKE_CONSTRAINT_FAILED
* OPEN-QUESTIONS.md:21 / CONFORMANCE.md       rc1 gate = clean-room Go+Rust pass 100% of the 9 vector suites
"""
from __future__ import annotations

import collections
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
_h32 = rm._h32
SUITES = ["wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json",
          "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json", "trace-03-delegation-pool-single-use.json",
          "trace-04-agent-guardian-intake.json", "refusal-coverage-matrix.json", "security-conformance.json"]


def walk(o, fn):
    if isinstance(o, dict):
        fn(o)
        for v in o.values():
            walk(v, fn)
    elif isinstance(o, list):
        for v in o:
            walk(v, fn)


def scan():
    st = collections.Counter()
    raw_snapshot = 0
    for name in SUITES:
        path = os.path.join(REPO, "vectors", name)
        txt = open(path, encoding="utf-8").read()
        raw_snapshot += txt.count("snapshot_id")
        doc = json.loads(txt)
        cases = doc.get("cases") if isinstance(doc, dict) and isinstance(doc.get("cases"), list) else None
        units = cases if cases is not None else [doc]
        for unit in units:
            verdict = unit.get("expected_verdict") if cases is not None else None
            if cases is not None and verdict is None and unit.get("expected_refusal"):
                verdict = "REFUSE"
            found = {"wo": False}
            inv_actions: list[str] = []

            def fn(o):
                if o.get("type") == "seallink-grant/1" and isinstance(o.get("revocation"), dict) and o["revocation"].get("mode") == "window_only":
                    found["wo"] = True
                if o.get("type") == "seallink-invocation/1" and isinstance(o.get("action"), str):
                    inv_actions.append(o["action"])
            walk(unit, fn)
            if found["wo"]:
                st[("grant window_only", verdict or "trace")] += 1
            for a in inv_actions:
                st[("signed invocation " + a, verdict or "trace")] += 1
            # per-step verdicts for step runners / traces
            for key in ("steps", "pre_restart_steps", "post_restart_steps"):
                src = unit.get("inputs", unit) if isinstance(unit, dict) else {}
                for stp in (src.get(key) or []) if isinstance(src, dict) else []:
                    if not isinstance(stp, dict):
                        continue
                    if stp.get("kind") == "bearer_session" and isinstance(stp.get("action"), str):
                        st[("bearer use " + stp["action"], stp.get("want_verdict"))] += 1
            if cases is not None and unit.get("runner") == "bearer_session" and isinstance(unit["inputs"].get("action"), str):
                st[("bearer use " + unit["inputs"]["action"], verdict)] += 1
    return st, raw_snapshot


def run(f, inv, bundle, raw=None, meta=None, **vkw):
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, **vkw)
    j = sv.FencedJournal(_h32("poc6-" + sl.object_id(inv["payload"])[:8]), chain_scope=("main", G))
    r = v.verify_invocation(inv, bundle, sv.ChainView(f["chain"]), j, f["executor_cfg"], raw_message_bytes=raw, actual_message_meta=meta)
    return (r.verdict, r.refusal_code), [e["kind"] for e in j.entries], j


def main() -> int:
    st, raw_snapshot = scan()
    def n(prefix, verdict=None):
        return sum(v for (k, vd), v in st.items() if k == prefix and (verdict is None or vd == verdict))
    rows = [
        ("grant window_only", n("grant window_only"), n("grant window_only", "ADMIT")),
        ("signed invocation agent/brief", n("signed invocation agent/brief"), n("signed invocation agent/brief", "ADMIT")),
        ("bearer use agent/brief", n("bearer use agent/brief"), n("bearer use agent/brief", "ADMIT")),
        ("signed invocation mail/send", n("signed invocation mail/send"), n("signed invocation mail/send", "ADMIT")),
        ("bearer use mail/send", n("bearer use mail/send"), n("bearer use mail/send", "ADMIT")),
        ("signed invocation mail/list", n("signed invocation mail/list"), n("signed invocation mail/list", "ADMIT")),
        ("signed invocation mail/read (control)", n("signed invocation mail/read"), n("signed invocation mail/read", "ADMIT")),
    ]
    print("occurrences across all 9 suites (total / in units or steps expecting ADMIT):")
    for lbl, tot, adm in rows:
        print(f"  {lbl:<40} total={tot:<4} ADMIT={adm}")
    print(f"  raw occurrences of 'snapshot_id' in vectors/*.json: {raw_snapshot}")

    # 1+2: window_only + agent/brief + terms_text on the reference
    f = rm._contract_fx()
    k = f["_keys"]
    tip = f["chain"]["tip_height"]
    tgt = "station:id/station-a:slot1"
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp.pop("contract_id", None)
    gp["capabilities"] = [{"action": "agent/brief", "target": tgt, "quotas": [{"kind": "seallink/count", "max": "5", "resource": tgt, "unit": "starts", "window": "term"}]}]
    gp["revocation"] = {"mode": "window_only"}
    gp["not_before_height"], gp["not_after_height"] = tip - 2, tip + 10
    gp["terms_text"] = "Summarise the attached brief.\nBe concise."
    g = sl.sign_envelope(gp, [k["alice_gr"]["sk"]])
    p = copy.deepcopy(f["invocation"]["payload"])
    p.update({"action": "agent/brief", "target": tgt, "arguments": {"task_id": "t1", "brief_sha256": _h32("brief"), "max_duration_sec": "60"},
              "proof_path": [{"grant_id": sl.object_id(gp)}]})
    inv = sl.sign_envelope(p, [k["agent_req"]["sk"]])
    wo_off = run(f, inv, {"grants": [g], "manifests": f["bundle"]["manifests"]})
    wo_on = run(f, inv, {"grants": [g], "manifests": f["bundle"]["manifests"]}, allow_window_only=True)
    print(f"reference: window_only + agent/brief + terms_text, executor opt-in off -> {wo_off[0]} ; opt-in on -> {wo_on[0]} journal={wo_on[1]}")

    # 3: mail/send signed invocation on the reference
    f2 = rm._base_invocation_fixture()
    k2 = f2["_keys"]
    mb = "mailbox:id/alice:work"
    q = {"kind": "seallink/count", "max": "3", "resource": mb, "unit": "messages", "window": "term"}
    gp2 = copy.deepcopy(f2["bundle"]["grants"][0]["payload"])
    gp2["capabilities"] = [{"action": "mail/send", "target": mb, "quotas": [q]}]
    rm._reanchor_grant(f2, gp2)
    p2 = copy.deepcopy(f2["invocation"]["payload"])
    p2.update({"action": "mail/send", "arguments": {"to": "bob@example.org", "subject": "hello", "body_sha256": _h32("body"), "size_bytes": "10"}})
    inv2 = sl.sign_envelope(p2, [k2["agent_req"]["sk"]])
    send = run(f2, inv2, f2["bundle"])
    res_lines = [e["body"]["reservations"] for e in send[2].entries if e["kind"] == "reservation"]
    print(f"reference: mail/send signed invocation -> {send[0]} journal={send[1]} reservation lines={[(l['account'], l['unit'], l['amount']) for l in (res_lines[0] if res_lines else [])]}")

    # 4: mail/list page 1 with a made-up snapshot_id
    f3 = rm._base_invocation_fixture()
    k3 = f3["_keys"]
    gp3 = copy.deepcopy(f3["bundle"]["grants"][0]["payload"])
    gp3["capabilities"] = [{"action": "mail/list", "target": mb, "where": {"folder": {"in": ["Invoices"]}}}]
    rm._reanchor_grant(f3, gp3)
    p3 = copy.deepcopy(f3["invocation"]["payload"])
    p3.update({"action": "mail/list", "arguments": {"folder": "Invoices", "page": 1, "snapshot_id": _h32("snapshot-minted-by-another-provider")}})
    inv3 = sl.sign_envelope(p3, [k3["agent_req"]["sk"]])
    lst = run(f3, inv3, f3["bundle"])
    print(f"reference: mail/list page=1 with an unknown/foreign snapshot_id -> {lst[0]}   (PROFILE-mail §5.4: INVOKE_CONSTRAINT_FAILED)")

    ok = (
        n("grant window_only", "ADMIT") == 0 and n("signed invocation agent/brief") == 0 and n("bearer use agent/brief") == 0
        and n("signed invocation mail/send", "ADMIT") == 0 and n("bearer use mail/send", "ADMIT") == 0
        and n("signed invocation mail/list", "ADMIT") == 0 and raw_snapshot == 0 and n("signed invocation mail/read", "ADMIT") > 0
        and wo_off[0] == ("REFUSE", "GRANT_SEAL_REQUIRED") and wo_on[0] == ("ADMIT", None) and send[0] == ("ADMIT", None) and lst[0] == ("ADMIT", None)
    )
    if ok:
        print("CONFIRMED: window_only, agent/brief, mail/send (positive) and mail snapshot pagination have no vector in any of the 9 suites, although the reference implements/admits them")
        return 0
    print("NOT REPRODUCED: " + repr((dict(st), raw_snapshot, wo_off[0], wo_on[0], send[0], lst[0])))
    return 1


if __name__ == "__main__":
    sys.exit(main())
