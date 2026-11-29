#!/usr/bin/env python3
"""PoC — verify_bearer_session ignores the SPEC-02 §4 rule-5 unified decision clock (rebracket_tip.now).

SPEC-02 §4 item 5 ("Pre-effect recheck"): immediately before executing an effect the executor advances to ONE
unified decision clock `now_recheck >= now_initial` applied to expiry and ALL active `not_after_unix` cutoffs.
admit_and_reserve does this (seallink_verifier.py:9097-9103, `decision_now = rebracket_tip.now`), so the shipped
vector d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse refuses GRANT_WINDOW_CLOSED.
verify_bearer_session (:10900, :10617/:10660 via _validate_session_backing_grant, :11052, :11072) evaluates
session.exp, grant/contract not_after_unix, buckets and watermarks ONLY at the opening `chain.now`, so the same
closing-bracket clock that kills a signed invocation still lets an unsigned bearer request execute.

usage: python3 -I poc_bearer_session_decision_clock.py <seallink-spec checkout>
"""
from __future__ import annotations

import copy
import json
import sys

ROOT = sys.argv[1]
sys.path.insert(0, ROOT + "/tools")
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(ROOT + "/vectors/security-conformance.json", encoding="utf-8"))["cases"]}

# --- Control: signed invocation path honours the re-bracket clock -------------------------------------
ctl = cases["d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse"]
print("[control] admit_and_reserve vector", ctl["id"], "->", bss.execute_security_case(copy.deepcopy(ctl)))

# --- Bearer path ---------------------------------------------------------------------------------------
case = cases["d16-bnd-session-grant-not-after-unix-exact-eq-refuse"]
inp = copy.deepcopy(case["inputs"])
v = sv.Tier1Verifier(pinned_network="main", enabled_modules={"core", "bearer-sessions"})
j = sv.FencedJournal.from_dict(copy.deepcopy(inp["journal"]))
op, use = inp["steps"][0], inp["steps"][1]
r0 = v.verify_session_open(op["session_open"], op["bundle"], sv.ChainView(op["chain"]), j, inp["executor_cfg"],
                           bearer_token=op.get("bearer_token"))
tok = r0.details.get("bearer_token")
nau = use["grant_env"]["payload"]["not_after_unix"]
print(f"[bearer] session_open: {r0.verdict} {r0.refusal_code}; grant.not_after_unix = {nau}")


def bearer(chain_raw: dict) -> tuple:
    jj = copy.deepcopy(j)
    r = v.verify_bearer_session(tok, use["slot_binding"], sv.ChainView(chain_raw), jj,
                                grant_env=use.get("grant_env"), parent_grant_env=use.get("parent_grant_env"),
                                contract_env=use.get("contract_env"), framework_contract_env=use.get("framework_contract_env"),
                                origin_bundle=use.get("origin_bundle"), presented_manifests=use.get("manifests", inp.get("manifests")),
                                action=use.get("action"), target=use.get("target"), arguments=use.get("arguments"),
                                actual_message_meta=use.get("actual_message_meta"),
                                executor_cfg=use.get("executor_cfg", inp.get("executor_cfg")))
    return r.verdict, r.refusal_code, len(jj.entries) - len(j.entries)


ch = copy.deepcopy(use["chain"])
late: list = []
print(f"[bearer] use, chain.now = not_after_unix - 1 ({ch['now']}), no rebracket          : {bearer(ch)}")
for delta in (0, 1, 600):
    ch_rb = copy.deepcopy(ch)
    ch_rb["rebracket_tip"] = {"clock_watermark": ch["clock_watermark"], "first_sight": ch["tip_first_sight"],
                              "hash": ch["tip_hash"], "header_time": ch["tip_header_time"], "height": ch["tip_height"],
                              "now": nau + delta}
    obs = v.check_chain_observation(sv.ChainView(ch_rb), risk_class=1)
    res = bearer(ch_rb)
    late.append(res[0])
    print(f"[bearer] same use, rebracket_tip.now = not_after_unix + {delta:<4} (bracket check: {obs}) : {res}")
ctl_res = bss.execute_security_case(copy.deepcopy(ctl))
ok = ctl_res == ("REFUSE", "GRANT_WINDOW_CLOSED") and all(x == "ADMIT" for x in late)
print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT REPRODUCED'} — bearer use executes at decision clock >= not_after_unix "
      f"({late}); signed invocation under the same rule refuses {ctl_res}")
