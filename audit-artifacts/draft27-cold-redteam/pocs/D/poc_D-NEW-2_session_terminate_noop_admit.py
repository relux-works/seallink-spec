#!/usr/bin/env python3
"""D-NEW-2 PoC: owner-command `session-terminate` reports success (ADMIT + terminated_session_id) when it closed nothing.

SPEC-03:204: "Upon admitting session-terminate (level >= 1), the host MUST close arguments.session_id durably in
FencedJournal (appending session-state with op = "close" strictly before appending the owner-command nonce ...)".
The spec never says what happens when arguments.session_id is unknown to the journal being consulted (typo, a session
held in another journal shard -- ADR-031 recommends sharding journal_id per tenant/account --, or an already-closed
session). The reference silently ADMITs, burns the command nonce, writes NO session-state, and echoes
details.terminated_session_id, i.e. the owner's kill switch reports success while any live session elsewhere keeps
running until exp (<= 3600 s).

Model: published vector d20-fix22-own-host-session-terminate-admit (bearer-sessions host, valid owner device proof),
driven through the UNMODIFIED reference verify_owner_command:
  * negative control: journal that holds the live session -> ADMIT and session-state(close) written before nonce;
  * exploit/defect: same command against a journal shard that does not hold that session -> ADMIT, nonce burned,
    zero session-state writes, details.terminated_session_id == requested id; the session in the other shard stays open.
Severity LOW (operator-visible false assurance; deployment-dependent; no attacker needed).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sv = U.H, U.sv
R = U.Result("D-NEW-2")
inp = H.case("d20-fix22-own-host-session-terminate-admit")["inputs"]
sid = inp["command"]["payload"]["arguments"]["session_id"]
v = U.verifier(enabled_modules=["core", "bearer-sessions"])


def J(cfg):
    return sv.FencedJournal.from_dict(copy.deepcopy(cfg), default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)


def term(j):
    n0 = len(j.entries)
    r = v.verify_owner_command(
        inp["command"], inp.get("device_proof"), inp["is_foreign_service"], sv.ChainView(inp["chain"]),
        trust_root_pin=inp.get("trust_root_pin"), owner_manifest=inp.get("owner_manifest"), journal=j,
        expected_target_executor=inp.get("expected_target_executor"),
    )
    kinds = [e["kind"] for e in j.entries[n0:] if e["kind"] != "manifest-head"]
    return r, kinds


# negative control: the shard that holds the live session
shard_a = J(inp["journal"])
R.check("control: shard holding the session has it open", shard_a.sessions_by_id.get(sid, {}).get("closed"), False)
r_a, k_a = term(shard_a)
R.check("control: terminate against that shard -> ADMIT, session-state(close) then nonce", (r_a.verdict, k_a), ("ADMIT", ["session-state", "nonce"]))
R.check("control: session closed", shard_a.sessions_by_id[sid].get("closed"), True)

# defect: same signed command verified against another shard (same host, different journal_id)
shard_a2 = J(inp["journal"])  # the real session lives here and is never touched
shard_b = J({"journal_id": U.h32("poc-dnew-sess1-shard-b")})
r_b, k_b = term(shard_b)
R.check("DEFECT: terminate against a shard without the session -> ADMIT", (r_b.verdict, r_b.refusal_code), ("ADMIT", None))
R.check("DEFECT: reported terminated_session_id echoes the requested id", r_b.details.get("terminated_session_id"), sid)
R.check("DEFECT: zero session-state writes, only the nonce (command burned)", k_b, ["nonce"])
R.check("DEFECT: the real session (other shard) is still open", shard_a2.sessions_by_id[sid].get("closed"), False)
R.note("Code: tools/seallink_verifier.py:6429-6448 (close only `if isinstance(ex_sess, dict) and not ex_sess.get('closed')`,"
       " else silently skipped) and :6431 (details.terminated_session_id set unconditionally), :6449-6462 (nonce burned).")
R.note("Fix: refuse SESSION_INVALID (zero writes, nonce not burned) when session_id is unknown, or return an explicit"
       " details.closed=false / already_closed flag; specify the behaviour in SPEC-03:204.")
R.finish("CLASS I LOW CONFIRMED")
