#!/usr/bin/env python3
"""X-09 Class III check: owner-command `session-terminate` on a Core-only host (bearer-sessions disabled).

Hypothesis: session-terminate (Core command) must append `session-state(op=close)` -- a bearer-sessions journal kind
refused by FencedJournal on Core-only hosts (ACTION_UNSUPPORTED) -- so the command could be half-applied
(nonce burned, session left open) or produce divergent refusal codes.

Check (UNMODIFIED reference; published vector d20-fix22-own-host-session-terminate-admit as fixture):
  1. module bearer-sessions (as published): ADMIT, writes [session-state(close), nonce] in that order.
  2. Core-only host with the SAME persisted journal (contains a session-state entry): journal fails closed
     JOURNAL_LOST (CL-4: optional-module entry kinds refused on replay) -> no partial effect possible.
  3. Core-only host, no sessions (the only reachable Core state): ADMIT as a no-op; only the owner-command nonce is
     written (there is nothing to close).
  4. Forced in-memory session object on a Core-only host (unreachable in production; seeds `sessions` dict):
     session-state append refused ACTION_UNSUPPORTED BEFORE the nonce -> no session-state/nonce writes, nonce NOT burned
     (retry-safe; only the idempotent post-auth manifest-head watermark, a Core kind, may already be committed).
Exit 1 = defence confirmed (no half-application); exit 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _util as U  # noqa: E402

    H, sl, sv = U.H, U.sl, U.sv
    base = H.case("d20-fix22-own-host-session-terminate-admit")
    inp = base["inputs"]
except Exception as exc:  # pragma: no cover
    print(f"RESULT X-09: HARNESS ERROR {exc!r}")
    sys.exit(2)

R = U.Result("X-09")


def run(mods, jcfg):
    v = U.verifier(enabled_modules=mods)
    j = sv.FencedJournal.from_dict(copy.deepcopy(jcfg), default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    n0 = len(j.entries)
    r = v.verify_owner_command(
        inp["command"], inp.get("device_proof"), inp["is_foreign_service"], sv.ChainView(inp["chain"]),
        trust_root_pin=inp.get("trust_root_pin"), owner_manifest=inp.get("owner_manifest"), journal=j,
        expected_target_executor=inp.get("expected_target_executor"),
    )
    # post-auth idempotent manifest-head watermark (Core kind, SL-IDEN-008) is filtered out: it is not command state
    new = [e["kind"] + ":" + e["body"].get("op", e["body"].get("scope", "")) for e in j.entries[n0:] if e["kind"] in ("session-state", "nonce")]
    burned = ("owner-command", inp["command"]["payload"]["nonce"]) in j.nonces
    return r, new, burned


try:
    sid = inp["command"]["payload"]["arguments"]["session_id"]
    r, new, burned = run(["core", "bearer-sessions"], inp["journal"])
    R.check("1. bearer-sessions host: ADMIT, close written strictly before nonce", (r.verdict, new), ("ADMIT", ["session-state:close", "nonce:owner-command"]))
    r, new, burned = run(["core"], inp["journal"])
    R.check("2. Core-only host replaying a journal that holds session-state -> fail closed", (r.verdict, r.refusal_code, new), ("REFUSE", "JOURNAL_LOST", []))
    r, new, burned = run(["core"], {"journal_id": inp["journal"]["journal_id"]})
    R.check("3. Core-only host without sessions: ADMIT no-op, only nonce written", (r.verdict, new, burned), ("ADMIT", ["nonce:owner-command"], True))
    seeded = {"journal_id": inp["journal"]["journal_id"], "sessions": {"ab" * 32: {"session_id": sid, "grant_id": "cd" * 32, "slot_binding": "s", "exp": 1795229999, "closed": False}}}
    r, new, burned = run(["core"], seeded)
    R.check("4. forced Core-only session: ACTION_UNSUPPORTED before nonce, no session-state/nonce writes, nonce not burned", (r.verdict, r.refusal_code, new, burned), ("REFUSE", "ACTION_UNSUPPORTED", [], False))
except Exception as exc:  # pragma: no cover
    print(f"RESULT X-09: HARNESS ERROR {exc!r}")
    sys.exit(2)

print("== X-09")
for line in R.lines:
    print(line)
print("  - Spec: SPEC-03:204 (L1 session-terminate: append session-state(op=close) strictly BEFORE the owner-command nonce);"
      " SPEC-06:203 §6 rule (1) CL-4 (session-state requires bearer-sessions: ACTION_UNSUPPORTED live / JOURNAL_LOST replay).")
print("  - Code: tools/seallink_verifier.py:6429-6448 (close before nonce, only for a live known session), :6449-6462 (nonce),"
      " :1577-1585 (FencedJournal enabled_modules gate), :1273-1278 (from_dict marks store unreadable on refused seed entry).")
print("  - INFO (not a vuln): spec is silent on unknown/closed session_id; reference ADMITs a no-op (details.terminated_session_id"
      " echoes the id) -> an implementation refusing SESSION_INVALID/ACTION_UNSUPPORTED would diverge in verdict only.")
if R.ok:
    print("RESULT X-09: CLASS III (defended) — NOT REPRODUCED")
    sys.exit(1)
print("RESULT X-09: CHECK FAILED (defence not confirmed; investigate)")
sys.exit(2)
