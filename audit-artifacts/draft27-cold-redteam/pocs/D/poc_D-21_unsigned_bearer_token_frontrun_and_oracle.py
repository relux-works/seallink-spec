#!/usr/bin/env python3
"""D-21 PoC: the caller-supplied `bearer_token` is not covered by the SessionOpen signature.

Attacker model (stated trust assumption): a party that obtains a recipient-signed `seallink-session-open/1`
(`open` or `extend`) BEFORE the executor processes it and can submit first (or drop the original) -- e.g. a
request relay / harness proxy / approval service, or a reader of pre-submission logs where signed messages are
treated as non-secret. The attacker holds NO recipient key. A second sub-claim covers any authenticated grantee.

Driven through the UNMODIFIED reference (published fixture d7-obj-session-open-full-lifecycle-admit, key-mode
recipient; enabled_modules = {core, bearer-sessions}):
  A. extend hijack: victim session with token T_V; victim's signed `extend` is front-run with attacker token T_X
     -> ADMIT, T_V permanently retired (victim locked out), T_X works; victim's own submission -> INVOKE_REPLAY.
  B. open front-run: victim's signed `open` submitted first by the relay with T_X -> attacker owns the session.
  C. token-in-use oracle: an authenticated grantee probing candidate tokens via `open` learns "seen before"
     (SESSION_INVALID, ZERO journal writes, nonce NOT consumed -> unlimited re-probing with one signed open)
     vs "never seen" (ADMIT). `_seen_session_tokens` is journal-global (all grants / tenants).
Negative controls: relaying the victim's `extend` WITHOUT a caller token (no rotation) gives the relay nothing;
victim-first submission of `open` leaves the relay with INVOKE_REPLAY.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = U.Result("D-21")
case = H.case("d7-obj-session-open-full-lifecycle-admit")
inp = case["inputs"]
open_st, use_st, ext_st = inp["steps"][1], inp["steps"][2], inp["steps"][3]
assert (open_st["label"], use_st["label"], ext_st["label"]) == ("open", "use-open", "extend")
agent = rm._kp("agent-req")  # recipient key of this fixture (used ONLY to sign the victim's own messages)
T_V, T_V2, T_X = U.h32("poc-d21-victim-tok"), U.h32("poc-d21-victim-tok2"), U.h32("poc-d21-attacker-tok")
SLOT = open_st["session_open"]["payload"]["slot_binding"]


def fresh():
    v = U.verifier(enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    return v, j


def so(v, j, env, tok=None, st=open_st):
    return v.verify_session_open(env, st["bundle"], sv.ChainView(st["chain"]), j, inp["executor_cfg"], bearer_token=tok)


def use(v, j, tok, mid):
    return v.verify_bearer_session(
        tok, SLOT, sv.ChainView(use_st["chain"]), j, grant_env=use_st["grant_env"],
        presented_manifests=use_st.get("manifests", inp.get("manifests")), action=use_st["action"], target=use_st["target"],
        arguments={**use_st["arguments"], "message_id": mid}, actual_message_meta=use_st.get("actual_message_meta"),
        executor_cfg=use_st.get("executor_cfg", inp.get("executor_cfg")),
    )


open_env = open_st["session_open"]
ext_env = ext_st["session_open"]  # victim-signed extend of the same session (published fixture)

# ---- A. extend hijack ----
v, j = fresh()
R.check("A: victim opens with T_V", so(v, j, open_env, T_V).verdict, "ADMIT")
R.check("A: victim use with T_V", use(v, j, T_V, "a0").verdict, "ADMIT")
r_hij = so(v, j, ext_env, T_X, ext_st)  # relay submits the victim's signed extend first, with ITS OWN token
R.check("A: EXPLOIT relay front-runs victim's signed extend with attacker token T_X", (r_hij.verdict, r_hij.refusal_code), ("ADMIT", None))
R.check("A: attacker bearer use with T_X admitted", (lambda r: (r.verdict, r.refusal_code))(use(v, j, T_X, "a1")), ("ADMIT", None))
R.check("A: victim's T_V now permanently retired", (lambda r: (r.verdict, r.refusal_code))(use(v, j, T_V, "a2")), ("REFUSE", "SESSION_INVALID"))
r_vic = so(v, j, ext_env, T_V2, ext_st)
R.check("A: victim's own (late) submission of its extend refused", (r_vic.verdict, r_vic.refusal_code), ("REFUSE", "INVOKE_REPLAY"))

# negative control A: same relay but extend carries NO caller token -> no rotation, relay gains nothing
v, j = fresh()
so(v, j, open_env, T_V)
r_nc = so(v, j, ext_env, None, ext_st)
R.check("A-ctl: relayed extend without caller token admitted (no rotation)", (r_nc.verdict, "bearer_token" in r_nc.details), ("ADMIT", False))
R.check("A-ctl: victim T_V still valid", use(v, j, T_V, "c1").verdict, "ADMIT")
R.check("A-ctl: attacker token T_X invalid", (lambda r: (r.verdict, r.refusal_code))(use(v, j, T_X, "c2")), ("REFUSE", "SESSION_INVALID"))

# ---- B. open front-run ----
v, j = fresh()
r_b = so(v, j, open_env, T_X)
R.check("B: EXPLOIT relay submits victim's signed open first with T_X", (r_b.verdict, r_b.details.get("bearer_token")), ("ADMIT", T_X))
r_bv = so(v, j, open_env, T_V)
R.check("B: victim's own open now refused", (r_bv.verdict, r_bv.refusal_code), ("REFUSE", "INVOKE_REPLAY"))
R.check("B: attacker uses the victim-authorized session", use(v, j, T_X, "b1").verdict, "ADMIT")
# negative control B: victim submits first -> relay replay refused
v, j = fresh()
so(v, j, open_env, T_V)
r_bc = so(v, j, open_env, T_X)
R.check("B-ctl: victim-first open leaves relay with INVOKE_REPLAY", (r_bc.verdict, r_bc.refusal_code), ("REFUSE", "INVOKE_REPLAY"))

# ---- C. token-in-use oracle (authenticated grantee probing) ----
v, j = fresh()
so(v, j, open_env, T_V)  # some tenant's live session uses T_V
probe_p = copy.deepcopy(open_env["payload"])
probe_p["nonce"] = U.h32("poc-d21-probe-nonce")
probe_env = sl.sign_envelope(probe_p, [agent["sk"]])  # prober's own valid open (one signature, reused for all probes)
n0 = len(j.entries)
hit = so(v, j, probe_env, T_V)
R.check("C: probe with an in-use token -> SESSION_INVALID", (hit.verdict, hit.refusal_code), ("REFUSE", "SESSION_INVALID"))
R.check("C: ...with ZERO journal writes and the probe nonce NOT consumed", (len(j.entries) - n0, (open_env["payload"]["proof_path"][-1]["grant_id"], probe_p["nonce"]) in j.nonces), (0, False))
hit2 = so(v, j, probe_env, T_V)
R.check("C: same signed open re-probes indefinitely (still SESSION_INVALID, not INVOKE_REPLAY)", (hit2.verdict, hit2.refusal_code), ("REFUSE", "SESSION_INVALID"))
miss = so(v, j, probe_env, U.h32("poc-d21-never-used"))
R.check("C: probe with a never-seen token -> ADMIT (distinguishable)", miss.verdict, "ADMIT")

R.note("Spec: SPEC-06:186 'adopts an optional caller-supplied ... bearer_token'; :187 extend 'optionally rotates bearer_token'"
       " (token not in SessionOpen.payload: schemas/invocation.schema.json $defs/SessionOpen); :186/:187 collision ->"
       " SESSION_INVALID 'with zero journal/manifest-head writes'.")
R.note("Code: tools/seallink_verifier.py:21660-21662 (format-only check), :21969-21985 (journal-global _seen_session_tokens"
       " collision refusal before any write), :22021-22026 (token_sha256 recorded unsigned).")
R.note("Severity LOW: needs pre-submission access to a signed open/extend (or a predictable/deterministic token for C);"
       " B also holds for CSPRNG executor-minted tokens (token is returned to whoever submits).")
R.finish("CLASS I LOW CONFIRMED")
