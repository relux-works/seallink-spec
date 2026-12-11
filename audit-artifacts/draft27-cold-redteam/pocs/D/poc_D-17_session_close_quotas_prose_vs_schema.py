#!/usr/bin/env python3
"""D-17 PoC: SessionOpen `close` prose says `quotas` may be omitted; schema REQUIRES it -> the kill switch is refused.

Normative text in conflict:
  * spec/SPEC-06-grants-and-delegation.md:185 (verify_session_open step 6(d)); :186 (op=open "MANDATORY non-empty proof_path"): session quota ceilings check is
    "vacuously satisfied when `op == "close"` omits `quotas`"; step 6(b): "`op == "close"` is explicitly exempt
    from requiring `required_quotas` inside `session.quotas`".
  * schemas/invocation.schema.json $defs/SessionOpen.payload.required = [..., "quotas", ...] for ALL ops.
  * spec/SPEC-00-architecture.md SL-ARCH-010: any prose/schema disagreement is a release defect.

Model: the published vector d7-obj-session-open-full-lifecycle-admit (key-mode recipient, deterministic key
rm._kp("agent-req")) is replayed step-by-step through the UNMODIFIED reference Tier1Verifier with
enabled_modules = {core, bearer-sessions}. A prose-conforming client then sends `close` omitting `quotas`.

Also checks the companion journal-schema laxness (session-state body `proof_path` / `quotas` optional although the
prose makes `proof_path` "MANDATORY non-empty"): a schema-valid persisted session-state lacking them replays without
JOURNAL_LOST, after which the reference either fails closed (missing proof_path -> SESSION_INVALID) or silently drops
the session ceiling (missing quotas) -> host-dependent behaviour.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = U.Result("D-17")

case = H.case("d7-obj-session-open-full-lifecycle-admit")
inp = case["inputs"]
open_st, use_st, cls_st = inp["steps"][1], inp["steps"][2], inp["steps"][4]
assert (open_st["label"], use_st["label"], cls_st["label"]) == ("open", "use-open", "close")
agent = rm._kp("agent-req")  # recipient key that signs this published fixture


def fresh():
    v = U.verifier(enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    r = v.verify_session_open(open_st["session_open"], open_st["bundle"], sv.ChainView(open_st["chain"]), j, inp["executor_cfg"], bearer_token=open_st.get("bearer_token"))
    assert r.verdict == "ADMIT", r
    return v, j, r.details["bearer_token"]


def use(v, j, tok, mid):
    return v.verify_bearer_session(
        tok, use_st["slot_binding"], sv.ChainView(use_st["chain"]), j, grant_env=use_st["grant_env"],
        presented_manifests=use_st.get("manifests", inp.get("manifests")), action=use_st["action"], target=use_st["target"],
        arguments={**use_st["arguments"], "message_id": mid}, actual_message_meta=use_st.get("actual_message_meta"),
        executor_cfg=use_st.get("executor_cfg", inp.get("executor_cfg")),
    )


def close_env(variant):
    p = copy.deepcopy(cls_st["session_open"]["payload"])
    p["nonce"] = sl.sha256(("poc-d17-" + variant).encode()).hex()
    if variant == "omit":
        p.pop("quotas")
    elif variant == "empty":
        p["quotas"] = []
    return sl.sign_envelope(p, [agent["sk"]])


# (a) prose-conforming close (omits quotas) -> refused; token stays live
v, j, tok = fresh()
n0 = len(j.entries)
r_cls = v.verify_session_open(close_env("omit"), cls_st["bundle"], sv.ChainView(cls_st["chain"]), j, inp["executor_cfg"])
R.check("prose-conforming close WITHOUT quotas is refused by the reference (schema)", (r_cls.verdict, r_cls.refusal_code), ("REFUSE", "WIRE_MEMBER"))
R.check("zero journal writes on that refused close", len(j.entries) - n0, 0)
r_after = use(v, j, tok, "m-after-failed-close")
R.check("bearer token remains usable after the failed close (kill switch did not fire)", (r_after.verdict, r_after.refusal_code), ("ADMIT", None))
# spec-literal (prose) model of step 6(d): close without quotas is vacuously within ceilings
prose_quota_ok = all(True for _ in close_env("omit")["payload"].get("quotas", []))  # vacuous truth, SPEC-06:185 6(d)
R.check("prose model (SPEC-06:185 6(d)/6(b)) treats the same close as quota-valid", prose_quota_ok, True)

# negative control: same close with quotas: [] (schema-valid) closes the session and kills the token
v2, j2, tok2 = fresh()
r_cls2 = v2.verify_session_open(close_env("empty"), cls_st["bundle"], sv.ChainView(cls_st["chain"]), j2, inp["executor_cfg"])
R.check("NEGATIVE CONTROL: close with quotas=[] admitted", (r_cls2.verdict, r_cls2.refusal_code), ("ADMIT", None))
r_after2 = use(v2, j2, tok2, "m-after-close")
R.check("NEGATIVE CONTROL: token refused after successful close", (r_after2.verdict, r_after2.refusal_code), ("REFUSE", "SESSION_INVALID"))


# (b) journal-schema laxness: schema-valid session-state(open) without proof_path / quotas
def replay_without(field):
    v3, j3, tok3 = fresh()
    ents = json.loads(json.dumps(j3.entries))
    jb = sv.FencedJournal(j3.journal_id, chain_scope=j3.chain_scope, enabled_modules=v3.enabled_modules)
    for e in ents:
        b = e["body"]
        if e["kind"] == "session-state":
            b.pop(field, None)
        jb.append(e["kind"], b, check_external_witness=False)  # full wire + closed-schema validation still runs
    jr = sv.FencedJournal.replay_persisted_entries(jb.journal_id, json.loads(json.dumps(jb.entries)), chain_scope=jb.chain_scope,
                                                   witness_pos=jb.pos, witness_commitment=jb.commitment, enabled_modules=v3.enabled_modules)
    return v3, jr, tok3


v4, j4, tok4 = replay_without("proof_path")
R.check("schema-valid session-state lacking 'proof_path' replays cleanly (no JOURNAL_LOST)", j4.check_continuity(), None)
r4 = use(v4, j4, tok4, "m-nopp")
R.check("...then every bearer use fails closed (prose MANDATORY proof_path enforced only in code)", (r4.verdict, r4.refusal_code), ("REFUSE", "SESSION_INVALID"))
v5, j5, tok5 = replay_without("quotas")
R.check("schema-valid session-state lacking 'quotas' replays cleanly", j5.check_continuity(), None)
R.check("...and the replayed session carries NO session ceiling (opener's 5-read session cap silently dropped)",
        j5.sessions_by_id[next(iter(j5.sessions_by_id))].get("quotas"), [])

R.note("Code: tools/seallink_verifier.py:21639-21645 (_verify_object_wire closed schema -> WIRE_MEMBER) vs dead prose branch"
       " :21864 ('has_sess_req = op == \"close\" or ...') and :22003 ('if \"quotas\" in sp').")
R.note("Impact: a client implementing SPEC-06 prose cannot close sessions at a schema-conforming host; the token lives until exp (<= 3600 s)."
       " Work-around: send quotas: []. No attacker gain; interop/liveness defect (SL-ARCH-010).")
R.finish("CLASS I LOW CONFIRMED")
