#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): enumerate EVERY ChainView snapshot in the 9 vector suites with its scope metadata.

Adapted from the draft.22 slice-D loader; re-checked against draft.23 RUNNERS.md §2.3 (:128) and §6.

Sources (survey_chainviews.log, draft.23):
  security-conformance.json    cases[].inputs.chain (2,280), inputs.steps[].chain (267),
                               inputs.pre_restart_steps[].chain (4), inputs.post_restart_steps[].chain (7)
  refusal-coverage-matrix.json cases[].inputs.chain (75)
  constraints-and-schemas.json negative_chainview_schema_fixtures[].object (17; schema negatives, reported separately)
  trace-01..04                 initial_chain_state / chain_state (+ RFC 7396 chain_patch states per RUNNERS.md §6)
The other 4 suites (wire-jcs-and-hashes, ledger-scripts-and-opreturn, trace-* payloads) hold no ChainView.

Scope (RUNNERS.md:128: "Every positive, UNCERTAIN, and non-exempt (allow_malformed_chain != true) negative fixture"):
  positive  = verdict in {ADMIT, ADMIT_WARD, ADMIT_AUTONOMOUS}; uncertain = UNCERTAIN; negative = REFUSE;
  exempt    = case-level allow_malformed_chain == true (SecurityCase / MatrixCase; runner-contract.schema.json
              :1853 / :3290 bare boolean). The flag is CASE-level, so every snapshot of a flagged case is exempt.
  Step snapshots take the step's want_verdict (falling back to the case verdict)."""
from __future__ import annotations

import json
import pathlib
from typing import Iterator

from pc_prims import merge_patch

POS = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS"}


def scope_of(verdict: str | None, amc: bool) -> str:
    if amc:
        return "exempt"
    if verdict in POS:
        return "positive"
    if verdict == "UNCERTAIN":
        return "uncertain"
    if verdict == "REFUSE":
        return "negative"
    return "unknown"


def load(root: pathlib.Path) -> dict:
    """Parse each suite exactly once (security-conformance.json is ~95 MB)."""
    docs = {}
    for p in sorted((root / "vectors").glob("*.json")):
        docs[p.name] = json.loads(p.read_bytes())
    return docs


def iter_snapshots(docs: dict) -> Iterator[dict]:
    # ---------------- security-conformance.json
    sec = docs["security-conformance.json"]
    for c in sec["cases"]:
        inp = c.get("inputs") or {}
        amc = c.get("allow_malformed_chain") is True
        cv = c.get("expected_verdict")
        if isinstance(inp.get("chain"), dict):
            yield dict(suite="security-conformance.json", id=c["id"], where="inputs.chain", kind="case",
                       verdict=cv, refusal=c.get("expected_refusal"), case_verdict=cv, amc=amc,
                       scope=scope_of(cv, amc), runner=c.get("runner"), chain=inp["chain"], ctx=inp, case=c)
        for sk in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, st in enumerate(inp.get(sk) or []):
                if isinstance(st, dict) and isinstance(st.get("chain"), dict):
                    sv = st.get("want_verdict") or cv
                    yield dict(suite="security-conformance.json", id=c["id"], where=f"inputs.{sk}[{i}].chain",
                               kind="step", verdict=sv, refusal=st.get("want_refusal"), case_verdict=cv, amc=amc,
                               scope=scope_of(sv, amc), runner=c.get("runner"), chain=st["chain"], ctx=st, case=c)
    # ---------------- refusal-coverage-matrix.json (every MatrixCase expects REFUSE of `code`)
    for c in docs["refusal-coverage-matrix.json"]["cases"]:
        inp = c.get("inputs") or {}
        amc = c.get("allow_malformed_chain") is True
        if isinstance(inp.get("chain"), dict):
            yield dict(suite="refusal-coverage-matrix.json", id=c["code"], where="inputs.chain", kind="matrix",
                       verdict="REFUSE", refusal=c.get("expected_refusal") or c.get("code"), case_verdict="REFUSE",
                       amc=amc, scope=scope_of("REFUSE", amc), runner=c.get("runner"), chain=inp["chain"], ctx=inp,
                       case=c)
    # ---------------- constraints-and-schemas.json schema negatives (not SecurityCase/MatrixCase; no flag possible)
    for i, fx in enumerate(docs["constraints-and-schemas.json"].get("negative_chainview_schema_fixtures") or []):
        if isinstance(fx.get("object"), dict):
            yield dict(suite="constraints-and-schemas.json",
                       id="negative_chainview_schema_fixtures#" + str(fx.get("id", i)),
                       where="object", kind="schema_negative", verdict="REFUSE", refusal=fx.get("expected_refusal"),
                       case_verdict="REFUSE", amc=False, scope="schema_negative", runner=None, chain=fx["object"],
                       ctx={}, case=fx)
    # ---------------- traces (RUNNERS.md §6: stateful ChainView + RFC 7396 chain_patch); no flag exists on traces
    t1 = docs["trace-01-mail-offline-revoke.json"]
    st = t1["initial_chain_state"]
    for s in t1["steps"]:
        if isinstance(s.get("chain_patch"), dict):
            st = merge_patch(st, s["chain_patch"])
        v = s.get("expected_verdict") or ("REFUSE" if s.get("expected_seal_refusal") else None)
        yield dict(suite="trace-01-mail-offline-revoke.json", id=f"trace-01#step-{s['step']}", where="state",
                   kind="trace", verdict=v, refusal=s.get("expected_refusal") or s.get("expected_seal_refusal"),
                   case_verdict=v, amc=False, scope=scope_of(v, False), runner="trace", chain=st, ctx=s, case=t1)
    t2 = docs["trace-02-guardian-succession-assent.json"]
    for n in (1, 2, 3, 4):
        if n <= 3:
            v = (t2["assent_verdicts"][n - 1] or {}).get("expected_verdict")
        else:
            v = t2["co_tenant_same_role_contract"].get("expected_verdict")
        yield dict(suite="trace-02-guardian-succession-assent.json", id=f"trace-02#step-{n}", where="chain_state",
                   kind="trace", verdict=v, refusal=None, case_verdict=v, amc=False, scope=scope_of(v, False),
                   runner="trace", chain=t2["chain_state"], ctx={}, case=t2)
    nrp = t2["name_recovery_positive_traces"]
    for n, key in ((5, "branch_a_timely_0x10_cancel_restores_b1"), (6, "branch_a_timely_0x10_cancel_restores_b1"),
                   (7, "branch_b_post_delay_recovery_promotes_b3"), (8, "branch_b_post_delay_recovery_promotes_b3")):
        br = nrp[key]
        v = br.get("expected_verdict") if n in (5, 7) else "REFUSE"
        yield dict(suite="trace-02-guardian-succession-assent.json", id=f"trace-02#step-{n}",
                   where=f"name_recovery_positive_traces.{key}.chain_state", kind="trace", verdict=v, refusal=None,
                   case_verdict=v, amc=False, scope=scope_of(v, False), runner="trace", chain=br["chain_state"],
                   ctx=br, case=t2)
    t3 = docs["trace-03-delegation-pool-single-use.json"]
    s0 = t3["initial_chain_state"]
    s1 = merge_patch(s0, t3["confirm_use_tx_patch"])
    fp = (t3["child_1_trace"].get("step_f_new_nonce_replay") or {}).get("chain_patch")
    s2 = merge_patch(s1, fp) if isinstance(fp, dict) else s1
    c1 = t3["child_1_trace"]
    plan = [(1, s0, c1["step_a_mempool_unconfirmed"].get("expected_verdict")),
            (2, s1, c1["step_b_crash_in_effect_window"].get("expected_verdict_after_restart")),
            (3, s1, c1["step_c_confirmed_execute"].get("expected_verdict")),
            (4, s1, c1["step_d_unauthenticated_replay_rejected"].get("expected_verdict")),
            (5, s1, c1["step_e_authenticated_replay_same_invocation_id"].get("expected_verdict")),
            (6, s2, c1["step_f_new_nonce_replay"].get("expected_verdict")),
            (7, s2, t3["atomic_quota_rollback"].get("expected_verdict")),
            (8, s2, "REFUSE"), (9, s2, "REFUSE")]
    for n, chain, v in plan:
        yield dict(suite="trace-03-delegation-pool-single-use.json", id=f"trace-03#step-{n}", where="state",
                   kind="trace", verdict=v, refusal=None, case_verdict=v, amc=False, scope=scope_of(v, False),
                   runner="trace", chain=chain, ctx={}, case=t3)
    t4 = docs["trace-04-agent-guardian-intake.json"]
    st = t4["initial_chain_state"]
    for s in t4["steps"]:
        if isinstance(s.get("chain_patch"), dict):
            st = merge_patch(st, s["chain_patch"])
        v = s.get("expected_verdict")
        yield dict(suite="trace-04-agent-guardian-intake.json", id=f"trace-04#step-{s['step']}", where="state",
                   kind="trace", verdict=v, refusal=s.get("expected_refusal"), case_verdict=v, amc=False,
                   scope=scope_of(v, False), runner="trace", chain=st, ctx=s, case=t4)
