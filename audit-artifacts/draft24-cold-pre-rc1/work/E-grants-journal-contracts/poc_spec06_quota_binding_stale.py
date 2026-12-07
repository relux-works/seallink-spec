"""E-01: SPEC-06 §2.2 still pins the draft.23 agent/session quota bindings that draft.24 changed in
registry/constraints.json and PROFILE-agent-v1 (D24-FIX-12 / F-42).

* SPEC-06:69 (prose):  "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` ONLY when `unit == "starts"`, else `1`"
                       "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent"
* registry/constraints.json:75/:87 and PROFILE-agent-v1:106: checkpoint debits 1 start; halt debits 0 starts AND 0 duration.

Shows (driving tools/build_security_suite.execute_security_case on the canonical case and on mutated copies):
  A. canonical row d24-fix12-f42-12a (NDJSON 3189) ADMITs only because step `halt-omitted-wall` gets the registry's
     halt duration carve-out; under SPEC-06:69 that step is QUOTA_EXCEEDED -> the case (row) flips to REFUSE.
  B. the case's `checkpoint-metered-quota-exceeded` step refuses for the missing max_wall_sec under BOTH readings
     (non-discriminating for "checkpoint is metered"), and no other vector has an agent/session checkpoint.
  C. a discriminating copy (grant starts max=1; checkpoint with max_wall_sec="0"): the reference refuses
     QUOTA_EXCEEDED (registry: 1 start) where SPEC-06:69 gives 0 starts -> ADMIT.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, make_case, quote, read, ref_modules, run, run_case, security_cases  # noqa: E402

CASE_ID = "d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered"


def spec06_literal_debit(action: str, args: dict, q: dict):
    """SPEC-06:69 literal exact-integer bindings (draft.24 text). None = fail closed QUOTA_EXCEEDED."""
    k = q["kind"]
    if k == "seallink/count":
        return 0 if (action == "agent/session" and args.get("op") in ("checkpoint", "halt") and q["unit"] == "starts") else 1
    if k == "seallink/duration":
        raw = args.get("max_duration_sec") or args.get("max_wall_sec")
        return int(raw) if isinstance(raw, str) and raw.isdigit() else None
    raise AssertionError(k)


def registry_debit(action: str, args: dict, q: dict):
    """registry/constraints.json reserve_formula (draft.24)."""
    k = q["kind"]
    if k == "seallink/count":
        return 0 if (action == "agent/session" and q["unit"] == "starts" and args.get("op") == "halt") else 1
    if k == "seallink/duration":
        if action == "agent/session" and args.get("op") == "halt":
            return 0
        raw = args.get("max_duration_sec") or args.get("max_wall_sec")
        return int(raw) if isinstance(raw, str) and raw.isdigit() else None
    raise AssertionError(k)


def model(steps: list[dict], caps_quotas: list[dict], debit) -> list[str]:
    used = {}
    out = []
    for st in steps:
        p = st["invocation"]["payload"]
        plan = {}
        verdict = "ADMIT"
        for q in caps_quotas:
            amt = debit(p["action"], p["arguments"], q)
            key = (q["kind"], q["unit"])
            if amt is None or used.get(key, 0) + amt > int(q["max"]):
                verdict = "QUOTA_EXCEEDED"
                break
            plan[key] = used.get(key, 0) + amt
        if verdict == "ADMIT":
            used.update(plan)
        out.append(verdict)
    return out


def build_variant(starts_max: str, steps_args: list[dict]) -> dict:
    """Re-create the d24-fix12-f42-12a builder (tools/build_draft24_suite.py:1786-1820) with a narrower grant."""
    _, rm, sl, _ = ref_modules()
    h32 = rm._h32
    fx = rm._contract_fx()
    cfg = fx["bundle"]["contract"]["config_sha256"]
    fx["executor_cfg"]["runtime_config_sha256"] = cfg
    clause_cap = {
        "action": "agent/session",
        "quotas": [
            {"kind": "seallink/duration", "max": "100", "resource": "station:id/station-a:slot1", "unit": "seconds", "window": "term"},
            {"kind": "seallink/count", "max": "2", "resource": "station:id/station-a:slot1", "unit": "starts", "window": "term"},
        ],
        "target": "station:id/station-a:slot1",
    }
    cl_obj = {"machine_terms": {"capabilities": [clause_cap]}, "text": "Agent session budget"}
    cl_salt = h32("d24-f42-salt")
    c_obj = copy.deepcopy(fx["bundle"]["contract"])
    c_obj["config_sha256"] = cfg
    c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
    c_obj["machine_clause_indices"] = [0]
    c_id = sl.object_id(c_obj)
    a1 = sl.sign_envelope({**fx["bundle"]["contract_assents"][0]["payload"], "nonce": h32("d24-c42-a1"), "target_id": c_id}, [fx["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({**fx["bundle"]["contract_assents"][1]["payload"], "nonce": h32("d24-c42-a2"), "target_id": c_id}, [fx["_keys"]["agent_req"]["sk"]])
    fx["bundle"]["contract"] = c_obj
    fx["bundle"]["contract_assents"] = [a1, a2]
    fx["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
    rm.attach_assent_anchors(fx["chain"], fx["bundle"], [a1, a2], anchor_height=749500, tag="d24-c42")
    grant_cap = copy.deepcopy(clause_cap)
    grant_cap["quotas"][1]["max"] = starts_max  # the ONE mutated field (grant starts ceiling)
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [grant_cap]
    gp["contract_id"] = c_id
    rm._reanchor_grant(fx, gp)
    base = fx["invocation"]["payload"]
    steps = []
    for i, (lbl, args, want) in enumerate(steps_args):
        inv = sl.sign_envelope(
            {**base, "action": "agent/session", "arguments": {"config_sha256": cfg, **args}, "nonce": h32(f"e01-n{i}-{lbl}"), "target": "station:id/station-a:slot1"},
            [fx["_keys"]["agent_req"]["sk"]],
        )
        st = {"bundle": fx["bundle"], "chain": copy.deepcopy(fx["chain"]), "executor_cfg": fx["executor_cfg"], "invocation": inv, "kind": "invocation", "label": lbl, "want_verdict": want[0]}
        if want[1]:
            st["want_refusal"] = want[1]
        steps.append(st)
    case = make_case(f"e01-variant-starts{starts_max}", "multi_step_journal",
                     {"journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": sl.sha256(f"e01-{starts_max}".encode()).hex()}, "steps": steps})
    return case, grant_cap["quotas"]


def main() -> None:
    print("Normative text (draft.24):")
    t1 = quote("spec/SPEC-06-grants-and-delegation.md", '`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == "starts"`, else `1`')
    t2 = quote("spec/SPEC-06-grants-and-delegation.md", "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent")
    reg = json.loads(read("registry/constraints.json"))
    rf = {qk["kind"]: qk["reserve_formula"] for qk in reg["quota_kinds"]} if "quota_kinds" in reg else {}
    if not rf:
        for v in reg.values():
            if isinstance(v, list):
                for qk in v:
                    if isinstance(qk, dict) and "reserve_formula" in qk:
                        rf[qk["kind"]] = qk["reserve_formula"]
    print("  registry/constraints.json seallink/count reserve_formula   :", rf.get("seallink/count"))
    print("  registry/constraints.json seallink/duration reserve_formula:", rf.get("seallink/duration")[:110], "...")
    t3 = quote("profiles/PROFILE-agent-v1.md", "metering `checkpoint` to prevent zero-debit journal flooding")
    reg_ckpt_metered = "'checkpoint'" not in rf.get("seallink/count", "") and "== 'halt'" in rf.get("seallink/count", "")
    reg_halt_dur0 = rf.get("seallink/duration", "").startswith("0 if (action == 'agent/session' and arguments.get('op') == 'halt')")
    print(f"  -> SPEC-06 prose stale: {t1 and t2}; registry meters checkpoint: {reg_ckpt_metered}; registry halt duration=0: {reg_halt_dur0}; PROFILE agrees: {t3}")

    cs = security_cases()
    case = cs[CASE_ID]
    v_ref = run_case(case)
    steps = case["inputs"]["steps"]
    gq = steps[0]["bundle"]["grants"][0]["payload"]["capabilities"][0]["quotas"]
    m_spec = model(steps, gq, spec06_literal_debit)
    m_reg = model(steps, gq, registry_debit)
    want = [(s["want_verdict"], s.get("want_refusal")) for s in steps]
    print(f"\nA. canonical {CASE_ID} (NDJSON row 3189): reference -> {v_ref}; per-step wants {want}")
    print(f"   SPEC-06:69 literal per-step : {m_spec}")
    print(f"   registry/PROFILE per-step   : {m_reg}")
    a_conflict = v_ref == ("ADMIT", None) and m_spec[1] == "QUOTA_EXCEEDED" and m_reg[1] == "ADMIT"

    # B. non-discrimination of the 'checkpoint metered' step + corpus scan
    b_nondisc = m_spec[2] == m_reg[2] == "QUOTA_EXCEEDED"
    ckpt_units = [cid for cid, c in cs.items() if '"op": "checkpoint"' in json.dumps(c) or '"op":"checkpoint"' in json.dumps(c)]
    print(f"\nB. step 3 (checkpoint, no max_wall_sec): SPEC-06 -> {m_spec[2]}, registry -> {m_reg[2]} (non-discriminating={b_nondisc});"
          f" cases containing an agent/session checkpoint: {ckpt_units}")

    # C. discriminating copy: grant starts max=1, start then checkpoint(max_wall_sec='0')
    var, vq = build_variant("1", [("start", {"max_wall_sec": "10", "op": "start", "session_slot": "slot1"}, ("ADMIT", None)),
                                  ("checkpoint-wall0", {"max_wall_sec": "0", "op": "checkpoint", "session_slot": "slot1"}, ("ADMIT", None))])
    v_var = run_case(var)
    m_spec_c = model(var["inputs"]["steps"], vq, spec06_literal_debit)
    m_reg_c = model(var["inputs"]["steps"], vq, registry_debit)
    print(f"\nC. mutated copy (grant starts max '2'->'1'; steps start(10s), checkpoint(max_wall_sec='0'), both wanted ADMIT):")
    print(f"   reference multi_step_journal -> {v_var}  (REFUSE = some step did not get its wanted ADMIT)")
    print(f"   SPEC-06:69 literal per-step : {m_spec_c}")
    print(f"   registry/PROFILE per-step   : {m_reg_c}")
    # control: identical copy whose 2nd step wants the registry outcome -> the reference must pass it (ADMIT)
    ctl, _ = build_variant("1", [("start", {"max_wall_sec": "10", "op": "start", "session_slot": "slot1"}, ("ADMIT", None)),
                                 ("checkpoint-wall0", {"max_wall_sec": "0", "op": "checkpoint", "session_slot": "slot1"}, ("REFUSE", "QUOTA_EXCEEDED"))])
    v_ctl = run_case(ctl)
    print(f"   control (same copy, step 2 wants REFUSE QUOTA_EXCEEDED) -> {v_ctl}")
    c_conflict = (v_var[0] == "REFUSE" and "checkpoint-wall0" in str(v_var[1]) and "QUOTA_EXCEEDED" in str(v_var[1])
                  and v_ctl == ("ADMIT", None) and m_spec_c == ["ADMIT", "ADMIT"] and m_reg_c == ["ADMIT", "QUOTA_EXCEEDED"])

    ok = t1 and t2 and reg_ckpt_metered and reg_halt_dur0 and t3 and a_conflict and b_nondisc and c_conflict
    finish(ok, "SPEC-06:69 still binds checkpoint->0 starts and gives halt no duration carve-out, contradicting registry/constraints.json + "
               "PROFILE-agent-v1:106; canonical row 3189 ADMITs only under the registry reading (SPEC-06 literal: step halt-omitted-wall "
               "QUOTA_EXCEEDED); its checkpoint step is non-discriminating; mutated copy: reference QUOTA_EXCEEDED where SPEC-06 admits"
               if ok else "the stale binding / conflict was not reproduced")


run(main)
