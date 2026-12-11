#!/usr/bin/env python3
"""D-01 — Emergency agent/session `halt` is not fail-open: once the backing grant/contract is closed, expired, or the
host runtime config drifts, `halt` is refused, while an already-started (unbounded) session has no protocol stop.

Spec: PROFILE-agent-v1.md:104 (config hash enforced "unconditionally across all three ops" incl. halt), :107 (halt is
only exempt from quota debits), :18 ("long-lived agent session"); SPEC-06:126/155-163 (halt runs the full fail-closed
§4 pipeline: Step 6 closures, Step 8 contract seal, 10a window, 10c seal, Step 4 freshness); SPEC-00:51 SL-ARCH-003
("Fast to Halt"); schemas/profile-agent.schema.json AgentSessionArgs (max_wall_sec optional) + registry/actions.json
agent/session required_quotas = count/starts only (no duration bound needed to start).

Model: fixture = the reference's own contract-bound agent/session builder (tools/build_draft25_suite.py
_mk_session_op_fx, reproduced verbatim below) with a capability that declares ONLY {count, starts, max 5}.
`start` without max_wall_sec is admitted (AgentSessionResult.state = "running", no protocol duration bound).
Then each closing / drift event is applied and the grantee's signed `halt` is presented to the UNMODIFIED reference.
Negative controls: halt on a live grant is ADMITTED (incl. with starts max "0", FORK #4), and halt one block later on
a grant whose window is still open is ADMITTED.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl, rm = U.sv, U.sl, U.rm
R = U.Result("D-01")
TARGET = "station:id/station-a:slot1"


def mk_session_fx(tag: str, quotas: list, gp_over: dict | None = None) -> dict:
    """Verbatim logic of build_draft25_suite._mk_session_op_fx (contract + disclosed machine clause + assents)."""
    fx_s = rm._contract_fx()
    cfg_h = fx_s["bundle"]["contract"]["config_sha256"]
    fx_s["executor_cfg"]["runtime_config_sha256"] = cfg_h
    cap = {"action": "agent/session", "quotas": quotas, "target": TARGET}
    cl_obj = {"machine_terms": {"capabilities": [cap]}, "text": f"Session terms {tag}"}
    cl_salt = U.h32(f"{tag}-salt")
    c_obj = copy.deepcopy(fx_s["bundle"]["contract"])
    c_obj["config_sha256"] = cfg_h
    c_obj["clause_commitments"] = [sl.clause_commit(cl_salt, cl_obj)]
    c_obj["machine_clause_indices"] = [0]
    c_id = sl.object_id(c_obj)
    a1 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][0]["payload"], "nonce": U.h32(f"{tag}-a1"), "target_id": c_id}, [fx_s["_keys"]["alice_gr"]["sk"]])
    a2 = sl.sign_envelope({**fx_s["bundle"]["contract_assents"][1]["payload"], "nonce": U.h32(f"{tag}-a2"), "target_id": c_id}, [fx_s["_keys"]["agent_req"]["sk"]])
    fx_s["bundle"]["contract"] = c_obj
    fx_s["bundle"]["contract_assents"] = [a1, a2]
    fx_s["bundle"]["disclosed_clauses"] = {"0": {"clause": cl_obj, "salt_hex": cl_salt}}
    rm.attach_assent_anchors(fx_s["chain"], fx_s["bundle"], [a1, a2], anchor_height=749500, tag=tag)
    gp = copy.deepcopy(fx_s["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [cap]
    gp["contract_id"] = c_id
    if gp_over:
        gp.update(gp_over)
    rm._reanchor_grant(fx_s, gp)
    fx_s["_cfg_h"] = cfg_h
    return fx_s


def sess_inv(fx_s: dict, op: str, nonce_lbl: str, *, iat: int | None = None, exp: int | None = None) -> dict:
    args = {"config_sha256": fx_s["_cfg_h"], "op": op, "session_slot": "slot1"}   # no max_wall_sec
    p = {**fx_s["invocation"]["payload"], "action": "agent/session", "arguments": args, "nonce": U.h32(nonce_lbl), "target": TARGET}
    if iat is not None:
        p["iat"] = iat
    if exp is not None:
        p["exp"] = exp
    return sl.sign_envelope(p, [fx_s["_keys"]["agent_req"]["sk"]])


def spend_mempool(fx_s: dict, seal: dict, label: str) -> dict:
    """Owner/party broadcasts a spend of `seal` that sits in the local mempool (fast-halt accelerator, SL-ARCH-003)."""
    f = copy.deepcopy(fx_s)
    txid = U.h32(label)
    f["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = txid
    f["chain"]["txs"][txid] = {"in_mempool": True, "inputs": [U.make_policy_input(seal["txid"], seal["vout"], seal["script_policy"])],
                               "outputs": {"0": {"script_pubkey_hex": U.spk_hex({"kind": "key", "pk": U.kp(label + "-out")["comp"]}), "value_sat": 1000}}}
    return U.normalize_inputs(f)["chain"]


def chain_later(base: dict, dt: int, dh: int) -> dict:
    c = copy.deepcopy(base)
    for k in ("now", "tip_header_time", "tip_median_time_past", "tip_first_sight", "clock_watermark"):
        c[k] = int(c[k]) + dt
    newh = c["tip_height"] + dh
    newhash = U.h32(f"d01-tip-{newh}")
    c.setdefault("blocks", {})[newhash] = newh
    rm.sync_chain_tip(c, newh, newhash)
    return c


v = U.verifier()
QUOTAS = [{"kind": "seallink/count", "max": "5", "resource": TARGET, "unit": "starts", "window": "term"}]
fx = mk_session_fx("d01", QUOTAS)
base = U.normalize_inputs(fx)


def call(j, env, *, inputs=None, chain=None, cfg=None) -> tuple:
    i = copy.deepcopy(inputs or base)
    i["invocation"] = env
    if chain is not None:
        i["chain"] = chain
    if cfg is not None:
        i["executor_cfg"] = cfg
    r = U.invoke(v, i, j)
    return (r.verdict, r.refusal_code)


def fresh_journal(tag: str):
    return U.journal(v, {"journal_id": U.h32("d01-j-" + tag)})


# --- Negative controls: halt works while authority is live (also with starts max "0", FORK #4) ---
j0 = fresh_journal("ctl")
R.check("start without max_wall_sec / duration quota admitted (unbounded run)", call(j0, sess_inv(fx, "start", "s0")), ("ADMIT", None))
R.check("NEGATIVE CONTROL: halt on live grant admitted", call(j0, sess_inv(fx, "halt", "h0")), ("ADMIT", None))
fx_z = mk_session_fx("d01z", [{"kind": "seallink/count", "max": "0", "resource": TARGET, "unit": "starts", "window": "term"}])
R.check("NEGATIVE CONTROL: halt admitted even with starts max '0' (FORK #4)", call(fresh_journal("z"), sess_inv(fx_z, "halt", "hz"), inputs=U.normalize_inputs(fx_z)), ("ADMIT", None))

# --- (1) Issuer revokes the grant (mempool spend of the grant revocation seal) ---
j1 = fresh_journal("rev")
R.check("[revoke] start admitted", call(j1, sess_inv(fx, "start", "s1")), ("ADMIT", None))
ch_rev = spend_mempool(fx, fx["bundle"]["grants"][0]["payload"]["revocation"]["seal"], "d01-grant-revoke")
R.check("[revoke] EXPLOIT: grantee's emergency halt refused after revocation", call(j1, sess_inv(fx, "halt", "h1"), chain=ch_rev), ("REFUSE", "SEAL_SPENT"))
R.check("[revoke] no session-termination record exists (only the grant closure)", [e["kind"] for e in j1.entries][-1:], ["closure"])

# --- (2) Contract terminated (mempool spend of contract.seal) ---
j2 = fresh_journal("contract")
R.check("[contract] start admitted", call(j2, sess_inv(fx, "start", "s2")), ("ADMIT", None))
ch_c = spend_mempool(fx, fx["bundle"]["contract"]["seal"], "d01-contract-term")
R.check("[contract] EXPLOIT: halt refused after contract seal spend", call(j2, sess_inv(fx, "halt", "h2"), chain=ch_c), ("REFUSE", "SEAL_SPENT"))

# --- (3) Host runtime config drifts (agent edits its own skills / tool allowlist, or host upgrade) ---
j3 = fresh_journal("drift")
R.check("[drift] start admitted", call(j3, sess_inv(fx, "start", "s3")), ("ADMIT", None))
cfg_d = copy.deepcopy(base["executor_cfg"])
cfg_d["runtime_config_sha256"] = U.h32("d01-drifted-runtime-config")
R.check("[drift] EXPLOIT: halt refused on runtime config drift", call(j3, sess_inv(fx, "halt", "h3"), cfg=cfg_d), ("REFUSE", "CONTRACT_CONFIG_MISMATCH"))

# --- (4) Grant window ends while the session runs ---
fx_w = mk_session_fx("d01w", QUOTAS, gp_over={"not_after_height": 750011})
base_w = U.normalize_inputs(fx_w)
j4 = fresh_journal("window")
R.check("[window] start admitted at tip 750010 (grant valid until 750011)", call(j4, sess_inv(fx_w, "start", "s4"), inputs=base_w), ("ADMIT", None))
ch_w = chain_later(base_w["chain"], 600, 1)
R.check("[window] EXPLOIT: halt one block later refused", call(j4, sess_inv(fx_w, "halt", "h4", iat=ch_w["now"] - 5, exp=ch_w["now"] + 290), inputs=base_w, chain=ch_w), ("REFUSE", "GRANT_WINDOW_CLOSED"))
ch_ok = chain_later(base["chain"], 600, 1)
R.check("NEGATIVE CONTROL: halt one block later admitted when the window is still open", call(j0, sess_inv(fx, "halt", "h4c", iat=ch_ok["now"] - 5, exp=ch_ok["now"] + 290), chain=ch_ok), ("ADMIT", None))

# --- (5) Node tip > 3600 s stale ---
j5 = fresh_journal("stale")
R.check("[stale] start admitted", call(j5, sess_inv(fx, "start", "s5")), ("ADMIT", None))
ch_s = copy.deepcopy(base["chain"])
ch_s["now"] += 3700
ch_s["clock_watermark"] += 3700
R.check("[stale] halt refused on stale tip", call(j5, sess_inv(fx, "halt", "h5", iat=ch_s["now"] - 5, exp=ch_s["now"] + 290), chain=ch_s), ("REFUSE", "CHAIN_TIP_STALE"))

# --- The reference keeps no per-run state at all: `session_slot` is never consumed outside the self-test block ---
src = open(os.path.join(U.REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read().splitlines()
selftest_start = next(i for i, ln in enumerate(src) if ln.startswith("def self_test("))
prod_hits = [i + 1 for i, ln in enumerate(src[:selftest_start]) if "session_slot" in ln]
R.note(f"seallink_verifier.py production code (lines 1..{selftest_start}): 'session_slot' referenced at {prod_hits or 'no line'}")
R.check("no run registry / terminate-on-closure hook keyed by session_slot in the reference", prod_hits, [])

R.finish("CLASS I MEDIUM CONFIRMED")
