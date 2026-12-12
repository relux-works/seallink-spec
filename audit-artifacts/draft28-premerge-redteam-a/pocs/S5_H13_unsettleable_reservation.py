#!/usr/bin/env python3
"""S5-H13 -- Phase-1 reservation that fits the 65,536-B journal-entry cap whose Phase-2 settlement can never fit.

ID:        S5-H13
Class:     I (spec + reference implementation)
Severity:  LOW (liveness / accounting; no double effect, no quota bypass; grant authors control the trigger)

Claim
-----
`admit_and_reserve` validates only the size of the Phase-1 `reservation` entry.  The Phase-2 terminal
`settlement` entry for the same invocation carries the same lines, but replaces `amount` with
`settled` + `released`.  That adds at least 16 bytes per line, so 64 lines add about 1 KiB.  A
depth-2 delegation whose child capability and parent template each carry 32 schema-valid quotas
with long (multibyte) `resource`/`unit` strings (grants ~59 KB / ~29 KB, well under the 131,072-B
grant cap) therefore yields:
  * Phase 1: ADMIT, with one 64-line reservation entry of 64.7-65.4 KB (<= 65,536 B), so the effect runs;
  * Phase 2: `commit_result` refuses `WIRE_SIZE` for EVERY possible signed receipt (`executed`,
    `refused`, `uncertain`), because the single atomic settlement entry is > 65,536 B.
The reservation is retained forever: retries return UNCERTAIN, restart replay keeps it unsettled,
a `refused` outcome can never release the debit, and the executor can never journal (cache) its own
signed receipt.  Only an attended recovery (which burns every pending reservation) clears it.
The spec mandates exactly ONE atomic settlement entry and gives no headroom or pre-check rule.

Spec anchors
------------
spec/SPEC-06-grants-and-delegation.md:74-83  (Phase 2: ONE atomic terminal `settlement` entry; full reservation retained, replay returns uncertain)
spec/SPEC-06-grants-and-delegation.md:208    ("validate the complete write set before publication" -- scoped to one decision only)
spec/SPEC-06-grants-and-delegation.md:210    (65536-B journal-entry ceiling)
spec/SPEC-06-grants-and-delegation.md:218    (every entry_n passes full wire validation before appending)
schemas/invocation.schema.json#/$defs/JournalReservationLine vs #/$defs/JournalSettlementLine (amount vs settled+released; maxItems 64)

Code anchors
------------
tools/seallink_verifier.py:20481-20512  (reservation lines = own+row line per matched quota; only the reservation entry is size-checked)
tools/seallink_verifier.py:1800-1805    (FencedJournal.append: jcs_validate(max_bytes=65536) -> WIRE_SIZE)
tools/seallink_verifier.py:21940-21975  (commit_result builds settled+released lines and appends ONE settlement entry; failure -> refusal)
tools/seallink_verifier.py:20136-20147  (Step 5.6(i): an unsettled reservation answers UNCERTAIN forever)

Minimal fix
-----------
In `admit_and_reserve` (and the spec text of SPEC-06 §2.2 item 1), before appending the reservation,
build the worst-case settlement entry for the same lines (each line with `settled` and `released`
of len(str(amount)) digits each, plus the largest settlement body incl. single-use fields) and refuse
the admission (e.g. `WIRE_SIZE`) if it exceeds 65,536 B.  Alternatively, make the settlement line no
larger than the reservation line (e.g. record only `released`).

Method
------
Public APIs only.  Starts from vector `d9-b2-crossed-order-settlements-golden-order-admit` (depth-2
agent/tool delegation), adds 30 extra `seallink/count` quotas to the parent template, pools and child,
re-signs/re-anchors exactly as the vector builder does, using the deterministic fixture test keys
(re-derived with the public `seallink_ref.deterministic_privkey`), and drives
`Tier1Verifier.admit_and_reserve` -> `commit_result` with strict schemas.  Control: identical
construction with 2 fewer padding characters per extra resource, where both phases ADMIT.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S5-H13"
G = bss.GENESIS_MAIN
CAP = 65536
VEC = ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json"
BASE_ID = "d9-b2-crossed-order-settlements-golden-order-admit"
# Deterministic fixture test keys used by the vector builder for this case (issuer link.grant,
# delegate.key, grantee/recipient, executor receipt key).
KEYS = {lab: sl.deterministic_privkey(f"matrix:{lab}") for lab in ("alice-grant", "del-key", "agent-req", "host-receipt")}


def load_base() -> dict:
    cases = json.loads(VEC.read_text(encoding="utf-8"))["cases"]
    return next(c for c in cases if c["id"] == BASE_ID)


def build(base: dict, pad: int) -> dict:
    inp = copy.deepcopy(base["inputs"])
    parent = copy.deepcopy(inp["bundle"]["grants"][0]["payload"])
    child = copy.deepcopy(inp["bundle"]["grants"][1]["payload"])
    tgt = "station:id/station-a:tools"
    q1 = {"kind": "seallink/count", "max": "10", "resource": tgt, "unit": "calls", "window": "term"}
    q2 = {"kind": "seallink/bytes", "max": "4096", "resource": tgt, "unit": "bytes", "window": "term"}
    extras = [
        {"kind": "seallink/count", "max": "1", "resource": f"{tgt}:x{i:02d}:" + "一" * pad,
         "unit": "二" * 60, "window": "term"}
        for i in range(30)
    ]
    pools = [{**q1, "max": "20"}, {**q2, "max": "8192"}] + [{**e, "max": "2"} for e in extras]
    parent["delegate"]["pools"] = pools
    parent["capabilities"][0]["quotas"] = copy.deepcopy(pools[:2])
    parent["delegate"]["groups"][0]["template"]["capabilities"][0]["quotas"] = [q1, q2] + copy.deepcopy(extras)
    p_env = sl.sign_envelope(parent, [KEYS["alice-grant"]])
    pid = sl.object_id(parent)
    child["parent"]["grant_id"] = pid
    child["capabilities"][0]["quotas"] = [q1, q2] + copy.deepcopy(extras)
    c_env = sl.sign_envelope(child, [KEYS["del-key"]])
    cid = sl.object_id(child)
    pp = inp["invocation"]["payload"]["proof_path"]
    p_itx, c_itx = pp[0]["issuance_txid"], pp[1]["issuance_txid"]
    for itx, env, gid in ((p_itx, p_env, pid), (c_itx, c_env, cid)):
        prep = {"genesis": G, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
        inp["chain"]["txs"][itx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(
            0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    inp["bundle"]["grants"] = [p_env, c_env]
    inv_p = copy.deepcopy(inp["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}, {"grant_id": cid, "issuance_txid": c_itx}]
    inp["invocation"] = sl.sign_envelope(inv_p, [KEYS["agent-req"]])
    return {"inp": inp, "cid": cid, "inv_id": sl.object_id(inv_p),
            "grant_sizes": (len(sl.jcs_encode(p_env)), len(sl.jcs_encode(c_env)))}


def receipt_for(res_lines: list, fx: dict, outcome: str) -> dict:
    setts = []
    for ln in res_lines:
        amt = int(ln["amount"])
        if outcome == "refused":
            settled = 0
        elif outcome == "executed" and ln["quota_kind"] == "seallink/bytes":
            settled = amt // 2
        else:
            settled = amt
        s = {"account": ln["account"], "kind": ln["quota_kind"], "resource": ln["resource"], "unit": ln["unit"],
             "window": ln["window"], "reserved": str(amt), "settled": str(settled), "released": str(amt - settled)}
        if ln["account"] == "row":
            s["row_ordinal"] = ln["row_ordinal"]
        setts.append(s)
    chain = fx["inp"]["chain"]
    rp = {"action": "agent/tool", "executor_name": "id/station-a", "genesis": G, "grant_id": fx["cid"],
          "invocation_id": fx["inv_id"], "network": "main", "outcome": outcome, "recorded_at": chain["now"],
          "settlements": setts, "tip_hash": chain["tip_hash"], "tip_height": chain["tip_height"],
          "type": "seallink-receipt/1"}
    if outcome == "refused":
        rp["refusal_code"] = "INVOKE_CONSTRAINT_FAILED"
    else:
        rp["result_sha256"] = sl.sha256(b"s5-h13-result").hex()
    return sl.sign_envelope(rp, [KEYS["host-receipt"]])


def run(base: dict, pad: int) -> dict:
    fx = build(base, pad)
    inp = fx["inp"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(sl.sha256(b"s5-h13-journal").hex(), chain_scope=("main", G))
    chain = sv.ChainView(inp["chain"])

    def phase1(journal):
        return v.admit_and_reserve(inp["invocation"], inp["bundle"], chain, journal, inp["executor_cfg"],
                                   raw_input_bytes=bytes.fromhex(inp["raw_input_hex"]),
                                   executed_resource_path=inp["executed_resource_path"])

    out = {"pad": pad, "grant_sizes": fx["grant_sizes"]}
    p1 = phase1(j)
    out["phase1"] = (p1.verdict, p1.refusal_code)
    if p1.verdict != "ADMIT":
        return out
    res_entry = j.entries[-1]
    lines = res_entry["body"]["reservations"]
    out["res_lines"] = len(lines)
    out["res_bytes"] = len(sl.jcs_encode(res_entry))
    r_exec = receipt_for(lines, fx, "executed")
    out["receipt_bytes"] = len(sl.jcs_encode(r_exec))
    # Size of the single settlement entry commit_result must append for this receipt.
    settle_lines = []
    for rs, ln in zip(r_exec["payload"]["settlements"], lines):
        sln = {k: ln[k] for k in ("account", "bucket_id", "grant_id", "resource", "unit", "window")}
        sln.update({"quota_kind": ln["quota_kind"], "settled": rs["settled"], "released": rs["released"]})
        if "row_ordinal" in ln:
            sln["row_ordinal"] = ln["row_ordinal"]
        settle_lines.append(sln)
    would_be = {"body": {"grant_id": fx["cid"], "invocation_id": fx["inv_id"], "outcome": "executed",
                         "receipt_sha256": sl.content_addr(r_exec), "recorded_at": inp["chain"]["now"],
                         "settlements": settle_lines},
                "journal_id": j.journal_id, "kind": "settlement", "pos": j.pos + 1,
                "prev_commitment": j.commitment, "type": "seallink-journal-entry/1"}
    out["settlement_bytes"] = len(sl.jcs_encode(would_be))
    p2 = v.commit_result(r_exec, j, inp["executor_cfg"], invocation_id=fx["inv_id"], grant_id=fx["cid"])
    out["phase2_executed"] = (p2.verdict, p2.refusal_code)
    out["unsettled_after_commit"] = fx["inv_id"] in j.unsettled_reservations
    if p2.verdict == "ADMIT":
        return out
    out["phase2_other"] = []
    for oc in ("refused", "uncertain"):
        r = v.commit_result(receipt_for(lines, fx, oc), j, inp["executor_cfg"], invocation_id=fx["inv_id"], grant_id=fx["cid"])
        out["phase2_other"].append((oc, r.verdict, r.refusal_code))
    retry = phase1(j)
    out["retry"] = (retry.verdict, retry.refusal_code)
    restarted = sv.FencedJournal.replay_persisted_entries(
        j.journal_id, json.loads(json.dumps(j.entries)), chain_scope=("main", G),
        receipt_store=json.loads(json.dumps(j.receipt_store)), witness_pos=j.witness_pos,
        witness_commitment=j.witness_commitment)
    out["restart_continuity"] = restarted.check_continuity()
    out["restart_unsettled"] = fx["inv_id"] in restarted.unsettled_reservations
    p2r = v.commit_result(r_exec, restarted, inp["executor_cfg"], invocation_id=fx["inv_id"], grant_id=fx["cid"])
    out["restart_phase2"] = (p2r.verdict, p2r.refusal_code)
    rr = phase1(restarted)
    out["restart_retry"] = (rr.verdict, rr.refusal_code)
    return out


def main() -> int:
    base = load_base()
    defect = run(base, 214)
    control = run(base, 210)
    print("defect :", json.dumps(defect, sort_keys=True))
    print("control:", json.dumps(control, sort_keys=True))
    defect_ok = (
        defect.get("phase1") == ("ADMIT", None)
        and defect.get("res_lines") == 64
        and defect.get("res_bytes", CAP + 1) <= CAP
        and defect.get("receipt_bytes", CAP + 1) <= CAP
        and max(defect["grant_sizes"]) <= 131072
        and defect.get("settlement_bytes", 0) > CAP
        and defect.get("phase2_executed") == ("REFUSE", "WIRE_SIZE")
        and defect.get("unsettled_after_commit") is True
        and all(v_ == "REFUSE" and c_ == "WIRE_SIZE" for _, v_, c_ in defect.get("phase2_other", [("", "", "")]))
        and defect.get("retry") == ("UNCERTAIN", None)
        and defect.get("restart_continuity") is None
        and defect.get("restart_unsettled") is True
        and defect.get("restart_phase2") == ("REFUSE", "WIRE_SIZE")
        and defect.get("restart_retry") == ("UNCERTAIN", None)
    )
    control_ok = (
        control.get("phase1") == ("ADMIT", None)
        and control.get("res_lines") == 64
        and control.get("settlement_bytes", CAP + 1) <= CAP
        and control.get("phase2_executed") == ("ADMIT", None)
        and control.get("unsettled_after_commit") is False
    )
    print(f"defect_asserted={defect_ok} control_asserted={control_ok}")
    if defect_ok and control_ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
