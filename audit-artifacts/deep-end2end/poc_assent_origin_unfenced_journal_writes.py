#!/usr/bin/env python3
"""PoC — verify_assent / verify_origin_and_status write durable closures without the FencedJournal gate.

SPEC-06 §6 (and every other stateful entrypoint) runs `_check_journal` = bind_chain(network, genesis) + check_continuity()
BEFORE reading or mutating journal state (JOURNAL_LOST / JOURNAL_FENCED / CHAIN_MISMATCH, zero writes).
verify_assent (seallink_verifier.py:5678) and verify_origin_and_status (:3840) never call it, yet they persist closures:
  * :4091 SUBJECT_ENDED, :5346 guardian-slot SEAL_SPENT (verify_origin_and_status, bare journal.record_closure)
  * CRED_ISSUER_CLOSED via verify_issuer_role_at_height(..., journal=journal) reached from verify_assent
Consequences shown below on shipped vectors:
  (a) a journal FENCED by a newer writer (external CAS witness token moved) -> uncaught PermissionError (crash) instead of a
      clean JOURNAL_FENCED refusal; (b) a journal bound to ANOTHER (network, genesis) partition silently receives the
      closure (B-09 partitioning bypassed); (c) a journal in JOURNAL_LOST state (witness unreadable) is still written.
Control: the same journals passed to verify_invocation refuse JOURNAL_FENCED / CHAIN_MISMATCH / JOURNAL_LOST with 0 writes.

usage: python3 -I poc_assent_origin_unfenced_journal_writes.py <seallink-spec checkout>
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
JID = "77" * 32


def journals() -> dict:
    fenced_w = {"journal_id": JID, "pos": 0, "commitment": sv.sl.journal_commit_init(JID), "active_write_token": 2}  # newer writer = token 2
    return {
        "fenced (CAS token moved to 2)": sv.FencedJournal(JID, external_witness=fenced_w, write_token=1),
        "other partition (regtest)": sv.FencedJournal(JID, chain_scope=("regtest", "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")),
        "lost (witness unreadable)": (lambda j: (setattr(j, "witness_readable", False), j)[1])(sv.FencedJournal(JID)),
    }


def run_assent(case_id: str, j: sv.FencedJournal) -> str:
    inp = copy.deepcopy(cases[case_id]["inputs"])
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))
    try:
        r = v.verify_assent(inp["assent"], inp["contract"], inp.get("origin_bundle"), sv.ChainView(inp["chain"]),
                            anchor_height=inp.get("anchor_height"), anchor_time=inp.get("anchor_time"),
                            contract_anchor_txid=inp.get("contract_anchor_txid"), assent_anchor_txid=inp.get("assent_anchor_txid"),
                            assent_batch_proof=inp.get("assent_batch_proof"), journal=j)
        out = f"{r.verdict} {r.refusal_code}"
    except Exception as exc:  # noqa: BLE001
        out = f"UNCAUGHT {type(exc).__name__}({exc})"
    return out + f" | closures written: {[c['cause'] for c in {id(x): x for x in j.closures.values()}.values()]}"


def run_origin(case_id: str, j: sv.FencedJournal) -> str:
    inp = copy.deepcopy(cases[case_id]["inputs"])
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))
    try:
        st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=j)
        out = f"REFUSE {err}" if err else "ADMIT"
    except Exception as exc:  # noqa: BLE001
        out = f"UNCAUGHT {type(exc).__name__}({exc})"
    return out + f" | closures written: {[c['cause'] for c in {id(x): x for x in j.closures.values()}.values()]}"


def run_invocation(j: sv.FencedJournal) -> str:
    c = cases["d7-b01-control-owner-mailbox-admit"]
    inp = copy.deepcopy(c["inputs"])
    v = sv.Tier1Verifier()
    n0 = len(j.entries)
    r = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
                            actual_message_meta=inp.get("actual_message_meta"))
    return f"{r.verdict} {r.refusal_code} | writes: {len(j.entries) - n0}"


A = "d10-a17-live-ward-assent-0x0b-compromised-refuse"
O = "d7-bnd-status-spend-depth-eq-2-subject-ended"
outs: list = []
print(f"[assent] {A} (shipped: {cases[A]['expected_refusal']})")
for lbl, j in journals().items():
    outs.append(run_assent(A, j))
    print(f"   journal {lbl:<32}: {outs[-1]}")
print(f"[origin_status] {O} (shipped: {cases[O]['expected_refusal']})")
for lbl, j in journals().items():
    outs.append(run_origin(O, j))
    print(f"   journal {lbl:<32}: {outs[-1]}")
ctl: list = []
print("[control] verify_invocation with the same journals")
for lbl, j in journals().items():
    ctl.append(run_invocation(j))
    print(f"   journal {lbl:<32}: {ctl[-1]}")
bad = sum(("UNCAUGHT" in o) or ("closures written: []" not in o) for o in outs)
ok_ctl = all("writes: 0" in c and c.startswith("REFUSE") for c in ctl)
print(f"\nRESULT: {'CONFIRMED' if bad == 6 and ok_ctl else 'NOT REPRODUCED'} — {bad}/6 unfenced outcomes (crash or durable write) vs "
      f"{'clean JOURNAL_* / CHAIN_MISMATCH refusals' if ok_ctl else 'unexpected control'} on verify_invocation")
