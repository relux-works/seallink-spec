#!/usr/bin/env python3
"""D-20 — Indeterminate CAS outcome: one lost witness `advance` response permanently self-fences the executor
(no read-back / adopt path), and the only normative exit (start-anew) forgets every balance (chains into D-02).

Spec: SPEC-06:212 (only `advance(journal_id, token, pos, from_commit, to_commit)` mutates the witness), SPEC-06:213
("On any live transient CAS failure (fenced or unreadable witness), `staged_entry` MUST be discarded immediately"),
SPEC-06:214(4)(4) (Pending completion only for store.pos == witness.pos + 1, i.e. LOCAL ahead), (4)(6)
("witness_pos > store.pos -> unconditionally JOURNAL_FENCED"); OPEN-QUESTIONS.md OQ-003 (witness transport open).
Code: tools/seallink_verifier.py FencedJournal.append (CAS writes `ew["pos"]`, `ew["commitment"]` inside the try;
any exception -> `_staged_entry = None; raise`), check_continuity (no witness-ahead adoption), _append_journal_checked.

Model / fault injection (explicit): the external CAS witness is a remote service.  `LossyWitness` applies the
advance server-side and then the response is lost (timeout) — modelled as the witness raising RuntimeError
("unreadable witness") AFTER storing the new (pos, commitment).  This is the standard indeterminate-commit failure of
any networked CAS; the attacker is an on-path network adversary (or a plain network fault) — NO storage access.
Negative control: the identical request sequence with a reliable witness keeps the journal intact.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl, rm = U.sv, U.sl, U.rm
R = U.Result("D-20")
SCOPE = ("main", U.GENESIS_MAIN)


class LossyWitness(dict):
    """Remote CAS register: applies `advance` server-side; the next response can be dropped (indeterminate CAS)."""

    drop_next_response = False

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        if key == "commitment" and self.drop_next_response:
            self.drop_next_response = False
            raise RuntimeError("CAS advance response lost (timeout) - outcome unknown to the executor")


def witness(jid: str, token: int, cls=dict) -> dict:
    w = cls()
    w.update({"journal_id": jid, "network": SCOPE[0], "genesis": SCOPE[1], "pos": 0,
              "commitment": sl.journal_commit_init(jid, *SCOPE), "active_write_token": token})
    return w


def chain_later(base: dict, dt: int, dh: int) -> dict:
    c = copy.deepcopy(base)
    for k in ("now", "tip_header_time", "tip_median_time_past", "tip_first_sight", "clock_watermark"):
        c[k] = int(c[k]) + dt
    newh = c["tip_height"] + dh
    newhash = U.h32(f"d20-tip-{newh}")
    c.setdefault("blocks", {})[newhash] = newh
    rm.sync_chain_tip(c, newh, newhash)
    c.setdefault("block_times", {})[str(newh)] = c["tip_median_time_past"]
    return c


fx = U.base_inv_fx()
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "1", "resource": "mail/read", "unit": "calls", "window": "term"}]
U.reanchor_grant(fx, gp)
base = U.normalize_inputs(fx)
ch1 = base["chain"]
T1 = ch1["now"]
v = U.verifier()


def inv(label: str, iat: int, exp: int) -> dict:
    p = copy.deepcopy(base["invocation"]["payload"])
    p.update({"nonce": U.h32(label), "iat": iat, "exp": exp})
    return sl.sign_envelope(p, [fx["_keys"]["agent_req"]["sk"]])


def call(j, env, chain) -> tuple:
    i = copy.deepcopy(base)
    i["invocation"], i["chain"] = env, chain
    r = U.invoke(v, i, j)
    return (r.verdict, r.refusal_code)


def run(lossy: bool):
    jid = U.h32("d20-journal-" + ("lossy" if lossy else "reliable"))
    W = witness(jid, 1, LossyWitness)
    J = sv.FencedJournal(jid, external_witness=W, write_token=1, chain_scope=SCOPE)
    r1 = call(J, inv("d20-n1", T1 - 10, T1 + 290), ch1)             # grantee exhausts max=1
    r_ctl = call(J, inv("d20-n2", T1 - 8, T1 + 290), ch1)            # quota binds
    # next ordinary durable write (here a closure recorded by an authenticated request path) hits a lost response
    W.drop_next_response = lossy
    try:
        J.record_closure({"subject_id": U.h32("d20-other-grant"), "subject_kind": "grant"}, "SEAL_SPENT",
                         observed_at=T1, observed_height=ch1["tip_height"], spend_txid=U.h32("d20-spend"))
        w_err = None
    except RuntimeError as exc:
        w_err = str(exc)
    return J, W, r1, r_ctl, w_err


# Negative control: reliable witness
Jc, Wc, r1c, rctl_c, errc = run(False)
R.check("control: call#1 admitted, call#2 QUOTA_EXCEEDED", (r1c, rctl_c), (("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED")))
R.check("NEGATIVE CONTROL: reliable witness -> journal stays intact", (errc, Jc.check_continuity(), Wc["pos"] == Jc.pos), (None, None, True))

# Attack: one dropped CAS response
J, W, r1, rctl, err = run(True)
R.check("lossy run: call#1 admitted, call#2 QUOTA_EXCEEDED", (r1, rctl), (("ADMIT", None), ("REFUSE", "QUOTA_EXCEEDED")))
R.check("lost response surfaces as a refused write; staged entry discarded", (err is not None, J._staged_entry, J.pos), (True, None, W["pos"] - 1))
R.check("EXPLOIT: witness now one ahead of the intact store -> permanent JOURNAL_FENCED", J.check_continuity(), "JOURNAL_FENCED")
R.check("every later request refused (no read-back / adopt path)", call(J, inv("d20-n3", T1 - 2, T1 + 290), ch1), ("REFUSE", "JOURNAL_FENCED"))
Jre = sv.FencedJournal.replay_persisted_entries(J.journal_id, copy.deepcopy(J.entries), chain_scope=SCOPE, receipt_store={}, external_witness=W, write_token=1)
R.check("restart replay of the intact store is still fenced", Jre.check_continuity(), "JOURNAL_FENCED")

# The only normative exit: attended start-anew (D-02) -> the exhausted grantee is admitted again
ch2 = chain_later(ch1, 3 * 3600, 18)
jid2 = U.h32("d20-journal-startanew")
J2 = sv.FencedJournal(jid2, external_witness=witness(jid2, 2), write_token=2, chain_scope=SCOPE)
J2.append("recovery", {"fenced_at": T1 + 30, "prev_write_token": 1, "new_write_token": 2, "boundary_height": ch2["tip_height"],
                       "boundary_header_time": ch2["tip_median_time_past"]}, chain=sv.ChainView(ch2))
T2 = ch2["now"]
R.check("ESCALATION: after forced start-anew the exhausted max=1 quota admits again",
        call(J2, inv("d20-n4", T2 - 5, T2 + 290), ch2), ("ADMIT", None))

R.finish("CLASS I MEDIUM CONFIRMED")
