#!/usr/bin/env python3
"""D-02 — Attended "start-anew" recovery forgets settled usage: budget double-spend after a store rollback.

Threat model (stated trust assumptions):
  * Infra/backup-level attacker (or an accidental restore) can roll the executor's LOCAL journal store back to an
    older snapshot, but CANNOT touch the external CAS witness (SPEC-06 §6(2): "stored strictly outside the local
    store's backup domain").  The attacker colludes with (or is simply exploited by) grantee G.
  * The operator is honest and follows the ONLY normative way back to service: attended start-anew recovery
    (SPEC-06 §6(5)): a `recovery` entry with fenced_at / new_write_token / confirmed boundary block.

Model (driven through the UNMODIFIED reference, tools/seallink_verifier.py):
  1. Journal J1 (journal_id A) with external witness W1.  Grant: mail/read with quota
     {seallink/count, calls, term, max "2"}.  G spends both units; the 3rd call is refused QUOTA_EXCEEDED (control).
  2. Local store restored to a snapshot taken after call #1 (witness W1 NOT rolled back).
     FencedJournal.replay_persisted_entries(snapshot, external_witness=W1) -> check_continuity() == JOURNAL_FENCED,
     every request refuses JOURNAL_FENCED, and append("recovery") on that journal refuses JOURNAL_FENCED
     (witness_pos > store.pos is unconditional, SPEC-06 §6(2)/(4)(6)) -> in-place recovery is impossible.
  3. Start-anew exactly as the reference's own vector `d19-dec8a-recovery-cutoff-iat-exact-admit` models it:
     fresh journal_id B + fresh witness register + live append("recovery") whose boundary block is authenticated
     against ChainView (boundary_header_time > fenced_at + 7200).
     Variant A: empty new journal.  Variant B: new journal seeded with the restored snapshot's balances (used=1).
  4. Post-recovery: replay of the pre-crash invocation #2 is refused INVOKE_REPLAY (cutoff works), but FRESH
     invocations under the same grant are ADMITTED against the forgotten balance -> total admitted calls > max.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl, rm = U.sv, U.sl, U.rm
R = U.Result("D-02")
SCOPE = ("main", U.GENESIS_MAIN)


def witness(jid: str, token: int) -> dict:
    return {"journal_id": jid, "network": SCOPE[0], "genesis": SCOPE[1], "pos": 0,
            "commitment": sl.journal_commit_init(jid, *SCOPE), "active_write_token": token}


def chain_later(base: dict, dt: int, dh: int) -> dict:
    """Same ChainView advanced by dh blocks / dt seconds (block_times hold BIP-113 MTP values, as the reference checks)."""
    c = copy.deepcopy(base)
    for k in ("now", "tip_header_time", "tip_median_time_past", "tip_first_sight", "clock_watermark"):
        c[k] = int(c[k]) + dt
    newh = c["tip_height"] + dh
    newhash = U.h32(f"d02-tip-{newh}")
    c.setdefault("blocks", {})[newhash] = newh
    rm.sync_chain_tip(c, newh, newhash)
    c.setdefault("block_times", {})[str(newh)] = c["tip_median_time_past"]
    return c


fx = U.base_inv_fx()
gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
MAX = 2
gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": str(MAX), "resource": "mail/read", "unit": "calls", "window": "term"}]
U.reanchor_grant(fx, gp)
base = U.normalize_inputs(fx)
chain1 = base["chain"]
agent_sk = fx["_keys"]["agent_req"]["sk"]
v = U.verifier()


def inv(nonce_label: str, iat: int, exp: int) -> dict:
    p = copy.deepcopy(base["invocation"]["payload"])
    p.update({"nonce": U.h32(nonce_label), "iat": iat, "exp": exp})
    return sl.sign_envelope(p, [agent_sk])


def call(j, env, chain) -> tuple:
    i = copy.deepcopy(base)
    i["invocation"], i["chain"] = env, chain
    r = U.invoke(v, i, j)
    return (r.verdict, r.refusal_code)


# ---------------- Epoch 1: honest metering on J1 + external witness W1 ----------------
T1 = chain1["now"]
jidA = U.h32("d02-journal-A")
W1 = witness(jidA, 1)
J1 = sv.FencedJournal(jidA, external_witness=W1, write_token=1, chain_scope=SCOPE, enabled_modules=v.enabled_modules)
admitted = 0
r = call(J1, inv("d02-n1", T1 - 10, T1 + 290), chain1)
R.check("epoch1 call#1 admitted", r, ("ADMIT", None))
admitted += r[0] == "ADMIT"
snapshot = json.loads(json.dumps(J1.entries))            # backup taken here (used = 1)
snapshot_store = json.loads(json.dumps(J1.receipt_store))
inv2 = inv("d02-n2", T1 - 5, T1 + 86400)   # long-lived (exp - iat is unbounded) so it is still presentable later
r = call(J1, inv2, chain1)
R.check("epoch1 call#2 admitted", r, ("ADMIT", None))
admitted += r[0] == "ADMIT"
R.check("NEGATIVE CONTROL: epoch1 call#3 refused (quota binds without rollback)", call(J1, inv("d02-n3", T1 - 1, T1 + 299), chain1), ("REFUSE", "QUOTA_EXCEEDED"))
R.note(f"external witness W1 at pos {W1['pos']} after epoch 1")

# ---------------- Rollback of the local store (witness untouched) ----------------
J1r = sv.FencedJournal.replay_persisted_entries(jidA, snapshot, chain_scope=SCOPE, receipt_store=snapshot_store,
                                                external_witness=W1, write_token=1, enabled_modules=v.enabled_modules)
R.check("rollback detected: restored store continuity", J1r.check_continuity(), "JOURNAL_FENCED")
R.check("restored store refuses requests", call(J1r, inv("d02-n3b", T1, T1 + 300), chain1), ("REFUSE", "JOURNAL_FENCED"))
try:
    J1r.append("recovery", {"fenced_at": T1 + 60, "prev_write_token": 1, "new_write_token": 2,
                            "boundary_height": chain1["tip_height"], "boundary_header_time": chain1["tip_median_time_past"]},
               chain=sv.ChainView(chain1))
    inplace = "APPENDED"
except Exception as exc:  # noqa: BLE001
    inplace = str(exc)
R.check("in-place recovery on the rolled-back journal is impossible", inplace, "JOURNAL_FENCED")

# ---------------- Attended start-anew recovery (honest operator, >2 h later) ----------------
T_fenced = T1 + 60                      # honest detection time
chain2 = chain_later(chain1, 3 * 3600, 18)
T2 = chain2["now"]
rec_body = {"fenced_at": T_fenced, "prev_write_token": 1, "new_write_token": 2,
            "boundary_height": chain2["tip_height"], "boundary_header_time": chain2["tip_median_time_past"]}


def start_anew(label: str, seed_quotas: list | None):
    jid = U.h32(f"d02-journal-{label}")
    cfg = {"journal_id": jid, "chain_scope": list(SCOPE), "external_witness": witness(jid, 2), "write_token": 2}
    if seed_quotas is not None:
        cfg["quotas_used"] = seed_quotas
    j = U.journal(v, cfg)
    j.append("recovery", rec_body, chain=sv.ChainView(chain2))   # live append, boundary authenticated on ChainView
    return j


for label, seed in (("A-empty", None),
                    ("B-seeded-from-restored-snapshot", [{"scope": k[0], "quota_key": list(k[1]), "bucket_id": k[2], "used": n}
                                                          for k, n in J1r.quotas_used.items()])):
    J2 = start_anew(label, seed)
    R.check(f"[{label}] recovery cleared & journal intact", (J2.recovery_boundary_cleared, J2.check_continuity()), (True, None))
    R.check(f"[{label}] pre-crash invocation #2 replay refused by iat cutoff", call(J2, inv2, chain2), ("REFUSE", "INVOKE_REPLAY"))
    extra = 0
    for n in range(MAX + 1):
        r = call(J2, inv(f"d02-{label}-fresh-{n}", T2 - 5 + n, T2 + 295), chain2)
        if r[0] == "ADMIT":
            extra += 1
        else:
            R.note(f"[{label}] fresh call #{n + 1} -> {r}")
            break
    total = admitted + extra
    R.note(f"[{label}] admitted before rollback={admitted}, after start-anew={extra}, total={total}, grant max={MAX}")
    R.check(f"[{label}] EXPLOIT: total admitted calls exceed the term quota", total > MAX, True)

R.finish("CLASS I HIGH CONFIRMED")
