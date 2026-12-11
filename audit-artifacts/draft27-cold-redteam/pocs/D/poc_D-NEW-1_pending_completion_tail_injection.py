#!/usr/bin/env python3
"""D-NEW-1 — "Pending" 1-entry crash completion adopts ANY hash-consistent tail entry: a local-store writer can inject
one arbitrary journal entry per restart (undetected by the external CAS witness), e.g. a forged `session-state(open)`
that mints a bearer token for someone else's grant.

Spec: SPEC-06:203 — Pending catch-up "completes only a locally staged entry from a prior authenticated operation after
cryptographically verifying journal_commit_step(witness_commitment, entries[-1]) == store.commitment"; SPEC-06:214
rule (4)(4) (same check); SPEC-06:219 — persisted entries failing validation indicate "corrupted/tampered durable
storage" -> JOURNAL_LOST (D23-FIX-14).  But c(n) = H_tag("seallink-journal-step/1", c(n-1) || JCS(entry)) is a keyless
public function: the check proves hash-chain consistency, not that the entry came from an authenticated operation.
SPEC-06:189 per-use bearer checks never re-verify the opener's SessionOpen signature (only journal state + seals).
Code: tools/seallink_verifier.py:1497-1510 (check_continuity Pending completion advances the external witness),
:1424-1446 (replay_persisted_entries), :22612-22631 (bearer lookup purely by sha256(token) in journal.sessions).

Threat model (stated): attacker can WRITE the executor's local journal store (the same storage-domain attacker the
external witness exists to defeat — a rollback is already a write) and can wait for / induce a process restart; it
cannot touch the external witness and holds no executor or recipient key.  It knows the victim grant envelope
(grants are recipient-bound, not secret).
Negative controls: (a) the attacker token is refused before the injection; (b) tampering with an already-witnessed
entry is detected (JOURNAL_LOST); (c) injecting two entries is detected (only one slips through per restart).
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv, sl = U.sv, U.sl
R = U.Result("D-NEW-1")
SCOPE = ("main", U.GENESIS_MAIN)

case = U.H.case("d17-mut-bearer-session-nbh-eq-recent-admit")   # published ADMIT bearer-session vector (fixture source)
inp = case["inputs"]
seed = list(inp["journal"]["sessions"].values())[0]               # the victim grant's legitimate session shape
v = U.verifier(enabled_modules=["core", "bearer-sessions"])


def bearer(j, token: str) -> tuple:
    r = v.verify_bearer_session(
        token, inp["slot_binding"], sv.ChainView(inp["chain"]), j,
        grant_env=inp.get("grant_env"), parent_grant_env=inp.get("parent_grant_env"), contract_env=inp.get("contract_env"),
        framework_contract_env=inp.get("framework_contract_env"), origin_bundle=inp.get("origin_bundle"),
        origin_bundles_by_oid=inp.get("origin_bundles_by_oid"), presented_manifests=inp.get("manifests"),
        action=inp.get("action"), target=inp.get("target"), arguments=inp.get("arguments"),
        actual_message_meta=inp.get("actual_message_meta"), executor_cfg=inp.get("executor_cfg"))
    return (r.verdict, r.refusal_code)


def restart(jid: str, persisted: list, W: dict):
    return sv.FencedJournal.replay_persisted_entries(jid, persisted, chain_scope=SCOPE, receipt_store={}, external_witness=W,
                                                     write_token=1, enabled_modules=v.enabled_modules)


def fresh_executor(tag: str):
    jid = U.h32("dnew1-" + tag)
    W = {"journal_id": jid, "network": SCOPE[0], "genesis": SCOPE[1], "pos": 0,
         "commitment": sl.journal_commit_init(jid, *SCOPE), "active_write_token": 1}
    J = sv.FencedJournal(jid, external_witness=W, write_token=1, chain_scope=SCOPE, enabled_modules=v.enabled_modules)
    J.append("nonce", {"expires_at": 1795220600, "invocation_id": U.h32("dnew1-legit-inv"), "nonce": U.h32("dnew1-legit-n"), "scope": "invocation"})
    return jid, W, J


atk_token = U.h32("dnew1-attacker-chosen-token")
sid = U.h32("dnew1-forged-session")


def forged_open(after_pos: int, after_commit: str, jid: str, label: str) -> dict:
    s = U.h32(label)
    body = {"session_id": s, "grant_id": seed["grant_id"], "slot_binding": seed["slot_binding"], "op": "open", "request_id": s,
            "nonce": U.h32(label + "-n"), "expires_at": seed["exp"], "recorded_at": seed["recorded_at"],
            "token_sha256": sl.sha256(atk_token.encode()).hex(), "proof_path": seed["proof_path"], "quotas": [],
            "root_recent_height": seed["root_recent_height"]}
    return {"body": body, "journal_id": jid, "kind": "session-state", "pos": after_pos + 1, "prev_commitment": after_commit,
            "type": "seallink-journal-entry/1"}


R.check("sanity: published vector admits its own legitimate session", U.H.run(copy.deepcopy(case)), ("ADMIT", None))

# ---- Exploit: inject ONE forged tail entry, then restart ----
jid, W, J = fresh_executor("exploit")
R.check("NEGATIVE CONTROL (a): attacker token refused before injection", bearer(J, atk_token), ("REFUSE", "SESSION_INVALID"))
persisted = json.loads(json.dumps(J.entries)) + [forged_open(J.pos, J.commitment, jid, "dnew1-forged")]
w_before = W["pos"]
Jr = restart(jid, persisted, W)
R.check("restart: forged tail adopted as a 'Pending' entry, witness advanced, journal Intact",
        (Jr.check_continuity(), W["pos"], Jr.pos), (None, w_before + 1, w_before + 1))
R.check("EXPLOIT: attacker-chosen bearer token now exercises the victim grant", bearer(Jr, atk_token), ("ADMIT", None))

# ---- Negative control (b): tampering with an already-witnessed entry is detected ----
jid_b, W_b, J_b = fresh_executor("tamper-mid")
tampered = json.loads(json.dumps(J_b.entries))
tampered[0]["body"]["nonce"] = U.h32("dnew1-tampered")
R.check("NEGATIVE CONTROL (b): modifying a witnessed entry -> JOURNAL_LOST", restart(jid_b, tampered, W_b).check_continuity(), "JOURNAL_LOST")

# ---- Negative control (c): two injected entries are detected ----
jid_c, W_c, J_c = fresh_executor("two")
e1 = forged_open(J_c.pos, J_c.commitment, jid_c, "dnew1-f1")
c1 = sl.journal_commit_step(J_c.commitment, e1)
e2 = forged_open(J_c.pos + 1, c1, jid_c, "dnew1-f2")
R.check("NEGATIVE CONTROL (c): two injected tail entries -> JOURNAL_LOST",
        restart(jid_c, json.loads(json.dumps(J_c.entries)) + [e1, e2], W_c).check_continuity(), "JOURNAL_LOST")

R.finish("CLASS I MEDIUM CONFIRMED")
