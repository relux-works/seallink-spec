"""PoC X2-01: the D25-FIX-08 / FORK #4 zero-debit `agent/session` `halt` anti-flood cap exists only on the
`admit_and_reserve` (invocation) path; through a bearer session (`agent/session` has allows_bearer_session = true)
every halt is admitted and appends one `session-use` entry with all-zero debits, without limit.

Text: SPEC-06:69 / PROFILE-agent-v1:107 cap zero-debit halts "counted directly from existing FencedJournal
`reservation` entries"; SPEC-06:191 (bearer use) debits `session-use` and has no halt cap.
Usage: python poc_bearer_halt_flood_uncapped.py [checkout]
"""
import copy, os, sys
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X
import x2build as B

T = "station:id/station-a:slot1"
N = 12


def main():
    bss, sv, sl, rm = X.mods()
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "capping total zero-debit `agent/session` `op == \"halt\"` reservations", 120))
    print(X.quote("profiles/PROFILE-agent-v1.md", "counted directly from `FencedJournal` `reservation` entries", 120))
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "by appending ONE durable **`session-use`** `JournalEntry`", 160))
    quotas = [{"kind": "seallink/count", "max": "2", "resource": T, "unit": "starts", "window": "term"},
              {"kind": "seallink/duration", "max": "86400", "resource": T, "unit": "seconds", "window": "term"}]
    # (1) control: invocation path (admit_and_reserve) -> 3rd halt refused QUOTA_EXCEEDED (cap = max(1, 2) = 2)
    fx = B.mk_session_op_fx("x2-01-inv", quotas)
    steps = [B.inv_step(fx, B.sign_sess_inv(fx, "halt", f"x2-01-h{i}"), f"halt-{i}") for i in range(3)]
    steps[2]["want_verdict"], steps[2]["want_refusal"] = "REFUSE", "QUOTA_EXCEEDED"
    c_inv = B.mk_case("x2-01-invocation-halt-cap", "multi_step_journal", {"journal": {"chain_scope": ["main", rm.GENESIS_MAIN], "journal_id": rm._h32("x2-01-ji")}, "steps": steps})
    r_inv = X.run(c_inv)
    print(f"(1) invocation path, starts max=2: halts 1,2 ADMIT, halt 3 REFUSE QUOTA_EXCEEDED -> runner {r_inv}")
    # (2) bearer session path on the same capability: open once, then N halts
    fx2 = B.mk_session_op_fx("x2-01-bs", quotas)
    now = fx2["chain"]["now"]
    ip = fx2["invocation"]["payload"]
    so = sl.sign_envelope({"executor": ip["executor"], "exp": now + 1200, "genesis": rm.GENESIS_MAIN, "iat": now, "network": "main",
                           "nonce": rm._h32("x2-01-o"), "op": "open", "proof_path": ip["proof_path"],
                           "quotas": [{"kind": "seallink/count", "max": "2", "resource": T, "unit": "starts", "window": "term"}],
                           "slot_binding": "slot-x2-01", "type": "seallink-session-open/1"}, [fx2["_keys"]["agent_req"]["sk"]])
    st2 = [{"bundle": fx2["bundle"], "chain": copy.deepcopy(fx2["chain"]), "expect_bearer_token": True, "kind": "session_open", "label": "open", "session_open": so, "want_verdict": "ADMIT"}]
    for i in range(N):
        st2.append({"action": "agent/session", "arguments": {"config_sha256": fx2["_cfg_h"], "op": "halt", "session_slot": "slot1"},
                    "chain": copy.deepcopy(fx2["chain"]), "grant_env": fx2["bundle"]["grants"][0], "contract_env": fx2["bundle"]["contract"],
                    "disclosed_clauses": fx2["bundle"]["disclosed_clauses"], "kind": "bearer_session", "label": f"halt-{i}",
                    "slot_binding": "slot-x2-01", "target": T, "token": "__FROM_OPEN__", "want_verdict": "ADMIT"})
    c_bs = B.mk_case("x2-01-bearer-halt-flood", "session_lifecycle", {"executor_cfg": fx2["executor_cfg"], "journal": {"journal_id": rm._h32("x2-01-jb")}, "steps": st2}, module="bearer-sessions")
    with X.AppendTap() as tap:
        r_bs = X.run(c_bs)
    kinds = Counter(k for k, s, st in tap.calls)
    print(f"(2) bearer path, same capability, {N} halts all wanting ADMIT -> runner {r_bs}; journal appends: {dict(kinds)}")
    ok = r_inv == ("ADMIT", None) and r_bs == ("ADMIT", None) and kinds.get("session-use", 0) == N
    X.result(ok, f"FORK #4 halt cap = 2 on the invocation path, but {N}/{N} zero-debit bearer-session halts ADMIT with {kinds.get('session-use', 0)} session-use writes (uncapped)")


X.main_guard(main)
