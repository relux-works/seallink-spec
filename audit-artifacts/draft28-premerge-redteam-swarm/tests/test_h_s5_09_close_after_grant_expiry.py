"""H-S5-09 -- Badge I, tier-2: a fresh bearer-session `close` on an expired session is refused once the
backing grant's calendar window has also closed, although SPEC-06 says such a close MUST return ADMIT.

Statement. SPEC-06 §5.1 says a fresh `op = "close"` on an expired but still recorded, non-closed session
"is an idempotent halt and MUST return `ADMIT` after authentication" (SPEC-06:193). The same section also
runs "Full §4 backing-grant chain verification" for every op (SPEC-06:190). It exempts `close` only from the
session-level `exp <= not_after_unix` test (SPEC-06:190(6)(a)). It does not exempt `close` from the Step 10a
calendar cutoff `decision_now < not_after_unix` (SPEC-06:164). SPEC-06:37 lets a session expire exactly at
the grant's `not_after_unix`. So after that instant the session is expired and the grant window is closed.
The two rules then give different verdicts. The reference applies Step 10a to the close and refuses
GRANT_WINDOW_CLOSED with zero writes, although SPEC-06:193 requires ADMIT. No published vector covers a close
after the grant's window has closed. The published close-after-expiry vectors (d24-fix12-m10-*,
d28-close-without-quotas) use grants without `not_after_unix`. The refusal is fail-closed: the session stays
recorded as non-closed until it is closed by other means.

Rulebook: spec/SPEC-06-grants-and-delegation.md:193 (MUST return ADMIT after authentication),
:190 (Full §4 backing-grant chain verification; close exempt only from (a)), :164 (Step 10a calendar
cutoff -> GRANT_WINDOW_CLOSED), :37 (session.exp <= grant.not_after_unix).
Code: tools/seallink_verifier.py:22264-22269 (only the close request's own [iat, exp) is checked, not the
session's expiry), :22413-22434 (close runs _verify_backing_grant_chain like open/extend),
:21780-21784 (Step 10a refuses GRANT_WINDOW_CLOSED when decision_now >= not_after_unix; no op exemption).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl

SPEC06 = "spec/SPEC-06-grants-and-delegation.md"
h.assert_text(SPEC06, 193, "MUST return `ADMIT` after authentication")
h.assert_text(SPEC06, 190, "Full `§4` backing-grant chain verification")
h.assert_text(SPEC06, 190, '`op == "close"` is explicitly exempt')
h.assert_text(SPEC06, 164, "optional calendar cutoff `decision_now < not_after_unix` (`GRANT_WINDOW_CLOSED`)")
h.assert_text(SPEC06, 37, "enforcing `session.exp <= grant.not_after_unix` in bearer sessions")

BASE_ID = "d16-bnd-session-grant-not-after-unix-exact-eq-refuse"
base = h.find_case(BASE_ID)
open_step = copy.deepcopy(base["inputs"]["steps"][0])
assert open_step["kind"] == "session_open" and open_step["want_verdict"] == "ADMIT"
open_p = open_step["session_open"]["payload"]
grant_p = open_step["bundle"]["grants"][0]["payload"]
NAU = grant_p["not_after_unix"]
# The session expires exactly when the backing grant's calendar window closes (allowed by SPEC-06:37).
assert open_p["op"] == "open" and open_p["exp"] == NAU

recipient_sk = sl.deterministic_privkey("matrix:agent-req")
assert sl.xonly_pubkey(recipient_sk) == grant_p["recipient"]["key"]


def close_step(label: str, now: int, want_verdict: str, want_refusal: str | None) -> dict:
    """A recipient-signed fresh close for the opened session, evaluated at decision time `now`."""
    chain = copy.deepcopy(open_step["chain"])
    chain["now"] = now
    chain["tip_header_time"] = now - 60
    chain["tip_first_sight"] = now - 60
    cp = {k: v for k, v in open_p.items() if k != "quotas"}
    cp.update(
        op="close",
        session_id=sl.object_id(open_p),
        nonce=sl.sha256(f"h-s5-09:{label}".encode()).hex(),
        iat=now - 5,
        exp=now + 600,
    )
    step = {
        "kind": "session_open",
        "label": label,
        "chain": chain,
        "bundle": open_step["bundle"],
        "session_open": sl.sign_envelope(cp, [recipient_sk]),
        "want_verdict": want_verdict,
        "expect_zero_writes": want_verdict != "ADMIT",
    }
    if want_refusal is not None:
        step["want_refusal"] = want_refusal
    return step


def lifecycle(close: dict) -> dict:
    case = copy.deepcopy(base)
    case["inputs"]["steps"] = [copy.deepcopy(open_step), close]
    return case


# DEMONSTRATION: close at NAU + 90 (session expired, grant window closed). SPEC-06:193 requires ADMIT.
# A runner step asserting ADMIT reports the reference's actual result.
got_spec = h.run_case(lifecycle(close_step("close-after-expiry", NAU + 90, "ADMIT", None)))
h.check(
    got_spec == ("REFUSE", "SESSION_STEP_MISMATCH:close-after-expiry:('REFUSE', 'GRANT_WINDOW_CLOSED')"),
    "DEMONSTRATION",
    f"fresh close on expired session after grant not_after_unix -> reference {got_spec} (SPEC-06:193 requires ADMIT)",
)
# The same step pinned to the observed refusal passes and writes zero journal entries.
got_ref = h.run_case(lifecycle(close_step("close-after-expiry", NAU + 90, "REFUSE", "GRANT_WINDOW_CLOSED")))
h.check(got_ref == ("ADMIT", None), "DEMONSTRATION", "reference: REFUSE GRANT_WINDOW_CLOSED with zero writes")

# CONTROL 1: the same signed close shape while the grant window is still open -> ADMIT.
got_live = h.run_case(lifecycle(close_step("close-before-expiry", NAU - 10, "ADMIT", None)))
h.check(got_live == ("ADMIT", None), "CONTROL", "close before grant not_after_unix admits")
# CONTROL 2: published expired-session close with a live (no not_after_unix) grant still admits.
got_pub = h.run_case(h.find_case("d28-close-without-quotas"))
h.check(got_pub == ("ADMIT", None), "CONTROL", "d28-close-without-quotas (expired session, live grant) admits")

h.done("H-S5-09")
