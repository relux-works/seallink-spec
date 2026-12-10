"""PoC X2-02: F-31(b) residual — a session opened with `quotas = [<the only quota key the grant offers>, max 1]`
admits unbounded bearer uses whenever the use matches a quota-free capability and the session quota is not
"applicable" under the D25 rule of SPEC-06:191: (V1) the 3-tuple is quoted only by a different-action capability
(even with resource == target); (V5) a same-action sibling's quota uses a non-target resource.
The published F-31(b) vector (cap[1] quota-free, sibling quota on resource == target) is the control.
Usage: python poc_session_quota_applicability_bypass.py [checkout]
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X
import x2build as B

T = "mailbox:id/alice:work"


def main():
    X.mods()
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "does NOT appear exclusively on capabilities for a **different** action", 200))
    q = lambda r, m: {"kind": "seallink/count", "max": str(m), "resource": r, "unit": "count", "window": "term"}
    # control (= d25-fix08-h17-f31b vector shape)
    caps = [{"action": "mail/read", "quotas": [q(T, 5)], "target": T, "where": {"folder": {"eq": "Work"}}}, {"action": "mail/read", "target": T, "where": {"folder": {"eq": "Inbox"}}}]
    ctl = X.run(B.bearer_mail_read_case("x2-02-ctl", caps, [q(T, 1)], [("Inbox", "ADMIT", None), ("Inbox", "REFUSE", "QUOTA_EXCEEDED")]))
    print(f"control (F-31(b) vector shape): use 1 ADMIT, use 2 QUOTA_EXCEEDED -> {ctl}")
    # V1: other-action-only quota on resource == target
    caps1 = [{"action": "mail/read", "target": T}, {"action": "mail/list", "quotas": [q(T, 100)], "target": T}]
    v1 = X.run(B.bearer_mail_read_case("x2-02-v1", caps1, [q(T, 1)], [("Inbox", "ADMIT", None)] * 5))
    print(f"V1 session quotas=[count on target, max 1]; grant caps = [mail/read quota-free, mail/list quota on target]: 5 mail/read uses all ADMIT -> {v1}")
    # V5: same-action sibling quota on a non-target resource
    R = "mailbox:id/alice:all"
    caps5 = [{"action": "mail/read", "quotas": [q(R, 5)], "target": T, "where": {"folder": {"eq": "Work"}}}, {"action": "mail/read", "target": T, "where": {"folder": {"eq": "Inbox"}}}]
    v5 = X.run(B.bearer_mail_read_case("x2-02-v5", caps5, [q(R, 1)], [("Work", "ADMIT", None)] + [("Inbox", "ADMIT", None)] * 4))
    print(f"V5 session quotas=[count on {R}, max 1]; same-action sibling quotes it: 1 Work + 4 Inbox uses all ADMIT -> {v5}")
    v5b = X.run(B.bearer_mail_read_case("x2-02-v5b", caps5, [q(R, 1)], [("Work", "ADMIT", None), ("Work", "REFUSE", "QUOTA_EXCEEDED")]))
    print(f"V5 sanity: the same session quota DOES bind Work uses (2nd Work use QUOTA_EXCEEDED) -> {v5b}")
    ok = ctl == ("ADMIT", None) and v1 == ("ADMIT", None) and v5 == ("ADMIT", None) and v5b == ("ADMIT", None)
    X.result(ok, "session.quotas max=1 is exceeded 5x (V1 other-action quota on the target; V5 same-action sibling quota on a non-target resource) while the published F-31(b) shape refuses")


X.main_guard(main)
