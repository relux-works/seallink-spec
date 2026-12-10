"""PoC X2-07 (d): SPEC-06:152 step 7c orders the live `0x0b` check (CRED_ISSUER_CLOSED, a closure-creating code) BEFORE
"verify issuer.role_policy matches link.grant and equals root_grant.signatures.policy (WIRE_SIGNATURE)", and nothing
earlier in SPEC-06 §4 binds a root grant's signatures.policy to issuer.role_policy. Two-fault probe on
d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed: the root grant re-signed by an unrelated key (policy !=
issuer.role_policy) while the issuer's link.grant is 0x0b-compromised. Text-literal: CRED_ISSUER_CLOSED (+ a durable
role closure written for an unauthenticated grant, contradicting SPEC-06:200); reference: WIRE_SIGNATURE, 0 writes
(the SPEC-05:121 6f-before-6g order of D25-FIX-14 / H20, which SPEC-06 §4 7c does not follow).
Usage: python poc_spec06_7c_0x0b_before_signature.py [checkout]
"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X

BASE = "d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed"


def main():
    bss, sv, sl, rm = X.mods()
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "7c. For autonomous issuers: verify live `0x0b` compromise status", 420))
    print(X.quote("spec/SPEC-06-grants-and-delegation.md", "6c. Closed issuer role", 120))
    print(X.quote("registry/refusal-codes.json", '"CRED_ISSUER_CLOSED"', 200))
    base = X.case(BASE)
    with X.AppendTap() as t0:
        r0 = X.run(base)
    print(f"single fault (genuine grant, issuer 0x0b-compromised): {r0}; journal appends {[k for k, *_ in t0.calls]}")
    att = rm._kp("x2-07-attacker")
    c = copy.deepcopy(base)
    c["inputs"]["bundle"]["grants"][0] = sl.sign_envelope(base["inputs"]["bundle"]["grants"][0]["payload"], [att["sk"]])
    with X.AppendTap() as t1:
        r1 = X.run(c)
    print(f"two-fault (grant re-signed by an unrelated key + issuer 0x0b-compromised): reference {r1}, appends {[k for k, *_ in t1.calls]}")
    print("text-literal SPEC-06 §4 order: Step 6c (no persisted closure) -> 7c live 0x0b -> CRED_ISSUER_CLOSED (closure-creating) before the signatures.policy check")
    ok = r0 == ("REFUSE", "CRED_ISSUER_CLOSED") and r1 == ("REFUSE", "WIRE_SIGNATURE") and not t1.calls
    X.result(ok, "two-fault (unauthenticated grant + 0x0b issuer): reference WIRE_SIGNATURE with 0 writes, SPEC-06:152 7c order yields CRED_ISSUER_CLOSED")


X.main_guard(main)
