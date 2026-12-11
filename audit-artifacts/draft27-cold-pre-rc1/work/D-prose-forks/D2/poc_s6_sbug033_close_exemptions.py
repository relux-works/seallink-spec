"""D2 PoC (SBUG-033): op == "close" exemptions in verify_session_open (SPEC-06:181, :185).

Checks (1) reference source applies the three close exemptions exactly where the text puts them (+3600 ceiling at step 2,
exp <= not_after_unix at 6(a), required_quotas-inside-session.quotas at 6(b)); (2) pinned close rows pass; (3) editorial:
6(d) says the quota check is "vacuously satisfied when op == close omits quotas", but the closed SessionOpen schema makes
`quotas` REQUIRED on every op (an omitted member is a wire refusal); every pinned close payload carries `quotas`.
RESULT reports CONFIRMED only for the editorial wording issue (3); (1)-(2) are expected to hold.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

S6 = "spec/SPEC-06-grants-and-delegation.md"
d2lib.assert_text(S6, 181, "with `op == \"close\"` exempt from the `exp <= decision_now + 3600` ceiling!")
d2lib.assert_text(S6, 185, "(**`op ∈ {\"open\", \"extend\"}` ONLY** — `op == \"close\"` is explicitly exempt, `D27-FIX-07` / `SBUG-033` -> `SESSION_INVALID`)")
d2lib.assert_text(S6, 185, "vacuously satisfied when `op == \"close\"` omits `quotas`")
src = open(os.path.join(d2lib.WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
so = src[src.index("    def verify_session_open("):]
so = so[: so.index("\n    def _validate_session_contract_env", 10)]
ex1 = 'or (op in ("open", "extend") and sp["exp"] > decision_now + 3600)' in so
ex2 = 'if op in ("open", "extend") and any(sp["exp"] > exp_u for exp_u in bg.get("active_not_after_unix", ()))' in so
ex3 = 'has_sess_req = op == "close" or any(' in so
print("code exemptions present (+3600, not_after_unix, session required_quotas):", ex1, ex2, ex3)
rows_ok = True
for rid in ("d24-fix12-m10-session-close-after-expiry-plus3600-admit", "d9-m7-bearer-session-close-by-issuer-and-auto-token-admit",
            "d24-fix12-m10-session-close-clock-skew-refuse"):
    c = d2lib.case(3, rid)
    got = d2lib.run(c)
    rows_ok &= got == d2lib.pinned(c)
    print(f"  {rid}: pinned {d2lib.pinned(c)} got {got}")
sch = json.load(open(os.path.join(d2lib.WT, "schemas", "invocation.schema.json"), encoding="utf-8"))
req = sch["$defs"]["SessionOpen"]["properties"]["payload"]["required"]
print("SessionOpen.payload.required contains 'quotas':", "quotas" in req)
d2lib.verdict("quotas" in req and ex1 and ex2 and ex3 and rows_ok,
              "behaviour matches text; only the 6(d) phrase 'close omits quotas' conflicts with the schema-required `quotas` member (editorial)")
