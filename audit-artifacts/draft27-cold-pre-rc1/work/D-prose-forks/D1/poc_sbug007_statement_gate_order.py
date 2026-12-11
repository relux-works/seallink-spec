"""D1 PoC (SBUG-007): statement `expected_policy` branch — WIRE_SIGNATURE vs universal origin/ward gate.

Text:
  * SPEC-03:102 step (5) (draft.27): in the expected_policy branch verify the envelope signature [WIRE_SIGNATURE]
    "strictly BEFORE the universal origin/ward gate AND strictly BEFORE both durable CRED_ISSUER_CLOSED lookup and live
    0x0b compromise checks, matching SPEC-05 §4.2 Step 6".
  * SPEC-05:128 / :149 (§4.2 Step 6, verify_issuer_role_at_height): signature evaluated read-only (6c), then the universal
    gate (6d) refuses BEFORE the role-policy / WIRE_SIGNATURE refusal -- i.e. the OPPOSITE gate order.
  * vectors/RUNNERS.md:182 (verify_statement fixed order, edited by D27-FIX-08 but not here): "(5) name + universal
    origin/ward gate + pre-auth resolve_manifest(...) + verify exact branch (... expected_policy ...)".
Two conditions at once: issuer made origin-bound (link.origin in its live value, no origin_bundle -> gate refuses
ORIGIN_UNVERIFIED) AND an unauthenticated envelope.
  (S) S1 `d26m-s10-stmt-root-rotate-admit` with expected_policy = another key        -> code: WIRE_SIGNATURE
  (I) S1 `d24-fix12-m7-preauth-zero-write-issuer-role-refuse` (wrong key) + same edit -> code: ORIGIN_UNVERIFIED
CONFIRMED iff (S) = WIRE_SIGNATURE and (I) = ORIGIN_UNVERIFIED: the two entrypoints use opposite gate orders although
SPEC-03:102 claims to match SPEC-05 §4.2 Step 6, and RUNNERS.md:182 lists the gate before branch authentication.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

OTHER = {"m": 1, "pks": ["91713e98d5a69285fc47a06d76734030ced6799486211816b47915ba57528970"]}


def origin_bound(c, name):
    c = copy.deepcopy(c)
    pc.set_name_value(c["inputs"]["chain"], name, -1, lambda v: (v.setdefault("link", {}).__setitem__("origin", "ab" * 32), v)[1])
    return c


i_s, s = pc.case("S1", "d26m-s10-stmt-root-rotate-admit")
s_ob = origin_bound(s, "id/alice")
s_both = copy.deepcopy(s_ob)
s_both["inputs"]["expected_policy"] = OTHER
s_sig = copy.deepcopy(s)
s_sig["inputs"]["expected_policy"] = OTHER
i_i, ir = pc.case("S1", "d24-fix12-m7-preauth-zero-write-issuer-role-refuse")
ir_both = origin_bound(ir, "id/alice")
r = {k: pc.run(x) for k, x in (("s", s), ("s_ob", s_ob), ("s_sig", s_sig), ("s_both", s_both), ("ir", ir), ("ir_both", ir_both))}
print(f"(S) S1:{i_s} base={r['s']} | origin-bound only={r['s_ob']} | bad exp_pol only={r['s_sig']} | both={r['s_both']}")
print(f"(I) S1:{i_i} base (wrong key)={r['ir']} | wrong key + origin-bound={r['ir_both']}")
t03 = pc.text_has("spec/SPEC-03-identity-and-custody.md", "**strictly BEFORE** the universal origin/ward gate AND **strictly BEFORE** both durable `CRED_ISSUER_CLOSED` lookup and live `0x0b` compromise checks, matching `SPEC-05 §4.2 Step 6`", 102)
t05 = pc.text_has("spec/SPEC-05-contracts-and-credentials.md", "universal origin/end/ward gate [resolved at `h_anchor`", 149)
rl = open(os.path.join(pc.WT, "vectors/RUNNERS.md"), encoding="utf-8").read().split("\n")[181]
t_r = 0 <= rl.find("universal origin/ward gate") < rl.find("verify exact branch")
print(f"SPEC-03:102 claim present: {t03}; SPEC-05:149 gate-before-WIRE_SIGNATURE: {t05}; RUNNERS.md:182 gate listed before branch auth: {t_r}")
pc.verdict(
    t03 and t05 and t_r and r["s_ob"] == ("REFUSE", "ORIGIN_UNVERIFIED") and r["s_both"] == ("REFUSE", "WIRE_SIGNATURE")
    and r["ir"] == ("REFUSE", "WIRE_SIGNATURE") and r["ir_both"] == ("REFUSE", "ORIGIN_UNVERIFIED"),
    "statement expected_policy: WIRE_SIGNATURE before gate; issuer_role (SPEC-05 Step 6): gate before WIRE_SIGNATURE; "
    "SPEC-03:102 'matching SPEC-05 §4.2 Step 6' and RUNNERS.md:182 contradict the SBUG-007 order",
)
