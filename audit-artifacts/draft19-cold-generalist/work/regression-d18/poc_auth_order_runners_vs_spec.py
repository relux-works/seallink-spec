#!/usr/bin/env python3
"""PoC (consistency, proposed MEDIUM; literally meets the "refusal ordering" escalation criterion):
RUNNERS.md's "Fixed Normative Validation Order" for auth challenge/upgrade contradicts SPEC-03 §5, the
registry, the vectors and the reference.

vectors/RUNNERS.md:116-120 (§3.3, "every domain entrypoint MUST evaluate stages in this fixed order ... to
guarantee 100% deterministic refusal-code agreement") prescribes for verify_auth_challenge / verify_auth_upgrade:
    ... -> service_id/audience/channel_binding/issued_at..expires_at (AUTH_CHALLENGE_EXPIRED)
        -> nonce anti-replay (INVOKE_REPLAY) -> ...
spec/SPEC-03-identity-and-custody.md:178 (and :182 for auth-upgrade) instead checks the stored challenge record
"(`AUTH_CHALLENGE_INVALID` on any mismatch or unknown/reused nonce)" BEFORE "`issued_at <= now < expires_at`
(`AUTH_CHALLENGE_EXPIRED`)"; registry/refusal-codes.json AUTH_CHALLENGE_INVALID covers "reused/unknown nonce";
tools/seallink_verifier.py:3609-3630 implements the SPEC-03 order; vectors
d17-bs3-cross-purpose-nonce-reuse-refuse and the replay step of
d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay expect AUTH_CHALLENGE_INVALID.
Two clean-room runners, one following RUNNERS.md §3.3 and one following SPEC-03, return different codes for
(a) a reused nonce (INVOKE_REPLAY vs AUTH_CHALLENGE_INVALID) and (b) an expired challenge with an unknown/used
nonce (AUTH_CHALLENGE_EXPIRED vs AUTH_CHALLENGE_INVALID). No admit/refuse flip.

Same table, owner commands (RUNNERS.md:121): "Wire -> network/genesis -> check_chain_observation -> _check_journal
-> foreign-verifier ban (DEVICE_UNAUTHORIZED) -> time window (INVOKE_TIME_INVALID) -> ... -> nonce (INVOKE_REPLAY)".
The reference (tools/seallink_verifier.py:3942-3962) checks the foreign ban first (before CHAIN_MISMATCH) and nonce
replay before the time window; SPEC-03:190 lists time window first. Not vector-pinned, shown by probes (c),(d).

Fix: rewrite the RUNNERS.md §3.3 auth row to SPEC-03's order: ... -> stored-record/nonce/purpose/audience/
channel_binding (AUTH_CHALLENGE_INVALID, incl. reuse) -> issued_at <= now < expires_at (AUTH_CHALLENGE_EXPIRED)
-> signature/FIDO2 -> (named mode) chain observation, name/origin gate, manifest, AuthEntryProof.
"""
import copy
import json
import os
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))


def main() -> int:
    rn = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    i_row = next(i for i, ln in enumerate(rn, 1) if ln.startswith("| **`verify_auth_challenge` / `verify_auth_upgrade`"))
    row = rn[i_row - 1]
    a, b = row.index("(`AUTH_CHALLENGE_EXPIRED`)"), row.index("nonce anti-replay (`INVOKE_REPLAY`)")
    print(f"RUNNERS.md:{i_row}: ...{row[row.index('`service_id`/'):b + 36]}  [expiry before replay: {a < b}]")
    s03 = open("spec/SPEC-03-identity-and-custody.md", encoding="utf-8").read().splitlines()
    ln178 = s03[177]
    i_inv = ln178.index("(`AUTH_CHALLENGE_INVALID` on any mismatch or unknown/reused nonce)")
    i_exp = ln178.index("(`AUTH_CHALLENGE_EXPIRED`)")
    print(f"spec/SPEC-03-identity-and-custody.md:178: record/nonce -> AUTH_CHALLENGE_INVALID at col {i_inv}, "
          f"expiry -> AUTH_CHALLENGE_EXPIRED at col {i_exp} [record before expiry: {i_inv < i_exp}]")
    reg = {c["code"]: c for c in json.load(open("registry/refusal-codes.json", encoding="utf-8"))["codes"]}
    print(f"registry AUTH_CHALLENGE_INVALID: {reg['AUTH_CHALLENGE_INVALID']['description']}")
    print(f"registry INVOKE_REPLAY: {reg['INVOKE_REPLAY']['description']}")

    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    by = {c["id"]: c for c in sec}
    v1 = by["d17-bs3-cross-purpose-nonce-reuse-refuse"]
    msj = by["d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay"]
    replay_steps = [(s["kind"], s.get("want_verdict"), s.get("want_refusal")) for s in msj["inputs"]["steps"]
                    if s["kind"] in ("auth_challenge", "auth_upgrade")]
    print(f"vector d17-bs3-cross-purpose-nonce-reuse-refuse expects {v1['expected_refusal']}; "
          f"d14-b11 auth steps {replay_steps}")

    import build_security_suite as bss
    base = by["bnd-auth-challenge-now-eq-exp-refuse"]          # expired, valid stored record
    adm = by["bnd-auth-challenge-ttl-exact-120-admit"]         # in-window, valid stored record
    nonce = base["inputs"]["challenge"]["payload"]["nonce"]
    # (a) reused nonce, otherwise valid challenge
    c_a = copy.deepcopy(adm)
    c_a["inputs"]["journal"]["auth_nonces"][nonce]["used"] = True
    got_a = bss.execute_security_case(c_a)
    # (b) expired challenge whose nonce was already used
    c_b = copy.deepcopy(base)
    c_b["inputs"]["journal"]["auth_nonces"][nonce]["used"] = True
    got_b = bss.execute_security_case(c_b)
    print(f"(a) reused nonce, in window : reference {got_a}; RUNNERS.md §3.3 predicts ('REFUSE', 'INVOKE_REPLAY')")
    print(f"(b) reused nonce, expired   : reference {got_b}; RUNNERS.md §3.3 predicts ('REFUSE', 'AUTH_CHALLENGE_EXPIRED')")
    # (c),(d) owner_command order (RUNNERS.md:121 vs reference)
    i_oc = next(i for i, ln in enumerate(rn, 1) if ln.startswith("| **`verify_owner_command` / `verify_statement`"))
    oc_row = rn[i_oc - 1]
    print(f"RUNNERS.md:{i_oc}: time window before nonce: "
          f"{oc_row.index('(`INVOKE_TIME_INVALID`)') < oc_row.index('(`INVOKE_REPLAY`)')}; chain/journal before foreign ban: "
          f"{oc_row.index('_check_journal') < oc_row.index('foreign-verifier ban')}")
    oc = by["owner-command-ed25519-admit"]
    op = oc["inputs"]["command"]["payload"]
    c_c = copy.deepcopy(oc)
    c_c["inputs"]["journal"].setdefault("nonces", {})[op["nonce"]] = {"scope": "owner-command"}
    c_c["inputs"]["chain"]["now"] = op["exp"]
    got_c = bss.execute_security_case(c_c)
    c_d = copy.deepcopy(oc)
    c_d["inputs"]["is_foreign_service"] = True
    c_d["inputs"]["command"]["payload"] = op  # unchanged; mismatch introduced via chain network below
    c_d["inputs"]["chain"]["network"] = "regtest"
    got_d = bss.execute_security_case(c_d)
    print(f"(c) owner cmd replayed nonce + now == exp : reference {got_c}; RUNNERS.md §3.3 predicts INVOKE_TIME_INVALID")
    print(f"(d) owner cmd foreign + ChainView network mismatch: reference {got_d}; RUNNERS.md §3.3 predicts CHAIN_MISMATCH")
    ok = (a < b and i_inv < i_exp and v1["expected_refusal"] == "AUTH_CHALLENGE_INVALID"
          and ("auth_upgrade", "REFUSE", "AUTH_CHALLENGE_INVALID") in replay_steps
          and got_a == ("REFUSE", "AUTH_CHALLENGE_INVALID") and got_b == ("REFUSE", "AUTH_CHALLENGE_INVALID"))
    if ok:
        print("CONFIRMED: RUNNERS.md §3.3 orders AUTH_CHALLENGE_EXPIRED before nonce replay and codes replay as "
              "INVOKE_REPLAY, while SPEC-03 §5, the registry, 2 vectors and the reference use record-first "
              "AUTH_CHALLENGE_INVALID")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
