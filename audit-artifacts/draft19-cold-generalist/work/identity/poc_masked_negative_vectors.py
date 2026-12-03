#!/usr/bin/env python3
"""
IDENTITY-13 — four published negative vectors of the identity slice do not test the defect they are named
after: the refusal is produced by an unrelated earlier defect, and "healing" the named defect leaves the
verdict unchanged.  For each of the four normative MUSTs there is no other (unmasked) vector.

  1. `branch-auth-challenge-wrong-service-id` (auth-challenge bound to another `service_id`, SPEC-03:178 —
     the anti-relay binding): the seeded nonce record has no `purpose`, which alone yields AUTH_CHALLENGE_INVALID
     (tools/seallink_verifier.py:4098).
  2. `d13-c2-auth-upgrade-audience-mismatch-refuse` (SPEC-03:181 audience binding): the case has no journal seed,
     so the nonce is simply unknown (tools/seallink_verifier.py:4299).
  3. `d13-h6-owner-command-missing-owner-manifest-refuse` ("manifest omits sets.devices -> DEVICE_UNAUTHORIZED",
     SPEC-03:190): the case omits `expected_target_executor`, `trust_root_pin` and `journal`; the refusal comes
     from tools/seallink_verifier.py:4482 before any manifest is looked at.
  4. `d14-b05-private-statement-with-locators-refuse` ("private profile-section forbids locators", SPEC-03:104):
     the fixture puts `visibility` at payload top level (an unknown member) instead of `subject.visibility`
     (schemas/manifest.schema.json `Statement`/profile-section), so it is WIRE_MEMBER with or without `locators`.

Method: run each published case, then remove ONLY the named defect and run again.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    run = bss.execute_security_case
    masked = 0

    # 1. auth-challenge wrong service_id
    c = cases["branch-auth-challenge-wrong-service-id"]
    p = c["inputs"]["challenge"]["payload"]
    rec = list(c["inputs"]["journal"]["auth_nonces"].values())[0]
    healed = copy.deepcopy(c)
    healed["inputs"]["service_id"] = p["service_id"]
    for r in healed["inputs"]["journal"]["auth_nonces"].values():
        r["service_id"] = p["service_id"]
    a, b = run(copy.deepcopy(c)), run(healed)
    print(f"1. {c['id']}: verifier service_id={c['inputs']['service_id']!r} payload.service_id={p['service_id']!r} "
          f"nonce record keys={sorted(rec)}\n   published -> {a}; service_id made consistent everywhere -> {b}")
    masked += a == b == ("REFUSE", "AUTH_CHALLENGE_INVALID")
    others = [x["id"] for x in cases.values() if x["runner"] == "auth_challenge" and x["id"] != c["id"]
              and isinstance(x["inputs"].get("challenge"), dict) and "payload" in x["inputs"]["challenge"]
              and x["inputs"]["challenge"]["payload"].get("service_id") != x["inputs"].get("service_id")]
    print(f"   other auth_challenge vectors where payload.service_id != verifier service_id: {others}")

    # 2. auth-upgrade audience mismatch
    c = cases["d13-c2-auth-upgrade-audience-mismatch-refuse"]
    p = c["inputs"]["upgrade"]["payload"]
    healed = copy.deepcopy(c)
    healed["inputs"]["expected_audience"] = p.get("audience")
    a, b = run(copy.deepcopy(c)), run(healed)
    print(f"2. {c['id']}: journal seed present={'journal' in c['inputs']} expected_audience={c['inputs'].get('expected_audience')!r} "
          f"payload.audience={p.get('audience')!r}\n   published -> {a}; expected_audience := payload.audience -> {b}")
    masked += a == b == ("REFUSE", "AUTH_CHALLENGE_INVALID")

    # 3. owner-command "missing sets.devices"
    c = cases["d13-h6-owner-command-missing-owner-manifest-refuse"]
    full = copy.deepcopy(cases["owner-command-ed25519-admit"])
    for k in ("expected_target_executor", "trust_root_pin", "journal"):
        full["inputs"].pop(k)
    a, b = run(copy.deepcopy(c)), run(full)
    print(f"3. {c['id']}: inputs={sorted(c['inputs'])}\n   published -> {a}; a fully valid command+manifest+proof "
          f"(owner-command-ed25519-admit) stripped to the same input shape -> {b}")
    masked += a == b == ("REFUSE", "DEVICE_UNAUTHORIZED")

    # 4. private profile-section with locators
    c = cases["d14-b05-private-statement-with-locators-refuse"]
    p = c["inputs"]["object"]["payload"]
    sk = sl.deterministic_privkey("matrix:alice-grant")
    assert c["inputs"]["object"]["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(sk)], "fixture key drifted"
    no_loc = copy.deepcopy(c)
    no_loc["inputs"]["object"] = sl.sign_envelope({k: v for k, v in p.items() if k != "locators"}, [sk])
    real = copy.deepcopy(c)
    rp = {k: v for k, v in p.items() if k != "visibility"}
    rp["subject"] = {**p["subject"], "visibility": "private"}
    real["inputs"]["object"] = sl.sign_envelope(rp, [sk])
    a, b, r = run(copy.deepcopy(c)), run(no_loc), run(real)
    print(f"4. {c['id']}: payload has top-level 'visibility'={'visibility' in p}, subject={p['subject']}\n"
          f"   published -> {a}; same object WITHOUT locators -> {b}; the real rule (subject.visibility=private + locators) -> {r}")
    masked += a == b == ("REFUSE", "WIRE_MEMBER")
    n_real = 0
    for x in cases.values():
        s = json.dumps(x["inputs"])
        if '"visibility": "private"' in s and '"locators"' in s and x["id"] != c["id"]:
            n_real += 1
    print(f"   other vectors combining visibility=private with locators: {n_real}")

    # 5. census of SPEC-03 §5 bindings that have no negative vector at all
    def auth_cases(runner: str, key: str):
        for x in cases.values():
            env = x["inputs"].get(key)
            if x["runner"] == runner and isinstance(env, dict) and "payload" in env:
                yield x, env["payload"]

    n_sid_up = sum(1 for x, pl in auth_cases("auth_upgrade", "upgrade") if pl.get("service_id") != x["inputs"].get("expected_service_id"))
    n_cb = sum(
        1 for r, k in (("auth_challenge", "challenge"), ("auth_upgrade", "upgrade")) for x, pl in auth_cases(r, k)
        if x["expected_refusal"] == "AUTH_CHALLENGE_INVALID"
        and (pl.get("channel_binding") is not None or x["inputs"].get("expected_channel_binding") is not None)
    )
    n_xpurpose_up = 0
    for x, pl in auth_cases("auth_upgrade", "upgrade"):
        rec = ((x["inputs"].get("journal") or {}).get("auth_nonces") or {}).get(pl.get("nonce"))
        if rec is not None and rec.get("purpose") != "auth-upgrade":
            n_xpurpose_up += 1
    n_reg = sum(1 for x in cases.values() if x["runner"] in ("auth_challenge", "auth_upgrade")
                and ("expected_registration" in x["inputs"] or "expect_registration" in x["inputs"]))
    print("5. census (vectors/security-conformance.json): auth_upgrade service_id-mismatch cases=%d; channel_binding-mismatch "
          "cases (either runner)=%d; auth-challenge nonce replayed into auth-upgrade cases=%d; cases using "
          "expected_registration/expect_registration=%d" % (n_sid_up, n_cb, n_xpurpose_up, n_reg))
    census_ok = (n_sid_up, n_cb, n_xpurpose_up, n_reg) == (0, 0, 0, 0)

    if masked == 4 and census_ok:
        print("CONFIRMED: 4/4 named negative vectors keep the same refusal after the named defect is removed "
              "(service_id relay binding, upgrade audience, missing sets.devices, private+locators have no effective vector); "
              "channel_binding mismatch, upgrade cross-purpose nonce and expected_registration have no vector at all")
        return 0
    print(f"NOT REPRODUCED: only {masked}/4 vectors are masked")
    return 1


if __name__ == "__main__":
    sys.exit(main())
