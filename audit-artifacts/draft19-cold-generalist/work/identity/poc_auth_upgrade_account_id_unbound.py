#!/usr/bin/env python3
"""
IDENTITY-08 — `seallink-auth-upgrade/1`: the provisional cell (`account_id`) that gets bound to the name is
taken from the client-signed payload; the verifier-local pin `expected_account_id` is optional, prose never
requires the check, and no published vector tests a mismatch.

Citations
---------
  * spec/SPEC-03-identity-and-custody.md:180 — provisional cell records `(account_id, auth_alg, auth_pubkey, rp_id?)`.
  * spec/SPEC-03-identity-and-custody.md:181 — upgrade "binding ... `account_id`, `name`, `auth_alg`, `auth_pubkey` ..."
    "under the exact same provisional `(auth_alg, auth_pubkey, rp_id?)`" ... "to atomically bind the confirmed
    registration to the provisional cell" — there is no rule (and no refusal code) for
    `payload.account_id != the cell whose provisional key is expected`.
  * tools/seallink_verifier.py:4256 — `expected_account_id: str | None = None`;
    :4310 — `(expected_account_id is not None and p["account_id"] != expected_account_id)`;
    :4441-4443 — ADMIT returns `details = {"upgraded_name": ..., "account_id": p["account_id"]}`.
  * vectors/RUNNERS.md:167 — `expected_account_id` listed under optional inputs.
  * vectors/security-conformance.json — auth_upgrade ADMIT vectors mostly omit `expected_account_id`; no REFUSE
    vector exercises an account mismatch (compare `trust_root_pin` / `expected_target_executor`, which are
    mandatory local pins for owner commands, SPEC-03:190).

Second gap shown below (same section of the spec): nothing says that a cell that has been upgraded to a name stops
accepting key-only (nameless) challenges, and the service-issued nonce record carries no named/provisional intent
(spec/SPEC-03-identity-and-custody.md:178-181).  A key whose `sets.auth` seal is spent is refused `SEAL_SPENT` in
named mode (published `d13-c2-auth-proof-spent-seal-refuse`) but the very same key and nonce record ADMIT when the
client simply omits `name` — revocation of an auth key is only effective if the service insists on named mode.

Scenario
--------
The attacker owns provisional cell A (key K_a) and a confirmed name whose `sets.auth` contains K_a.  In a
session authenticated as K_a he submits an upgrade whose signed `account_id` names the victim's cell.  A
service that feeds `expected_provisional_auth_pubkey` from the authenticated session and does not pass
`expected_account_id` gets ADMIT with `details.account_id = <victim cell>`.
(The fixture's name is `id/alice`; K_a = fixture key `matrix:d7-au2-k`.)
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
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True
    au = [c for c in cases.values() if c["runner"] == "auth_upgrade"]
    admit = [c for c in au if c["expected_verdict"] == "ADMIT"]
    admit_without = [c["id"] for c in admit if "expected_account_id" not in c["inputs"]]
    mismatch_tests = [
        c["id"] for c in au
        if c["expected_verdict"] == "REFUSE" and "expected_account_id" in c["inputs"] and isinstance(c["inputs"]["upgrade"], dict)
        and c["inputs"]["upgrade"].get("payload", {}).get("account_id") != c["inputs"]["expected_account_id"]
    ]
    print(f"auth_upgrade vectors: {len(au)}; ADMIT: {len(admit)}; ADMIT without expected_account_id: {len(admit_without)}; "
          f"REFUSE vectors with account_id mismatch: {len(mismatch_tests)}")
    ok &= len(admit_without) >= 1 and not mismatch_tests

    base = cases["d7-bnd-auth-upgrade-exact-120s-now-eq-iat-admit"]
    inp = base["inputs"]
    k_a = sl.deterministic_privkey("matrix:d7-au2-k")
    p = inp["upgrade"]["payload"]
    assert sl.xonly_pubkey(k_a) == p["auth_pubkey"], "fixture key drifted"
    evil = sl.sign_envelope({**p, "account_id": "victim-cell-777"}, [k_a])
    print(f"attacker's own cell in the published vector: account_id={p['account_id']!r}; forged upgrade account_id='victim-cell-777'")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    cv = sv.ChainView(inp["chain"])

    def go(**kw) -> tuple:
        j = sv.FencedJournal.from_dict(copy.deepcopy(inp["journal"]), default_chain_scope=(v.pinned_network, v.pinned_genesis))
        r = v.verify_auth_upgrade(evil, inp["expected_service_id"], inp["expected_provisional_auth_pubkey"], cv, j,
                                  inp["manifests"], auth_proof=inp["auth_proof"], **kw)
        return r.verdict, r.refusal_code, r.details

    r_runner = bss.execute_security_case({**copy.deepcopy(base), "inputs": {**copy.deepcopy(inp), "upgrade": evil}})
    r_omit = go()
    r_pin = go(expected_account_id=p["account_id"])
    print(f"  runner contract (published inputs, forged account_id)      -> {r_runner}")
    print(f"  verify_auth_upgrade, expected_account_id omitted           -> {r_omit}")
    print(f"  verify_auth_upgrade, expected_account_id={p['account_id']!r:10} (local pin) -> {r_pin[:2]}")
    ok &= (r_runner == ("ADMIT", None) and r_omit[:2] == ("ADMIT", None) and r_omit[2].get("account_id") == "victim-cell-777"
           and r_pin[:2] == ("REFUSE", "AUTH_CHALLENGE_INVALID"))

    # second gap: named -> key-only downgrade with a seal-revoked key
    sc = cases["d13-c2-auth-proof-spent-seal-refuse"]
    rk = sl.deterministic_privkey("d13:c2-auth-decoy")
    sp_ = sc["inputs"]["challenge"]["payload"]
    assert sl.xonly_pubkey(rk) == sp_["auth_pubkey"], "fixture key drifted"
    named = bss.execute_security_case(copy.deepcopy(sc))
    down = copy.deepcopy(sc)
    down["inputs"]["challenge"] = sl.sign_envelope({k: val for k, val in sp_.items() if k != "name"}, [rk])
    down["inputs"].pop("auth_proof", None)
    nameless = bss.execute_security_case(down)
    print(f"seal-revoked auth key, named challenge ({sp_['name']})          -> {named}")
    print(f"same key, same service nonce record, payload without `name` -> {nameless}")
    ok &= named == ("REFUSE", "SEAL_SPENT") and nameless == ("ADMIT", None)

    if ok:
        print("CONFIRMED: with the runner-contract inputs the reference ADMITs an auth-upgrade whose signed account_id names "
              "another cell and returns that attacker-chosen account_id (check only behind an optional, untested "
              "expected_account_id); and a seal-revoked auth key is ADMITted again by omitting `name`")
        return 0
    print("NOT REPRODUCED: account binding is enforced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
