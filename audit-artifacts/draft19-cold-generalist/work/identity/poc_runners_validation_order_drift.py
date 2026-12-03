#!/usr/bin/env python3
"""
IDENTITY-07 — the "fixed normative validation order" rows of vectors/RUNNERS.md §3.3 for
`verify_auth_challenge` / `verify_auth_upgrade` and `verify_owner_command` / `verify_statement` disagree with
SPEC-03 §5/§6, with the reference, and with published vectors.

Citations
---------
  * vectors/RUNNERS.md:116 — "every domain entrypoint MUST evaluate stages in this fixed order (returning the
    first refusal)".
  * vectors/RUNNERS.md:122 — auth: "Wire -> network/genesis -> check_chain_observation -> _check_journal ->
    service_id/audience/channel_binding/issued_at..expires_at (AUTH_CHALLENGE_EXPIRED) -> nonce anti-replay
    (INVOKE_REPLAY) -> name + ...".
  * vectors/RUNNERS.md:123 — owner-command/statement: "Wire -> network/genesis -> check_chain_observation ->
    _check_journal -> foreign-verifier ban (DEVICE_UNAUTHORIZED) -> time window (INVOKE_TIME_INVALID) -> ...".
  * spec/SPEC-03-identity-and-custody.md:178 — auth: clock watermark -> journal -> challenge-record equality incl.
    "unknown/reused nonce" => `AUTH_CHALLENGE_INVALID` -> expiry (`AUTH_CHALLENGE_EXPIRED`) -> signature; chain
    observation is not part of provisional auth at all.
  * spec/SPEC-03-identity-and-custody.md:190 — owner-command: wire -> `is_foreign_service` (DEVICE_UNAUTHORIZED) ->
    (network, genesis) -> `target_executor` (DEVICE_UNAUTHORIZED) -> `check_chain_observation` -> journal -> ...
  * tools/seallink_verifier.py:4475 (foreign ban first), :4482-4486; :11731-11743 (statement: time window before
    the foreign own-host ban); :4084-4117 (nonce -> AUTH_CHALLENGE_INVALID before expiry), :4168 (chain observation
    only in named mode, after the signature).

Method: published vectors, mutated only in verifier-observed state (node reachability, clock, journal seed) —
no re-signing.  For each case we print what RUNNERS.md §3.3 order implies and what the reference returns.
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

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    matrix = json.load(open(os.path.join(REPO, "vectors", "refusal-coverage-matrix.json")))["cases"]
    runners = open(os.path.join(REPO, "vectors", "RUNNERS.md"), encoding="utf-8").read().splitlines()
    print("RUNNERS.md:122:", runners[121][:330].replace("`", ""))
    print("RUNNERS.md:123:", runners[122][:330].replace("`", ""))
    rows = []

    def go(label: str, case: dict, runners_md_order: str) -> None:
        got = bss.execute_security_case(case)
        rows.append((label, runners_md_order, got))
        print(f"- {label}\n     RUNNERS.md §3.3 order => {runners_md_order:24s} reference => {got}")

    # (a) owner-command: foreign service + unreachable node
    c = copy.deepcopy(cases["branch-oc-foreign-service-refused"])
    c["inputs"]["chain"]["node_reachable"] = False
    go("owner-command: is_foreign_service=true AND node unreachable", c, "CHAIN_UNHEALTHY")

    # (b) statement: foreign own-host kind + not yet valid
    c = copy.deepcopy(cases["d17-mut-stmt-foreign-own-host-kind-refuse"])
    c["inputs"]["chain"]["now"] = c["inputs"]["statement"]["payload"]["not_before"] - 1
    go("statement: foreign own-host kind AND now < not_before", c, "DEVICE_UNAUTHORIZED")

    # (c) provisional auth-challenge + unreachable node
    c = copy.deepcopy(cases["bnd-auth-challenge-ttl-exact-120-admit"])
    assert "name" not in c["inputs"]["challenge"]["payload"]
    c["inputs"]["chain"]["node_reachable"] = False
    go("auth-challenge (provisional, valid) AND node unreachable", c, "CHAIN_UNHEALTHY")

    # (d) named auth-challenge: unknown nonce + unreachable node
    c = copy.deepcopy(cases["d13-c2-auth-salted-bip340-audience-admit"])
    c["inputs"]["journal"]["auth_nonces"] = {}
    c["inputs"]["chain"]["node_reachable"] = False
    go("auth-challenge (named): unknown nonce AND node unreachable", c, "CHAIN_UNHEALTHY")

    # (e) reused nonce: published matrix case
    m = [x for x in matrix if x["code"] == "AUTH_CHALLENGE_INVALID"][0]
    used = [r.get("used") for r in m["inputs"]["journal"]["auth_nonces"].values()]
    got_m = rm.execute_matrix_case(copy.deepcopy(m))
    rows.append(("matrix AUTH_CHALLENGE_INVALID (reused nonce)", "INVOKE_REPLAY", ("REFUSE", got_m)))
    print(f"- refusal-coverage-matrix case AUTH_CHALLENGE_INVALID: nonce record used={used}, expected_refusal={m['expected_refusal']}\n"
          f"     RUNNERS.md §3.3 order => INVOKE_REPLAY            reference => {('REFUSE', got_m)}")

    # (f) expired challenge whose nonce is also already used
    c = copy.deepcopy(cases["bnd-auth-challenge-now-eq-exp-refuse"])
    for rec in c["inputs"]["journal"]["auth_nonces"].values():
        rec["used"] = True
    go("auth-challenge: expired AND nonce already used", c, "AUTH_CHALLENGE_EXPIRED")

    # (g) a published vector that the RUNNERS.md order cannot satisfy
    c = cases["d13-h6-owner-command-missing-owner-manifest-refuse"]
    inp = c["inputs"]
    got = bss.execute_security_case(copy.deepcopy(c))
    print(f"- published d13-h6-owner-command-missing-owner-manifest-refuse: journal in inputs={'journal' in inp}, "
          f"expected_target_executor in inputs={'expected_target_executor' in inp}\n"
          f"     RUNNERS.md §3.3 order (journal before any DEVICE_UNAUTHORIZED stage) => JOURNAL_LOST; "
          f"vector expects {c['expected_refusal']}; reference => {got}")
    rows.append(("d13-h6 vector", "JOURNAL_LOST", got))

    differ = all(r[2][1] != r[1] for r in rows)
    expected = [
        ("REFUSE", "DEVICE_UNAUTHORIZED"), ("REFUSE", "INVOKE_TIME_INVALID"), ("ADMIT", None),
        ("REFUSE", "AUTH_CHALLENGE_INVALID"), ("REFUSE", "AUTH_CHALLENGE_INVALID"), ("REFUSE", "AUTH_CHALLENGE_INVALID"),
        ("REFUSE", "DEVICE_UNAUTHORIZED"),
    ]
    if differ and [r[2] for r in rows] == expected:
        print("CONFIRMED: in 7/7 probes the reference (and SPEC-03 §5/§6, and 2 published vectors) return a different verdict "
              "than the 'fixed normative validation order' of RUNNERS.md §3.3 rows for auth-challenge/upgrade and "
              "owner-command/statement")
        return 0
    print("NOT REPRODUCED: reference now follows RUNNERS.md §3.3 order")
    return 1


if __name__ == "__main__":
    sys.exit(main())
