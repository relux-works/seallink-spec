#!/usr/bin/env python3
"""
IDENTITY-02 — `verify_statement(expected_policy=...)` skips BOTH the live `0x0b` compromise-break check
and the durable `CRED_ISSUER_CLOSED` role closure, so a key the owner has publicly declared compromised
still authenticates statements (incl. `root-rotate` of a host trust root).

Claim / citations
-----------------
  * spec/SPEC-03-identity-and-custody.md:102 — "Every live `seallink-statement/1` verification evaluates the
    issuer's active name history at tip (enforcing BOTH live `0x0b` compromise breaks AND durable
    `FencedJournal` `CRED_ISSUER_CLOSED` role closures -> `CRED_ISSUER_CLOSED`, unconditional universal
    `origin_bundle` / `0x0c` / `0x13` / `SUBJECT_ENDED` checks even when an explicit `expected_policy`
    is supplied, ...)".
  * spec/SPEC-03-identity-and-custody.md:196 — host trust-root rotation: "`root-rotate` statement signed by
    the old `pinned_grant_policy`" (i.e. verified against a locally pinned policy == `expected_policy`).
  * tools/seallink_verifier.py:11811-11836 — the `expected_policy is not None` branch only calls
    `sl.verify_signature_set(...)`; the closure lookup (:11932-11944) and `_is_policy_compromised_at`
    (:11945-11946) exist only in the default `link.grant` branch.
  * vectors/RUNNERS.md:160 — `expected_policy` is an official optional input of the `statement` runner.

Scenario
--------
1. Published case `d10-m1-statement-0x0b-compromised-refuse`: alice's `link.grant` key carries a confirmed
   on-chain `0x0b` break -> REFUSE CRED_ISSUER_CLOSED.  Adding `expected_policy` == that very policy -> ADMIT.
2. Published case `d19-mc6-stmt-role-closure-exact-cutoff-refuse` (durable journal closure) -> same flip.
3. Host scenario: the thief of the 0x0b-broken key signs `root-rotate{new_role_policy = attacker key}`;
   a host verifying it against its pinned (old) grant policy admits it.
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
import seallink_ref as sl  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True
    for cid in ("d10-m1-statement-0x0b-compromised-refuse", "d19-mc6-stmt-role-closure-exact-cutoff-refuse"):
        c = copy.deepcopy(cases[cid])
        base = bss.execute_security_case(copy.deepcopy(c))
        pol = copy.deepcopy(c["inputs"]["statement"]["signatures"]["policy"])
        c["inputs"]["expected_policy"] = pol
        flipped = bss.execute_security_case(c)
        print(f"{cid}\n   published inputs                      -> {base}\n   + expected_policy={pol} -> {flipped}")
        ok &= base == ("REFUSE", "CRED_ISSUER_CLOSED") and flipped == ("ADMIT", None)

    # 3. host trust-root scenario on the 0x0b-broken chain of d10-m1
    c = copy.deepcopy(cases["d10-m1-statement-0x0b-compromised-refuse"])
    inp = c["inputs"]
    stolen_sk = sl.deterministic_privkey("matrix:alice-grant")  # fixture key of rm._base_invocation_fixture()
    old_pol = inp["statement"]["signatures"]["policy"]
    assert old_pol["pks"] == [sl.xonly_pubkey(stolen_sk)], "fixture key drifted"
    iss = inp["statement"]["payload"]["issuer"]
    now = inp["chain"]["now"]
    attacker = rm._kp("poc-root-thief")
    rr = sl.sign_envelope(
        {
            "genesis": bss.GENESIS_MAIN, "issuer": iss, "network": "main", "not_after": now + 600, "not_before": now,
            "seq": 7, "statement_kind": "root-rotate",
            "subject": {"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [attacker["xonly"]]}},
            "type": "seallink-statement/1",
        },
        [stolen_sk],
    )
    r_default = bss.execute_security_case({"runner": "statement", "module": "core", "inputs": {"chain": inp["chain"], "statement": rr}})
    r_pinned = bss.execute_security_case(
        {"runner": "statement", "module": "core",
         "inputs": {"chain": inp["chain"], "statement": rr, "expected_policy": copy.deepcopy(old_pol), "trust_root_pin": iss}}
    )
    print("root-rotate signed by the 0x0b-broken grant key, new_role_policy = attacker key")
    print(f"   default link.grant path                                   -> {r_default}")
    print(f"   host path: expected_policy = pinned_grant_policy + trust_root_pin -> {r_pinned}")
    ok &= r_default == ("REFUSE", "CRED_ISSUER_CLOSED") and r_pinned == ("ADMIT", None)

    if ok:
        print("CONFIRMED: supplying expected_policy turns CRED_ISSUER_CLOSED (0x0b break / durable role closure) into ADMIT, "
              "including a root-rotate of the host trust root signed by the declared-compromised key")
        return 0
    print("NOT REPRODUCED: expected_policy path refused or vectors changed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
