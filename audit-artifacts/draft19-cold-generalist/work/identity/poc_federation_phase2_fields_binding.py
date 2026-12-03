#!/usr/bin/env python3
"""
IDENTITY-11 — Federated Phase 2 (`pii_disclosure`): the L2 approval's `fields_sha256` is only compared with a
value echoed inside `peer_ctx` unless the caller also supplies `disclosure_fields`; the canonical
`seallink-pii-disclosure/1` preimage is therefore optional (2 of the 3 published Phase-2 ADMIT vectors do not
exercise it), and the authenticated peer (`peer_id` / `policy.trusted_peers`) is not bound in Phase 2 at all.

Citations
---------
  * spec/SPEC-07-services-and-portability.md:54 — "`peer_ctx` represents the pre-authenticated transport-adapter
    peer binding" (yet the same object carries presenter artefacts: `approval_command`, `device_proof`,
    `issuance_txid`, `batch_proof`, `manifests`, origin bundles).
  * spec/SPEC-07-services-and-portability.md:57-69 — canonical `fields_sha256` preimage; ":69 When
    `disclosure_fields` is supplied in `peer_ctx`, the verifier computes ... and requires exact equality with
    `approval_command.arguments.fields_sha256` (and `peer_ctx.fields_sha256` when also present ...)".
    The per-field "<value_sha256_64hex>" preimage (what bytes of a field value are hashed) is not defined anywhere.
  * spec/SPEC-07-services-and-portability.md:75 — "Verifiers MUST enforce `fields_sha256` presence (and exact
    canonical ... preimage match against `disclosure_fields` when supplied)"; Phase-1 row (:74) binds
    `peer_id in policy.trusted_peers` / `peer_id == grant.recipient.name`, the Phase-2 row has no peer binding.
  * tools/seallink_verifier.py:15715-15735 — `else: exp_fsha = peer_ctx["fields_sha256"]`;
    :15673-15676 — `peer_id` / `trusted_peers` are evaluated only when `phase == "screening"`.

Scenario (published case `d19-dec6-federation-disclosure-fields-match-admit`, approval for {dob, full_name})
-----------------------------------------------------------------------------------------------------------
  1. vault passes the real field set  -> ADMIT (digest recomputed);
  2. vault passes a WIDER field set   -> FEDERATION_POLICY_DENIED (the check exists);
  3. vault passes no `disclosure_fields` (as in the 2 older ADMIT vectors) -> ADMIT: nothing ties the approved
     digest to what will be disclosed;
  4. `peer_ctx.peer_id` = a stranger that is neither trusted nor the grant recipient -> ADMIT.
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


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    run = bss.execute_security_case
    ok = True

    p2_admit = [c for c in cases.values() if c["runner"] == "federation" and c["expected_verdict"] == "ADMIT"
                and isinstance(c["inputs"].get("peer_ctx"), dict) and c["inputs"]["peer_ctx"].get("phase") == "pii_disclosure"]
    for c in p2_admit:
        pc = c["inputs"]["peer_ctx"]
        print(f"published Phase-2 ADMIT {c['id']}: disclosure_fields={'disclosure_fields' in pc} peer_id={pc.get('peer_id')!r}")
    without = [c["id"] for c in p2_admit if "disclosure_fields" not in c["inputs"]["peer_ctx"]]
    ok &= len(p2_admit) == 3 and len(without) == 2

    base = cases["d19-dec6-federation-disclosure-fields-match-admit"]
    pc = base["inputs"]["peer_ctx"]
    approved = pc["approval_command"]["payload"]["arguments"]
    print(f"approval: recipient={approved['recipient_name']} fields_sha256={approved['fields_sha256'][:16]}.. "
          f"approved field names={sorted(pc['disclosure_fields'])}; policy.trusted_peers={base['inputs']['policy'].get('trusted_peers')}")

    def mut(fn) -> tuple:
        c = copy.deepcopy(base)
        fn(c["inputs"]["peer_ctx"])
        return run(c)

    r1 = run(copy.deepcopy(base))
    r2 = mut(lambda p: p["disclosure_fields"].update({"passport_no": "ab" * 32, "home_address": "cd" * 32}))
    r3 = mut(lambda p: p.pop("disclosure_fields"))
    r4 = mut(lambda p: p.update({"peer_id": "id/mallory-not-trusted"}))
    r5 = mut(lambda p: (p.pop("disclosure_fields"), p.update({"peer_id": "id/mallory-not-trusted"})))
    print(f"  1. disclosure_fields = approved set                         -> {r1}")
    print(f"  2. disclosure_fields widened (+passport_no, +home_address)   -> {r2}")
    print(f"  3. disclosure_fields omitted (peer_ctx.fields_sha256 echo)   -> {r3}")
    print(f"  4. peer_ctx.peer_id = 'id/mallory-not-trusted'               -> {r4}")
    print(f"  5. both 3 and 4                                              -> {r5}")
    ok &= (r1 == ("ADMIT", None) and r2 == ("REFUSE", "FEDERATION_POLICY_DENIED") and r3 == ("ADMIT", None)
           and r4 == ("ADMIT", None) and r5 == ("ADMIT", None))

    if ok:
        print("CONFIRMED: Phase-2 admission succeeds without disclosure_fields (approved digest compared only with a peer_ctx "
              "echo; 2/3 published ADMIT vectors) and with an untrusted non-recipient peer_id — the field binding and the peer "
              "binding both depend on optional caller behaviour")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
