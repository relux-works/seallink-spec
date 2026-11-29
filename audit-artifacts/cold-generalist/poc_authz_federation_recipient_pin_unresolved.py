#!/usr/bin/env python3
"""PoC (authz): Phase-2 PII disclosure never resolves grant.recipient's NamePin on chain.

verify_federation_disclosure(phase="pii_disclosure") compares only the bare *name string*
(grant.recipient.name == approval.arguments.recipient_name == route_hops[0].actor). It never
resolves the recipient name, its registration, or owner_policy. The published positive vector
already ADMITs PII release to a name that does not exist in the ChainView, and it still ADMITs
after an attacker registers that spelling under a different registration / owner key.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

PROSE = [
    "spec/SPEC-07-services-and-portability.md:58  Phase 2: 'targeting ONE exact named recipient' / 'PII MUST flow in one direct hop ... to the exact authorized recipient_name'",
    "spec/SPEC-07-services-and-portability.md:15  NamePin rationale: 'an expired and re-registered provider spelling cannot hijack dynamic delegations'",
    "spec/SPEC-06-grants-and-delegation.md:159    Step 11a (ordinary pipeline): resolve recipient name (NAME_NOT_FOUND / NAME_EXPIRED / NAME_OWNER_MISMATCH)",
    "tools/seallink_verifier.py:11601-11611, 11633-11640  Phase 2 compares gp['recipient']['name'] strings only; no resolve_name() for the recipient",
]


def main() -> int:
    cases = {c["id"]: c for c in json.loads((root / "vectors" / "security-conformance.json").read_text())["cases"]}
    case = cases["d8-2a-federation-direct-hop-with-manifest-admit"]
    inp = case["inputs"]
    grant = inp["grant"]
    rcpt = grant["payload"]["recipient"]
    v = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])

    def run(chain_dict: dict) -> sv.VerifierResult:
        return v.verify_federation_disclosure(
            inp["policy"], inp["peer_ctx"], grant, chain=sv.ChainView(chain_dict), journal=sv.FencedJournal.from_dict(inp["journal"])
        )

    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print(f"grant.recipient = mode={rcpt['mode']} name={rcpt['name']} registration={rcpt['registration']['txid'][:16]}..:{rcpt['registration']['vout']}")
    print(f"names present in ChainView: {sorted(inp['chain']['names'])}")

    # (A) Published vector, unchanged: recipient name is NOT registered at all.
    ra = run(inp["chain"])
    absent = rcpt["name"] not in inp["chain"]["names"]
    print(f"\n(A) published vector, recipient name absent from chain={absent}")
    print("    expected by prose : REFUSE (recipient NamePin cannot be confirmed; ordinary pipeline says NAME_NOT_FOUND)")
    print(f"    actual            : {ra.verdict} {ra.refusal_code} journal_writes={len(ra.journal_writes)}")

    # (B) Attacker re-registers the spelling under a different registration + owner key.
    atk_sk = sl.deterministic_privkey("poc-authz-fed-attacker-owner")
    atk_pol = {"kind": "key", "pk": sl.compressed_pubkey(atk_sk)}
    atk_reg = {"txid": sl.sha256(b"poc-authz-fed-attacker-reg").hex(), "vout": 0}
    chain_b = copy.deepcopy(inp["chain"])
    tip = chain_b["tip_height"]
    chain_b["names"][rcpt["name"]] = sv.make_name_history(rcpt["name"], atk_reg, atk_pol, {}, first_height=tip - 20, update_height=tip - 10)
    nrec, nerr = v.resolve_name(
        rcpt["name"], sv.ChainView(chain_b), expected_owner_policy=rcpt["owner_policy"], expected_registration=rcpt["registration"]
    )
    rb = run(chain_b)
    print("\n(B) spelling now registered by an ATTACKER (different registration + owner_policy)")
    print(f"    resolve_name(pinned registration/owner_policy from the grant) -> {nerr}")
    print("    expected by prose : REFUSE (NAME_OWNER_MISMATCH-class; PII must reach the exact pinned recipient)")
    print(f"    actual            : {rb.verdict} {rb.refusal_code} details={rb.details}")

    # (C) Control: the ordinary SPEC-06 pipeline refuses a grant whose named recipient is unregistered.
    ctl = cases["branch-recipient-name-missing"]
    ci = ctl["inputs"]
    v_core = sv.Tier1Verifier()
    rc = v_core.verify_invocation(
        ci["invocation"], ci["bundle"], sv.ChainView(ci["chain"]), sv.FencedJournal.from_dict(ci["journal"]), ci["executor_cfg"],
        actual_message_meta=ci.get("actual_message_meta"),
    )
    print("\n(C) control: ordinary invocation pipeline, named recipient unregistered (published case branch-recipient-name-missing)")
    print(f"    actual            : {rc.verdict} {rc.refusal_code}")

    ok = (
        absent
        and ra.verdict == "ADMIT"
        and nerr in ("NAME_OWNER_MISMATCH", "NAME_NOT_FOUND")
        and rb.verdict == "ADMIT"
        and rc.verdict == "REFUSE"
        and rc.refusal_code == "NAME_NOT_FOUND"
    )
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
