#!/usr/bin/env python3
"""PoC: SPEC-03 §3.1 statement signer matrix contradicts vectors + reference for migration statements.

Prose (spec/SPEC-03-identity-and-custody.md:103-104, statement_kind signer matrix):
  "migration-accept" -> **`link.grant` (`bip340` `SignatureSet`) ONLY**
  "migration-fence"  -> **Outgoing source `service.receipt_key` (`bip340` `SignatureSet`) ONLY**

Reference / vectors:
  A. vectors/security-conformance.json `d8-2a-migration-activate-full-proofs-admit` (expected ADMIT) carries a
     migration-accept signed by the destination `service.receipt_key`, NOT by its on-chain `link.grant`
     (tools/seallink_verifier.py:11403-11404 passes expected_policy = dest receipt_key).
  B. The same vector with migration-accept re-signed by the destination's real `link.grant` key (the ONLY signer the
     prose permits) is REFUSED by the reference.
  C. Standalone `verify_statement` (runner `statement`, tools/seallink_verifier.py:8624-8638) verifies EVERY
     non-device statement against `link.grant`: it REFUSES the receipt_key-signed migration-fence the prose mandates
     and ADMITS a link.grant-signed migration-fence the prose forbids.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASE_ID = "d8-2a-migration-activate-full-proofs-admit"
MODS = ["core", "service-migration"]


def name_value(chain: dict, name: str) -> dict:
    upd = chain["names"][name]["updates"][-1]
    return json.loads(sl.parse_name_output(bytes.fromhex(upd["output_script_hex"]))["value"])


def main() -> int:
    doc = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    case = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    inp = case["inputs"]
    mig_p = inp["migration"]["payload"]
    dest = mig_p["dest_executor"]
    accept = inp["dest_accept_stmt"]
    dest_man = next(m for m in inp["manifests"].values() if m.get("owner") == dest["name"])
    dest_rcpt = dest_man["service"]["receipt_key"]
    dest_link_grant = name_value(inp["chain"], dest["name"])["link"]["grant"]
    accept_signer = accept["signatures"]["policy"]["pks"]

    print("prose : spec/SPEC-03-identity-and-custody.md:103  migration-accept signer = `link.grant` ONLY")
    print("prose : spec/SPEC-03-identity-and-custody.md:104  migration-fence  signer = source `service.receipt_key` ONLY")
    print(f"vector: {CASE_ID} expected = ({case['expected_verdict']}, {case['expected_refusal']})")
    print(f"  dest name                : {dest['name']}")
    print(f"  dest on-chain link.grant : {dest_link_grant}")
    print(f"  dest service.receipt_key : {dest_rcpt}")
    print(f"  migration-accept signer  : {accept_signer}")

    # --- A. Vector as shipped: migration-accept signed by receipt_key (forbidden by prose) -> ADMIT
    a_res = bss.execute_security_case(case)
    a_signed_by_rcpt = accept_signer == [dest_rcpt] and dest_rcpt != dest_link_grant
    print(f"A. reference verdict on shipped vector (accept signed by receipt_key != link.grant): {a_res}")
    print("   expected by prose: REFUSE (receipt_key is not `link.grant`)")

    # --- B. Same vector, migration-accept re-signed by the destination's real link.grant key -> REFUSE
    gr_sk = sl.deterministic_privkey("d8:d8-mg-dest-gr")  # builder label in tools/build_draft8_suite.py:1394
    assert sl.xonly_pubkey(gr_sk) == dest_link_grant, "derived key must equal on-chain link.grant"
    case_b = copy.deepcopy(case)
    case_b["inputs"]["dest_accept_stmt"] = sl.sign_envelope(copy.deepcopy(accept["payload"]), [gr_sk])
    b_res = bss.execute_security_case(case_b)
    print(f"B. reference verdict with migration-accept re-signed by dest link.grant: {b_res}")
    print("   expected by prose: ADMIT (`link.grant` is the ONLY permitted signer)")

    # --- C. Standalone statement entry point (runner `statement`) on the shipped statements
    v = sv.Tier1Verifier(enabled_modules=MODS)
    chain = sv.ChainView(inp["chain"])
    c1 = v.verify_statement(accept, chain)
    print(f"C1. verify_statement(shipped receipt_key-signed migration-accept): ({c1.verdict}, {c1.refusal_code})"
          "   [same object that verify_migration ADMITs in A]")
    fence = inp["export_bundle"]["fencing_statement"]
    src = mig_p["source_executor"]
    src_man = next(m for m in inp["manifests"].values() if m.get("owner") == src["name"])
    fence_by_rcpt = fence["signatures"]["policy"]["pks"] == [src_man["service"]["receipt_key"]]
    c2 = v.verify_statement(fence, chain)
    print(f"C2. verify_statement(shipped migration-fence signed by source receipt_key={fence_by_rcpt}): "
          f"({c2.verdict}, {c2.refusal_code})   expected by prose: ADMIT")

    # link.grant-signed migration-fence (forbidden signer) on a self-built fixture
    fx = copy.deepcopy(rm._base_invocation_fixture())
    alice = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    host = {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]}
    now = fx["chain"]["now"]
    h = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731
    fence_p = {
        "genesis": rm.GENESIS_MAIN, "issuer": alice, "network": "main", "not_after": now + 600, "not_before": now,
        "seq": 1, "statement_kind": "migration-fence",
        "subject": {"dest_executor": host, "holder": alice, "inventory_sha256": h("inv"), "migration_id": h("mig"),
                    "predecessor_grant_seals": [], "source_journal_commitment": h("jc"), "source_journal_pos": 1},
        "type": "seallink-statement/1",
    }
    alice_gr = fx["_keys"]["alice_gr"]
    assert name_value(fx["chain"], "id/alice")["link"]["grant"] == alice_gr["xonly"]
    c3 = v.verify_statement(sl.sign_envelope(fence_p, [alice_gr["sk"]]), sv.ChainView(fx["chain"]))
    print(f"C3. verify_statement(migration-fence signed by issuer link.grant, no receipt_key involved): "
          f"({c3.verdict}, {c3.refusal_code})   expected by prose: REFUSE (receipt_key ONLY)")

    confirmed = (
        a_signed_by_rcpt
        and a_res == ("ADMIT", None)
        and b_res[0] == "REFUSE"
        and c2.verdict == "REFUSE"
        and c3.verdict == "ADMIT"
    )
    print()
    print("SUMMARY: migration-accept -> vectors+verify_migration require dest receipt_key, prose requires link.grant ONLY;")
    print("         migration-fence  -> standalone verify_statement requires link.grant, prose requires receipt_key ONLY.")
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
