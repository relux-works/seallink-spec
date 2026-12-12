"""S4-C6 -- 0x07 contract-anchor authorship requires spending with a party's BIP-340 grant key, which
registry/key-roles.json forbids for chain transactions.

ID(s):     S4-C6 (S4 section contradiction list C6)
Class:     II  (prose + vectors + reference vs normative registry; SL-ARCH-010 registry/vector disagreement)
Severity:  LOW (key-hygiene / determinism: a registry-compliant key-only party can never author a valid
           0x07 anchor, and the vectors model the forbidden key reuse; no direct bypass)

Claim.  SPEC-05:58 requires the confirmed 0x07 contract anchor to carry "a party-authored input. The spent
input must authenticate the complete pinned owner script or satisfy the signing policy through a matching
single-key input for threshold one or a matching multisig".  For a key-only party (no name_pin) the only
policy is its BIP-340 `signing_policy` (the `grant` role), so it must reuse that key in an on-chain ECDSA
P2WPKH spend.  registry/key-roles.json lists, for role `grant`, `forbidden_operations: ["chain_transactions",
"seal_spends", ...]`, and `name_owner` (allowed: name operations, 0x0b/0x10/0x13) forbids
`ordinary_fee_funding`.  The reference accepts a witness pubkey whose x-coordinate equals a party's x-only
grant key (tools/seallink_verifier.py:18003-18016), and the normative vector
`d26-fix13-fork2-hformation-post-rot-admit` itself anchors the contract with client-1's grant key spent as
P2WPKH.  This PoC shows (a) that vector's anchor input is the grant key, (b) a key-only party (worker-1)
can only anchor by the same forbidden reuse and the reference then accepts the anchor, and (c) control: an
unrelated Profile-W key is rejected (CHAIN_FRAME_INVALID, vector d28-unrelated-contract-anchor).

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:58; registry/key-roles.json (roles grant, name_owner);
               spec/SPEC-00-architecture.md:113 (SL-ARCH-010).
Code anchors:  tools/seallink_verifier.py:17988-18022 (_contract_anchor authorship).
Minimal fix:   Either add `contract_anchor (0x07)` as an allowed chain operation of a dedicated key role
               (e.g. a per-party anchor key declared in the contract) or allow the grant key only for 0x07
               in key-roles.json, and state it in SPEC-05:58.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-C6"


def main() -> int:
    roles = {r["role"]: r for r in json.loads((ROOT / "registry/key-roles.json").read_text())["roles"]}
    grant_forbids = "chain_transactions" in roles["grant"]["forbidden_operations"]
    owner_allows_anchor = any("0x07" in op or "CONTRACT" in op.upper() for op in roles["name_owner"]["allowed_operations"])
    print(f"key-roles: grant forbids chain_transactions={grant_forbids}; name_owner allowed ops include 0x07={owner_allows_anchor}; "
          f"name_owner forbids ordinary_fee_funding={'ordinary_fee_funding' in roles['name_owner']['forbidden_operations']}")
    l58 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()[57]
    assert "a party-authored input" in l58 and "matching single-key input for threshold one" in l58
    ok = grant_forbids and not owner_allows_anchor

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    by = {c["id"]: c for c in doc["cases"]}
    case = copy.deepcopy(by["d26-fix13-fork2-hformation-post-rot-admit"])
    inp = case["inputs"]
    parties = {p["party_id"]: p for p in inp["contract"]["parties"]}
    tx = inp["chain"]["txs"][inp["contract_anchor_txid"]]
    wit_pk = tx["inputs"][0]["witness"][-1]
    uses_grant = wit_pk[2:] == parties["client-1"]["signing_policy"]["pks"][0]
    got = bss.execute_security_case(copy.deepcopy(case))
    print(f"(a) vector anchor input pubkey {wit_pk[:10]}.. is client-1's BIP-340 grant key: {uses_grant}; verdict with anchor {got}")
    ok &= uses_grant and got == ("ADMIT", None)

    # (b) A key-only party (no name_pin) has no compliant way to author 0x07: reuse its grant key.
    assert "name_pin" not in parties["worker-1"]
    kp = copy.deepcopy(case)
    ki = kp["inputs"]
    ktx = ki["chain"]["txs"][ki["contract_anchor_txid"]]
    coin = ktx["inputs"][0]
    pol = {"kind": "key", "pk": "02" + parties["worker-1"]["signing_policy"]["pks"][0]}
    new_in = rm.make_policy_input(coin["prev_txid"], coin["prev_vout"], pol)
    ki["chain"]["txs"][coin["prev_txid"]]["outputs"][str(coin["prev_vout"])]["script_pubkey_hex"] = new_in["prevout_script_pubkey_hex"]
    ktx["inputs"][0] = new_in
    got_k = bss.execute_security_case(kp)
    print(f"(b) anchor authored by key-only worker-1's grant key reused as P2WPKH: {got_k}")
    ok &= got_k == ("ADMIT", None)

    # (c) Control: an unrelated (registry-compliant funding) key does not establish authorship.
    ctl = copy.deepcopy(by["d28-unrelated-contract-anchor"])
    got_c = bss.execute_security_case(ctl)
    print(f"(c) control d28-unrelated-contract-anchor (unrelated funding key): {got_c}")
    ok &= got_c == ("REFUSE", "CHAIN_FRAME_INVALID")

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
