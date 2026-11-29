#!/usr/bin/env python3
"""
PoC 07 [MEDIUM]: `SL-IDEN-003` Dormant `{"p": H}` Role-Key Collision Bypass in
  Tier1Verifier.resolve_manifest() (tools/seallink_verifier.py:2896-2902)

Normative requirement (SPEC-03 §1.2 SL-IDEN-003):
  "NOR may any dormant or active {"p": H} equal SHA256(JCS({"m":1,"pks":[k]}))
   for any known owner_policy, link.*, nostr, or disclosed bip340 AuthEntry/DeviceEntry
   key k (NAME_VALUE_INVALID on any collision). ... verifiers deterministically enforce
   disjointness across every key observable on-chain and every key disclosed in the
   current verification context (including computing SHA256(JCS({"m":1,"pks":[k]}))
   against every dormant {"p": H} pin in link.*)."

Bug:
  resolve_manifest() checks pairwise disjointness among `_collect_role_key_sets(name_rec, man)`
  ONLY, and NEVER calls `_collect_dormant_role_pin_hashes(name_rec)` to check revealed keys in
  `manifest.role_policies.<role>` against OTHER roles' dormant `{"p": H}` pins!

Scenario:
  - link.grant = {"p": SHA256(JCS({"m": 1, "pks": [K_shared, K_other]}))}  (expanded in manifest.role_policies.grant)
  - link.cred  = {"p": SHA256(JCS({"m": 1, "pks": [K_shared]}))}           (dormant — omitted from manifest.role_policies)
  - Contrast: resolve_role_policy() DOES reject this with NAME_VALUE_INVALID,
    whereas resolve_manifest() (and verify_auth_challenge / verify_set_entry using it)
    FAILS to detect the collision and ADMITS the manifest!
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"poc07:{label}".encode()).hex()


def main() -> None:
    fx = rm._base_invocation_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)

    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc07-own"))}
    k_shared = sl.xonly_pubkey(sl.deterministic_privkey("poc07-shared"))
    k_other = sl.xonly_pubkey(sl.deterministic_privkey("poc07-other"))
    grant_pol = {"m": 1, "pks": sorted([k_shared, k_other])}
    cred_pol_dormant = {"m": 1, "pks": [k_shared]}

    h_grant = sl.sha256(sl.jcs_encode(grant_pol)).hex()
    h_cred_dormant = sl.sha256(sl.jcs_encode(cred_pol_dormant)).hex()
    assert h_grant != h_cred_dormant

    # Manifest reveals role_policies.grant ([k_shared, k_other]), while link.cred remains dormant ({"p": h_cred_dormant})
    man = {
        "network": "main",
        "owner": "id/colliding",
        "role_policies": {"grant": grant_pol},
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    man_h = sl.content_addr(man)
    reg = {"txid": _h32("reg"), "vout": 0}
    nval = {
        "link": {
            "cred": {"p": h_cred_dormant},
            "grant": {"p": h_grant},
        },
        "m": {"h": man_h, "s": 1},
    }
    chain_raw["names"]["id/colliding"] = sv.make_name_history(
        "id/colliding", reg, own_pol, nval, first_height=748000, update_height=749000
    )
    chain_raw["manifests"][man_h] = man
    chain = sv.ChainView(chain_raw)

    # 1. resolve_name succeeds (neither hash collides; keys not directly exposed in name-value)
    nrec, nerr = verifier.resolve_name("id/colliding", chain)
    assert nerr is None and nrec is not None
    print(f"[1] resolve_name('id/colliding'): err={nerr}")

    # 2. Control: resolve_role_policy('grant', grant_pol) DOES catch the dormant link.cred collision!
    _, rerr = verifier.resolve_role_policy(nrec, "grant", grant_pol)
    print(f"[2] Control resolve_role_policy('grant', grant_pol): err={rerr} (expected NAME_VALUE_INVALID)")
    assert rerr == "NAME_VALUE_INVALID"

    # 3. EXPLOIT: resolve_manifest() ALSO has both nrec (dormant link.cred) and man (role_policies.grant),
    #    yet FAILS to check dormant role pin hashes and ADMITS the manifest!
    resolved_man, merr = verifier.resolve_manifest("id/colliding", nrec, {man_h: man}, chain)
    print(f"[3] EXPLOIT resolve_manifest('id/colliding'): err={merr}, admitted={resolved_man is not None}")
    assert merr is None and resolved_man is not None

    print("\nCONFIRMED MEDIUM: resolve_manifest() fails SL-IDEN-003 dormant {'p': H} disjointness check!")


if __name__ == "__main__":
    main()
