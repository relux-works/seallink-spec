#!/usr/bin/env python3
"""
PoC 09 [MEDIUM]: `verify_auth_challenge()` (L3013-3018) & `verify_auth_upgrade()` (L3162-3167)
  Reject Valid NamePin `service_id` (e.g. `id/sso-host`) Even When Explicit `expected_rp_id`
  Matches Exactly (`AND` vs `OR` Spec↔Code Bug)

Normative requirement (SPEC-03 §5 L165, L168):
  "clients MUST derive service_id directly from the authenticated transport channel (the
   verified HTTPS origin host or verified provider NamePin identity) ... for fido2-*,
   verifying rp_id strictly against explicit expected_rp_id if configured, or strictly
   matching the parsed ASCII hostname of service_id"

Bug:
  Both verify_auth_challenge (L3015-3016) and verify_auth_upgrade (L3164-3165) evaluate:
      (expected_rp_id is not None and sig_rp_id != expected_rp_id)
      or not _rp_id_matches_service(sig_rp_id, service_id)
  requiring BOTH conditions simultaneously instead of `if expected_rp_id is not None: ... else: ...`.
  Because `_rp_id_matches_service` rejects any `service_id` containing `/` (L278), FIDO2
  authentication and account upgrade are completely broken for NamePin `service_id`s
  even when the verifier explicitly configures `expected_rp_id = "sso.example.org"`.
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
    return sl.sha256(f"poc09:{label}".encode()).hex()


def _spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def main() -> None:
    fx = rm._base_invocation_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    now = chain_raw["now"]

    sk = sl.deterministic_p256_privkey("poc09-p256")
    pk = sl.p256_compressed_pubkey(sk)
    sa_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc09-sa"))}
    sa_tx = _h32("sa-tx")
    chain_raw["txs"][sa_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": _spk(sa_pol)}}}
    ah, aps = rm.make_salted_auth_set(
        "id/alice",
        [{"alg": "fido2-es256", "key": pk, "label": "yk", "presence": "uv", "rp_id": "sso.example.org", "seal": {"script_policy": sa_pol, "txid": sa_tx, "vout": 0}}],
        salt_prefix="poc09",
    )
    man = rm.bind_sets_manifest(
        chain_raw, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"],
        auth_head=ah, extra_link={"grant": fx["_keys"]["alice_gr"]["xonly"]},
    )
    chain = sv.ChainView(chain_raw)
    verifier = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS_MAIN,
        enabled_modules={"core", "webauthn-fido2"},
    )

    # 1. Valid FIDO2 AuthChallenge using NamePin service_id="id/sso-host" + explicit expected_rp_id="sso.example.org"
    n1 = _h32("n1")
    j1 = sv.FencedJournal(journal_id=_h32("j1"))
    j1.auth_nonces[n1] = {"expires_at": now + 60, "issued_at": now, "service_id": "id/sso-host", "used": False}
    ac_p = {
        "auth_alg": "fido2-es256",
        "auth_pubkey": pk,
        "expires_at": now + 60,
        "genesis": GENESIS_MAIN,
        "issued_at": now,
        "name": "id/alice",
        "network": "main",
        "nonce": n1,
        "rp_id": "sso.example.org",
        "service_id": "id/sso-host",
        "type": "seallink-auth-challenge/1",
    }
    ac_env = sl.sign_envelope(ac_p, [sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org", fido2_flags=0x05)
    res1 = verifier.verify_auth_challenge(
        ac_env, chain, j1, "id/sso-host",
        presented_manifests={sl.content_addr(man): man},
        auth_proof=aps[0],
        expected_rp_id="sso.example.org",
    )
    print(f"[1] verify_auth_challenge (service_id='id/sso-host', expected_rp_id='sso.example.org'): {res1.verdict} ({res1.refusal_code})")
    assert res1.verdict == "REFUSE" and res1.refusal_code == "AUTH_CHALLENGE_INVALID"

    # 2. Valid FIDO2 AuthUpgrade using NamePin service_id="id/sso-host" + explicit expected_rp_id="sso.example.org"
    n2 = _h32("n2")
    j2 = sv.FencedJournal(journal_id=_h32("j2"))
    j2.auth_nonces[n2] = {"expires_at": now + 60, "issued_at": now, "service_id": "id/sso-host", "used": False}
    au_p = {
        "account_id": "acct-1",
        "auth_alg": "fido2-es256",
        "auth_pubkey": pk,
        "expires_at": now + 60,
        "firstupdate_txid": fx["_alice_reg"]["txid"],
        "genesis": GENESIS_MAIN,
        "issued_at": now,
        "name": "id/alice",
        "network": "main",
        "nonce": n2,
        "rp_id": "sso.example.org",
        "service_id": "id/sso-host",
        "type": "seallink-auth-upgrade/1",
    }
    au_env = sl.sign_envelope(au_p, [sk], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org", fido2_flags=0x05)
    res2 = verifier.verify_auth_upgrade(
        au_env, "id/sso-host", pk, chain, j2,
        presented_manifests={sl.content_addr(man): man},
        expected_provisional_auth_alg="fido2-es256",
        expected_provisional_rp_id="sso.example.org",
        expected_rp_id="sso.example.org",
        auth_proof=aps[0],
    )
    print(f"[2] verify_auth_upgrade (service_id='id/sso-host', expected_rp_id='sso.example.org'): {res2.verdict} ({res2.refusal_code})")
    assert res2.verdict == "REFUSE" and res2.refusal_code == "AUTH_CHALLENGE_INVALID"

    print("\nCONFIRMED MEDIUM: Explicit expected_rp_id cannot override _rp_id_matches_service for NamePin service_id!")


if __name__ == "__main__":
    main()
