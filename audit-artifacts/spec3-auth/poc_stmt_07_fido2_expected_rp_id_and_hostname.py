#!/usr/bin/env python3
"""
PoC STMT-07 (LOW, spec <-> code contradiction, fail-closed direction) — FIDO2 `rp_id` binding in
`verify_auth_challenge` / `verify_auth_upgrade` requires BOTH `expected_rp_id` equality AND a
hostname-suffix match against `service_id`, where the spec says "expected_rp_id if configured, OR
the hostname of service_id". A service whose `service_id` is its verified provider name (the form
the spec itself allows and the refusal matrix uses: `"id/mail-host-a"`) can never admit a FIDO2
login, even with an explicitly configured `expected_rp_id`.

Normative text (spec/SPEC-03-identity-and-custody.md:165, SPEC-03 §5 item 1):
  * "clients MUST derive `service_id` directly from the authenticated transport channel (the
    verified HTTPS origin host OR verified provider `NamePin` identity ...)"
  * "for `fido2-*`, verifying `rp_id` strictly against explicit `expected_rp_id` if configured, or
    strictly matching the parsed ASCII hostname of `service_id` (... `AUTH_CHALLENGE_INVALID`)".

Verifier (tools/seallink_verifier.py `verify_auth_challenge` l.3011-3018, same in
`verify_auth_upgrade` l.3160-3167):
    if (not isinstance(sig_rp_id, str)
        or (expected_rp_id is not None and sig_rp_id != expected_rp_id)
        or not _rp_id_matches_service(sig_rp_id, service_id)):      # <- unconditional
        return REFUSE AUTH_CHALLENGE_INVALID
  `_rp_id_matches_service` (l.270-296) returns False for any `service_id` containing "/" .

Controls
  * POSITIVE: hostname `service_id` whose host is under `rp_id` admits.
  * NEGATIVE: configured `expected_rp_id` different from the signed `rp_id` refuses
    `AUTH_CHALLENGE_INVALID`.

Exit status: 0 iff a challenge whose `rp_id` EQUALS the configured `expected_rp_id` is refused
solely because `service_id` is a provider-name identity.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
RP_ID = "example.org"


def _h(label: str) -> str:
    return rm._h32("stmt07:" + label)


def main() -> int:
    fx = rm._base_invocation_fixture()
    chain = fx["chain"]
    now = chain["now"]
    sk = sl.deterministic_p256_privkey("stmt07-passkey")
    pk = sl.p256_compressed_pubkey(sk)
    seal_pol = {"kind": "key", "pk": rm._kp("stmt07:auth-seal")["comp"]}
    seal_tx = _h("auth-seal-tx")
    chain["txs"][seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
    head, proofs = rm.make_salted_auth_set(
        "id/alice", [{"alg": "fido2-es256", "key": pk, "label": "passkey", "presence": "uv", "rp_id": RP_ID,
                      "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}}], salt_prefix="stmt07",
    )
    man = rm.bind_sets_manifest(chain, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], auth_head=head,
                                extra_link={"grant": fx["_keys"]["alice_gr"]["xonly"]})
    man_h = sl.content_addr(man)

    def attempt(service_id: str, tag: str, expected_rp_id: str | None) -> str:
        nonce = _h("nonce-" + tag)
        payload: dict[str, Any] = {
            "auth_alg": "fido2-es256", "auth_pubkey": pk, "expires_at": now + 60, "genesis": GEN, "issued_at": now,
            "name": "id/alice", "network": "main", "nonce": nonce, "rp_id": RP_ID, "service_id": service_id,
            "type": "seallink-auth-challenge/1",
        }
        env = sl.sign_envelope(payload, [sk], alg="fido2-es256", rp_id=RP_ID, origin="https://sso.example.org", fido2_flags=0x05)
        journal = sv.FencedJournal.from_dict({
            "auth_nonces": {nonce: {"expires_at": now + 60, "issued_at": now, "service_id": service_id, "used": False}},
            "journal_id": _h("journal-" + tag),
        })
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
                             require_jsonschema=True, enabled_modules=["core", "webauthn-fido2"])
        res = v.verify_auth_challenge(env, sv.ChainView(copy.deepcopy(chain)), journal, service_id, {man_h: man},
                                      auth_proof=proofs[0], expected_rp_id=expected_rp_id)
        return res.refusal_code or res.verdict

    pos = attempt("sso.example.org", "pos", None)
    pos_cfg = attempt("sso.example.org", "pos-cfg", RP_ID)
    neg = attempt("sso.example.org", "neg", "other.example.net")
    contra = attempt("id/mail-host-a", "contra", RP_ID)

    print(f"POSITIVE  service_id=sso.example.org, no expected_rp_id            : {pos}")
    print(f"POSITIVE  service_id=sso.example.org, expected_rp_id={RP_ID}   : {pos_cfg}")
    print(f"NEGATIVE  service_id=sso.example.org, expected_rp_id=other.example.net : {neg}   (spec: AUTH_CHALLENGE_INVALID)")
    print(f"CONTRA    service_id=id/mail-host-a,  expected_rp_id={RP_ID}   : {contra}   (spec: ADMIT — rp_id equals the configured expected_rp_id)")

    ok = pos == "ADMIT" and pos_cfg == "ADMIT" and neg == "AUTH_CHALLENGE_INVALID" and contra == "AUTH_CHALLENGE_INVALID"
    print("RESULT:", "CONTRADICTION REPRODUCED — expected_rp_id is ANDed with the service_id hostname rule" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
