#!/usr/bin/env python3
"""PoC: optional module `webauthn-fido2` — four prose <-> reference divergences.

(1) expected_rp_id is ANDed with service_id-hostname matching, prose says OR.
    Prose spec/SPEC-03-identity-and-custody.md:165: "for `fido2-*`, verifying `rp_id` strictly against explicit
      `expected_rp_id` if configured, or strictly matching the parsed ASCII hostname of `service_id`".
      (:165 also allows `service_id` = "verified provider `NamePin` identity", which has no hostname.)
    Code  tools/seallink_verifier.py:3013-3018:  `(expected_rp_id is not None and rp != expected_rp_id)
      or not _rp_id_matches_service(rp, service_id)`  -> BOTH must hold.
(2) clientData.origin `http://<sub>.localhost[:port]` is admitted for rp_id == "localhost".
    Prose spec/SPEC-01-wire-and-crypto.md:88: for `rp_id == "localhost"`, `http://localhost[:<1..65535>]` or
      `https://localhost[:<1..65535>]`; "Any other scheme (`http://evil.com`, ...) MUST refuse `WIRE_SIGNATURE`".
    Code  tools/seallink_ref.py:1288-1305: any http:// origin whose host equals OR ends with ".localhost".
(3) ED=1 extension data: prose requires "exactly one well-formed, bounded-depth CBOR map ([RFC8949])"
    (spec/SPEC-01-wire-and-crypto.md:81); code (tools/seallink_ref.py:1166-1251) additionally refuses RFC 8949
    well-formed indefinite-length maps and duplicate keys, and hard-codes an unspecified depth bound of 16.
(4) clientDataJSON: prose demands a "strict RFC 8259 / I-JSON parser" (spec/SPEC-01-wire-and-crypto.md:84);
    code (tools/seallink_ref.py:1308-1329, json.loads) admits lone-surrogate escapes that I-JSON (RFC 7493 §2.1) forbids.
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
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

FIDO = ["core", "webauthn-fido2"]


def h32(s: str) -> str:
    return sl.sha256(("poc-fido:" + s).encode()).hex()


def main() -> int:
    ok_all = True

    # ------------------------------------------------------------------ (1) expected_rp_id OR service_id hostname
    fx = copy.deepcopy(rm._base_invocation_fixture())
    ch = fx["chain"]
    now = ch["now"]
    sk = sl.deterministic_p256_privkey("poc-fido:passkey")
    pk = sl.p256_compressed_pubkey(sk)

    def challenge(service_id: str) -> dict:
        p = {"auth_alg": "fido2-es256", "auth_pubkey": pk, "expires_at": now + 60, "genesis": rm.GENESIS_MAIN,
             "issued_at": now, "network": "main", "nonce": h32("n:" + service_id), "rp_id": "example.org",
             "service_id": service_id, "type": "seallink-auth-challenge/1"}
        return sl.sign_envelope(p, [sk], alg="fido2-es256", rp_id="example.org", origin="https://example.org")

    def auth(service_id: str, expected_rp_id: str | None) -> str:
        env = challenge(service_id)
        p = env["payload"]
        j = sv.FencedJournal.from_dict({"auth_nonces": {p["nonce"]: {"expires_at": p["expires_at"], "issued_at": p["issued_at"],
                                                                      "service_id": service_id, "used": False}},
                                        "journal_id": h32("j")})
        res = sv.Tier1Verifier(enabled_modules=FIDO).verify_auth_challenge(
            env, sv.ChainView(ch), j, service_id, {}, expected_rp_id=expected_rp_id)
        return f"{res.verdict} {res.refusal_code}"

    print("(1) prose spec/SPEC-03-identity-and-custody.md:165  rp_id == expected_rp_id if configured, OR hostname(service_id)")
    print("    code  tools/seallink_verifier.py:3013-3018      requires BOTH")
    r_ctrl = auth("sso.example.org", None)
    r_ctrl2 = auth("sso.example.org", "example.org")
    r_bad = auth("sso.example.org", "other.org")
    r_pin = auth("id/sso-provider", "example.org")
    r_host = auth("https://api.example.net", "example.org")
    print(f"    control  service_id=sso.example.org, expected_rp_id unset          -> {r_ctrl}")
    print(f"    control  service_id=sso.example.org, expected_rp_id=example.org    -> {r_ctrl2}")
    print(f"    control  service_id=sso.example.org, expected_rp_id=other.org      -> {r_bad}")
    print(f"    service_id=id/sso-provider (NamePin identity), expected_rp_id=example.org -> {r_pin}   prose: ADMIT")
    print(f"    service_id=https://api.example.net, expected_rp_id=example.org            -> {r_host}   prose: ADMIT")
    c1 = (r_ctrl == r_ctrl2 == "ADMIT None" and r_bad == "REFUSE AUTH_CHALLENGE_INVALID"
          and r_pin == "REFUSE AUTH_CHALLENGE_INVALID" and r_host == "REFUSE AUTH_CHALLENGE_INVALID")
    print(f"    contradiction reproduced: {c1}")
    ok_all &= c1

    # ------------------------------------------------------------------ (2)-(4) primitive-level fido2_verify_entry
    digest = sl.sha256(b"poc-fido-digest")

    def verify(rp_id: str, *, origin: str | None = None, flags: int = 0x05, ext: bytes = b"", cd_raw: bytes | None = None) -> bool:
        ad = sl.fido2_make_authenticator_data(rp_id, flags=flags, sign_count=1, extensions_cbor=ext)
        cd = cd_raw if cd_raw is not None else json.dumps(
            {"type": "webauthn.get", "challenge": sl.base64url_nopad(digest), "origin": origin}, separators=(",", ":")).encode()
        sig = sl.p256_sign_low_s(sl.sha256(ad + sl.sha256(cd)), sk)
        return sl.fido2_verify_entry("fido2-es256", digest, pk, sig, ad.hex(), cd.hex(), rp_id)[0]

    print("(2) prose spec/SPEC-01-wire-and-crypto.md:88  rp_id=localhost: only http(s)://localhost[:port]")
    print("    code  tools/seallink_ref.py:1288-1305")
    o_ctrl = verify("localhost", origin="http://localhost:8080")
    o_evil = verify("example.com", origin="http://example.com")
    o_sub = verify("localhost", origin="http://evil.sub.localhost:8080")
    print(f"    control http://localhost:8080 (rp_id=localhost)          -> {'ADMIT' if o_ctrl else 'REFUSE WIRE_SIGNATURE'}")
    print(f"    control http://example.com (rp_id=example.com)           -> {'ADMIT' if o_evil else 'REFUSE WIRE_SIGNATURE'}")
    print(f"    http://evil.sub.localhost:8080 (rp_id=localhost)         -> {'ADMIT' if o_sub else 'REFUSE WIRE_SIGNATURE'}   prose: REFUSE WIRE_SIGNATURE")
    c2 = o_ctrl and not o_evil and o_sub
    print(f"    contradiction reproduced: {c2}")
    ok_all &= c2

    print("(3) prose spec/SPEC-01-wire-and-crypto.md:81  ED=1 -> exactly one well-formed, bounded-depth CBOR map (RFC 8949)")
    print("    code  tools/seallink_ref.py:1166-1251     definite-length only, no duplicate keys, depth <= 16")
    e_ctrl = verify("example.com", origin="https://example.com", flags=0x85, ext=b"\xa0")
    e_indef = verify("example.com", origin="https://example.com", flags=0x85, ext=b"\xbf\xff")
    e_dup = verify("example.com", origin="https://example.com", flags=0x85, ext=bytes.fromhex("a201010102"))
    e_d15 = verify("example.com", origin="https://example.com", flags=0x85, ext=bytes.fromhex("a101" + "81" * 15 + "00"))
    e_d17 = verify("example.com", origin="https://example.com", flags=0x85, ext=bytes.fromhex("a101" + "81" * 17 + "00"))
    fmt = lambda b: "ADMIT" if b else "REFUSE WIRE_SIGNATURE"  # noqa: E731
    print(f"    control empty map a0                         -> {fmt(e_ctrl)}")
    print(f"    indefinite-length empty map bf ff            -> {fmt(e_indef)}   RFC 8949 well-formed -> prose: ADMIT")
    print(f"    duplicate-key map a2 01 01 01 02             -> {fmt(e_dup)}   RFC 8949 well-formed (validity != well-formedness) -> prose: ADMIT")
    print(f"    nested arrays depth 16 / 18 inside the map   -> {fmt(e_d15)} / {fmt(e_d17)}   prose gives no numeric depth bound")
    c3 = e_ctrl and not e_indef and not e_dup and e_d15 and not e_d17
    print(f"    divergence reproduced: {c3}")
    ok_all &= c3

    print("(4) prose spec/SPEC-01-wire-and-crypto.md:84  strict RFC 8259 / I-JSON clientDataJSON parser")
    print("    code  tools/seallink_ref.py:1308-1329     json.loads (admits lone surrogate escapes; RFC 7493 §2.1 forbids)")
    base = '{"type":"webauthn.get","challenge":"%s","origin":"https://example.com"' % sl.base64url_nopad(digest)
    j_ctrl = verify("example.com", cd_raw=(base + "}").encode())
    j_dup = verify("example.com", cd_raw=(base + ',"type":"webauthn.get"}').encode())
    j_sur = verify("example.com", cd_raw=(base + ',"x":"\\ud800"}').encode())
    print(f"    control minimal clientDataJSON               -> {fmt(j_ctrl)}")
    print(f"    control duplicate member                     -> {fmt(j_dup)}")
    print(f"    extra member with lone surrogate \"\\ud800\"   -> {fmt(j_sur)}   I-JSON: REFUSE WIRE_SIGNATURE")
    c4 = j_ctrl and not j_dup and j_sur
    print(f"    divergence reproduced: {c4}")
    ok_all &= c4

    print()
    print("RESULT: CONFIRMED" if ok_all else "RESULT: NOT REPRODUCED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
