"""PC-03 (= S1 contradictions C-1 and C-3, hypothesis S1-H20) -- FIDO2 `https://localhost` and `*.localhost`.

Class:    II (normative texts contradict each other and the schema; the reference follows the
          new draft.28 sentence and refuses with WIRE_SIGNATURE)
Severity: LOW (development-only origins; the reference is the fail-closed side, a clean-room built
          from SPEC-01 §4.1 / SPEC-03 §5 / the schema accepts localhost credentials in production)

Claim
-----
(C-1) SPEC-01 §4.1 (line 93), SPEC-03 §5 (line 190) and RUNNERS.md:85 gate only *HTTP*
localhost behind `allow_localhost_fido2`; `https://localhost[:port]` is allowed outright for
`rp_id == "localhost"`.  The draft.28 sentence at SPEC-01:203 says "Localhost WebAuthn origins
require the explicit development flag even over HTTPS".  The reference follows :203: the corpus
vector `d25-fix13-l12-auth-challenge-localhost-https-admit` only admits because it sets the flag;
the same HTTPS challenge without the flag is refused `WIRE_SIGNATURE`.
(C-3) `schemas/common.schema.json#/$defs/RpIdStr` (and SPEC-01:74) accept `app.localhost`; the §4.1
subdomain ban applies only to `rp_id == "localhost"`; SPEC-01:203 says "Subdomains of localhost
are invalid" (no refusal code given).  The reference passes Step 8 and refuses at Step 9b.4
(`WIRE_SIGNATURE`) even with the development flag on.

Spec anchors
------------
* spec/SPEC-01-wire-and-crypto.md:93 (https://localhost allowed; http://localhost needs the flag).
* spec/SPEC-03-identity-and-custody.md:190 (service_id origins; http://localhost only with the flag).
* vectors/RUNNERS.md:85 (flag "forbids http://localhost[:port] FIDO2 origins unless explicitly enabled").
* spec/SPEC-01-wire-and-crypto.md:203 ("... require the explicit development flag even over HTTPS.
  Subdomains of localhost are invalid.").
* spec/SPEC-01-wire-and-crypto.md:74 + schemas/common.schema.json `RpIdStr`.

Code anchors
------------
* tools/seallink_ref.py:1561 (`_parse_webauthn_origin_tuple`: `host.endswith(".localhost") or
  (host == "localhost" and not allow_http_localhost)`), :1623 (`_fido2_origin_matches_rp_id`, same
  test on rp_id), reached from `verify_signature_set` -> `fido2_verify_entry` (Step 9b.4).

Proposed minimal fix
--------------------
Pick one rule and state it once: either keep :203 and rewrite §4.1 / SPEC-03 §5 / RUNNERS:85 to gate
all localhost origins (and add `*.localhost` rejection to `RpIdStr` so it fails at Step 8 with
`WIRE_MEMBER`), or drop the :203 sentence.  Name the refusal code explicitly.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-03"
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def fido2_statement(rp_id: str, origin: str) -> dict:
    payload = {"body_sha256": "11" * 32, "genesis": GENESIS,
               "issuer": {"name": "id/alice", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc-pc03-owner"))},
                          "registration": {"txid": "22" * 32, "vout": 0}},
               "network": "main", "not_after": 2000000000, "not_before": 1000000000, "seq": 1,
               "statement_kind": "config-section", "subject": {"host_id": "h1", "section": "s"}, "type": "seallink-statement/1"}
    return sl.sign_envelope(payload, [sl.deterministic_p256_privkey("poc-pc03-dev")], alg="fido2-es256",
                            rp_id=rp_id, origin=origin, fido2_flags=0x05)


def main() -> int:
    ok = True
    # --- C-1: https://localhost with rp_id "localhost" ---------------------------------------
    case = load("d25-fix13-l12-auth-challenge-localhost-https-admit")
    pl = case["inputs"]["challenge"]["payload"]
    cdj = json.loads(bytes.fromhex(case["inputs"]["challenge"]["signatures"]["sigs"][0]["client_data_hex"]))
    print(f"[info] vector: service_id={case['inputs']['service_id']} rp_id={pl['rp_id']} origin={cdj['origin']} "
          f"allow_localhost_fido2={case['inputs'].get('allow_localhost_fido2')}")
    v_flag = bss.execute_security_case(case)
    no_flag = copy.deepcopy(case)
    no_flag["inputs"].pop("allow_localhost_fido2")
    v_noflag = bss.execute_security_case(no_flag)
    print(f"[control] HTTPS localhost challenge WITH the dev flag:    {v_flag}")
    print(f"[defect]  HTTPS localhost challenge WITHOUT the dev flag: {v_noflag} "
          "(SPEC-01:93 / SPEC-03:190 / RUNNERS:85 gate only http://localhost -> expected ADMIT)")
    ok &= v_flag == ("ADMIT", None) and v_noflag == ("REFUSE", "WIRE_SIGNATURE") and cdj["origin"].startswith("https://localhost")

    # --- C-3: rp_id "app.localhost" ------------------------------------------------------------
    schema_err = sv.validate_against_schema("schemas/common.schema.json#/$defs/RpIdStr", "app.localhost")
    print(f"[defect]  strict Draft 2020-12 RpIdStr validation of 'app.localhost': {'PASS' if schema_err is None else schema_err}; "
          f"seallink_ref.is_valid_rp_id: {sl.is_valid_rp_id('app.localhost')}")
    ok &= schema_err is None
    sub = fido2_statement("app.localhost", "https://app.localhost")
    good = fido2_statement("app.example.org", "https://app.example.org")
    st_schema = sv.validate_against_schema("schemas/manifest.schema.json#/$defs/Statement", sub)
    print(f"[defect]  statement envelope with rp_id=app.localhost passes the closed Statement schema: {st_schema is None}")
    ok &= st_schema is None
    for flag in (False, True):
        v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "webauthn-fido2"],
                             allow_localhost_fido2=flag)
        r_sub = v.verify_wire_bytes(sl.jcs_encode(sub))
        r_good = v.verify_wire_bytes(sl.jcs_encode(good))
        print(f"[defect]  allow_localhost_fido2={flag}: rp_id app.localhost -> {r_sub[:1] + ((r_sub[1],) if not r_sub[0] else ())}; "
              f"[control] rp_id app.example.org -> ok={r_good[0]}")
        ok &= r_sub == (False, "WIRE_SIGNATURE") and r_good[0] is True
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
