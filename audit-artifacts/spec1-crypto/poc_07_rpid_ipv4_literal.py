#!/usr/bin/env python3
"""
F-07 (LOW) — `RpIdStr` is advertised as a "strict RFC-1035 lowercase multi-label DNS name" but the
schema pattern and the reference regex accept IPv4 literals and all-numeric labels; combined with the
suffix rule this lets one `rp_id` such as `"0.1"` match every host whose dotted quad ends in `.0.1`.

Spec   : spec/SPEC-01-wire-and-crypto.md:74 (rule 1) and schemas/common.schema.json:81-88 (description):
         "strict lowercase RFC-1035 multi-label DNS name". RFC 1035 §2.3.1: <label> ::= <letter> [ ... ].
         WebAuthn additionally forbids IP addresses as RP IDs ("valid domain string").
Schema : schemas/common.schema.json:85  pattern `^(localhost|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]...)+)$`
Code   : tools/seallink_ref.py:711 `RP_ID_RE` (same pattern), :1303-1305 origin suffix rule,
         tools/seallink_verifier.py:293-296 `_rp_id_matches_service` suffix rule.

Impact is limited to self-enrolled credentials (a browser will not create a passkey for an IP rp_id),
hence LOW: it is a spec <-> schema <-> code mismatch plus a semantically meaningless "sub-domain" match
between unrelated IP hosts.

Exit code 0 == mismatch reproduced.
"""

from __future__ import annotations

import re

from _common import Report, provisional_fido2_auth_case, sl, sv

R = Report("F-07  RpIdStr admits IPv4 literals / all-numeric labels (spec: strict RFC-1035 DNS name)")

RFC1035_LABEL = re.compile(r"\A[a-z]([a-z0-9-]{0,61}[a-z0-9])?\Z")  # RFC 1035 §2.3.1 (lowercase)


def rfc1035_name(s: str) -> bool:
    labels = s.split(".")
    return len(labels) >= 2 and all(RFC1035_LABEL.match(lbl) for lbl in labels)


R.section("A. Grammar: schema + reference accept what RFC 1035 rejects")
for rp in ("1.2.3.4", "127.0.0.1", "0.1", "10.0"):
    schema_ok = sv.validate_against_schema("schemas/common.schema.json#/$defs/RpIdStr", rp) is None
    R.check(f"rp_id {rp!r}: schema=accept, reference=accept, RFC-1035=reject",
            schema_ok and sl.is_valid_rp_id(rp) and not rfc1035_name(rp),
            f"schema={schema_ok} ref={sl.is_valid_rp_id(rp)} rfc1035={rfc1035_name(rp)}")
R.check("control: 'example.org' is accepted by all three", sl.is_valid_rp_id("example.org") and rfc1035_name("example.org"))

R.section("B. Suffix rule over dotted quads: rp_id '0.1' 'covers' unrelated IP hosts")
for svc in ("10.0.0.1", "192.168.0.1", "127.0.0.1"):
    R.check(f"_rp_id_matches_service('0.1', {svc!r}) is True", sv._rp_id_matches_service("0.1", svc) is True)

R.section("C. End-to-end Tier1Verifier.verify_auth_challenge (provisional mode)")


def e2e(**kw: str) -> tuple[str, str | None]:
    try:
        return provisional_fido2_auth_case(**kw)
    except ValueError as exc:  # a fixed reference signer refuses to build an assertion for an invalid rp_id
        return ("REFUSE", f"reference signer: {exc}")


res = e2e(service_id="192.168.0.1", rp_id="0.1", origin="https://192.168.0.1")
R.check("service 192.168.0.1 accepts a credential scoped to rp_id '0.1' -> ADMIT", res == ("ADMIT", None), str(res))
res = e2e(service_id="1.2.3.4", rp_id="1.2.3.4", origin="https://1.2.3.4")
R.check("IPv4-literal rp_id '1.2.3.4' end-to-end -> ADMIT", res == ("ADMIT", None), str(res))

R.finish(
    "MISMATCH CONFIRMED — RpIdStr is not RFC-1035; IPv4 literals and numeric suffixes are accepted.",
    "NOT REPRODUCED — RpIdStr rejects numeric labels / IP literals (already fixed?).",
)
