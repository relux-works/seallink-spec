#!/usr/bin/env python3
"""W-17 — opaque `<scheme>:<opaque>` transport addresses carry private / loopback / metadata hosts past the
Step 9b.2 SSRF policy that blocks the very same hosts in `<host>:<port>` form.

Class I (spec permits + reference admits), LOW.

Spec: SPEC-01:235 transport grammar rule (4): colon-bearing endpoints without `://` reject IPv6 literals and
non-public `<host>:<digits>` authorities ("blocking bare 127.0.0.1:22, [::1]:22, localhost:5222, 169.254.169.254:80")
"and otherwise requires strict RFC 3986 opaque <scheme>:<opaque> syntax without @" — the opaque part is never
host-checked, although for xmpp:/sip:/irc: it IS the host to dial (RFC 5122 / RFC 3261 / IRC URI).
Code: tools/seallink_verifier.py `_validate_transport_endpoint` — `ipaddress.ip_address(auth_cand)` runs on the whole
`xmpp:127.0.0.1` token (never an IP), port test fails ('127.0.0.1' is not all digits), opaque fallback returns True.

Driven through the raw_wire runner (Step 8 schema + Step 9b.2) on a seallink-card/1 derived from the published
d7-obj-card-valid-admit vector; negative controls are the host:port spellings the spec explicitly blocks.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sv = U.H, U.sv
R = H.Result("W-17")
BASE = H.case("d7-obj-card-valid-admit")
R.check("base card admits", H.run(BASE), ("ADMIT", None))


def card(transport: str, address: str) -> tuple:
    c = copy.deepcopy(BASE)
    c["inputs"]["object"]["transports"] = [{"address": address, "transport": transport}]
    return H.run(c)


blocked = [("xmpp", "127.0.0.1:5222"), ("xmpp", "localhost:5222"), ("sip", "10.0.0.1:5060"), ("irc", "169.254.169.254:80")]
for tr, addr in blocked:
    R.check(f"NEG  {tr} {addr} (host:port form)", card(tr, addr), ("REFUSE", "WIRE_STRING"))

opaque = [("xmpp", "xmpp:127.0.0.1"), ("xmpp", "xmpp:localhost"), ("sip", "sip:10.0.0.1"), ("irc", "irc:169.254.169.254/x"),
          ("xmpp", "xmpp:0x7f000001"), ("xmpp", "xmpp:127.1"), ("matrix", "matrix:u/alice:127.0.0.1")]
for tr, addr in opaque:
    R.check(f"EXPL {tr} {addr} (opaque form, same host)", card(tr, addr), ("ADMIT", None))

R.finish("CLASS I LOW CONFIRMED")
