#!/usr/bin/env python3
"""
F-02 (MEDIUM) — A valid Core object false-triggers `ACTION_UNSUPPORTED` (Step 9a) or `WIRE_KEY`
(Step 9b.3); the Step 9a verdict additionally depends on the verifier's enabled module set although
the object contains NO FIDO2 construct.

Same root cause as F-01 (name-driven scanners + incomplete `_is_opaque_user_map`,
tools/seallink_verifier.py:333-365 and :384-484), different observable effect:

* verifier.py:358  `if "authenticator_data_hex" in obj or "client_data_hex" in obj: return True`
  fires on the *argument name* inside `Capability.where` / the *avatar name* inside `card.avatars`.
  -> core-only verifiers refuse `ACTION_UNSUPPORTED`; verifiers with `webauthn-fido2` enabled ADMIT.
     The same Core-only object therefore has two different verdicts across conformant deployments.
* verifier.py:434  `if "m" in obj and "pks" in obj and "kind" not in obj:` treats a `where` map with
  argument names `m` and `pks` as a ThresholdPolicy and refuses `WIRE_KEY` on every verifier.

SPEC-01 §7 Step 9b.3 itself promises a *schema-path-driven* pass that skips user-keyed opaque maps;
`Capability.where` and `card.avatars` are user-keyed but missing from both the spec skip-list and the
code skip-list.

Exit code 0 == mismatch reproduced.
"""

from __future__ import annotations

import copy

from _common import Report, core_verifier, fido2_verifier, load_vector, sl, wire

R = Report("F-02  Valid Core objects false-trigger ACTION_UNSUPPORTED / WIRE_KEY (module-dependent verdict)")

t1 = load_vector("trace-01-mail-offline-revoke.json")
base_grant_payload = t1["grant"]["object"]["payload"]
sk = sl.deterministic_privkey("audit-spec1-crypto:issuer")
core = core_verifier()
f2 = fido2_verifier()


def grant_with_where(where: dict) -> dict:
    p = copy.deepcopy(base_grant_payload)
    p["capabilities"] = [{"action": "com.example/webauthn-proxy", "target": p["capabilities"][0]["target"], "where": where}]
    return sl.sign_envelope(p, [sk])


R.section("Control")
ctl = grant_with_where({"folder": {"eq": "x"}})
R.check("where{folder}: core-only OK and fido2-enabled OK", wire(core, ctl) == "OK" and wire(f2, ctl) == "OK")

R.section("A. Step 9a false trigger: argument NAMED client_data_hex / authenticator_data_hex")
for key in ("client_data_hex", "authenticator_data_hex"):
    g = grant_with_where({key: {"eq": "00"}})
    rc, rf = wire(core, g), wire(f2, g)
    R.check(f"where{{{key}}} core-only -> ACTION_UNSUPPORTED (false trigger)", rc == "ACTION_UNSUPPORTED", rc)
    R.check(f"where{{{key}}} fido2-enabled -> OK (no FIDO2 construct present)", rf == "OK", rf)

R.section("B. Step 9b.3 false WIRE_KEY: argument names `m` + `pks`")
g = grant_with_where({"m": {"eq": "1"}, "pks": {"eq": "x"}})
for name, v in (("core-only", core), ("webauthn-fido2", f2)):
    res = wire(v, g)
    R.check(f"where{{m,pks}} [{name}] -> WIRE_KEY although every key in the document is valid", res == "WIRE_KEY", res)

R.section("C. Same through seallink-card/1 `avatars`")
card = {
    "contact": "alice@example.org", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
    "relays": [], "replaces": 0, "role": "owner", "seq": 1, "transports": [], "type": "seallink-card/1",
}
avatar = {"bytes": 1024, "locators": ["https://cdn.example.org/a.png"], "mime": "image/png", "sha256": "11" * 32}
c1 = {**card, "avatars": {"client_data_hex": avatar}}
R.check("avatars{client_data_hex} core-only -> ACTION_UNSUPPORTED", wire(core, c1) == "ACTION_UNSUPPORTED", wire(core, c1))
R.check("avatars{client_data_hex} fido2-enabled -> OK", wire(f2, c1) == "OK", wire(f2, c1))
c2 = {**card, "avatars": {"m": avatar, "pks": avatar}}
R.check("avatars{m,pks} -> WIRE_KEY on every verifier", wire(core, c2) == "WIRE_KEY" and wire(f2, c2) == "WIRE_KEY", wire(f2, c2))

R.finish(
    "MISMATCH CONFIRMED — valid Core objects are refused; Step 9a verdict depends on enabled modules.",
    "NOT REPRODUCED — scanners no longer descend into user-keyed maps (already fixed?).",
)
