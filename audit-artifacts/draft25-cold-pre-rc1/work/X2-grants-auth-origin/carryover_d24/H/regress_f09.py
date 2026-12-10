#!/usr/bin/env python3
"""Regression of R23-3 F-09 (SSRF across locators/endpoints) on draft.24: prints the draft.24 outcome of every
sub-item of the prior PoC (which asserted the draft.23 bypasses) plus sibling probes."""
from __future__ import annotations
import importlib.util, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("p09", str(HERE / "prior_r23_3" / "poc_09_ssrf_locators_and_endpoints.py"))
p09 = importlib.util.module_from_spec(spec); spec.loader.exec_module(p09)
sl, sv = p09.sl, p09.sv
v = sv.Tier1Verifier(require_observation_bracket=False)
sk1 = sl.deterministic_privkey("poc09-sk1"); pk1 = sl.xonly_pubkey(sk1)
sk2 = sl.deterministic_privkey("poc09-sk2"); cpk2 = sl.compressed_pubkey(sk2)
owner_pol = {"kind": "key", "pk": cpk2}
rows = []
def rec(group, label, got, fixed_if):
    ok = fixed_if(got)
    rows.append((group, label, got, ok))
    print(("FIXED " if ok else "OPEN  ") + f"[{group}] {label}: {got}")
def wire(obj):
    return v.verify_wire_bytes(sl.jcs_encode(obj))
def stmt_tb(ep, transport="https-tls-spki", key_alg="sha256-spki", key_hex=None):
    return sl.sign_envelope({
        "genesis": p09.GEN, "issuer": {"name": "id/alice", "owner_policy": owner_pol, "registration": {"txid": p09.h32("poc09-reg-tb"), "vout": 0}},
        "network": "main", "not_after": 2000, "not_before": 1000, "seq": 1, "statement_kind": "transport-binding",
        "subject": {"endpoint": ep, "key_alg": key_alg, "key_hex": key_hex or p09.h32("spki"), "transport": transport},
        "type": "seallink-statement/1"}, [sk1])
refused = lambda r: r[0] is False
admitted = lambda r: r[0] is True
# 1. transport-binding endpoint
for ep in ("http://169.254.169.254/latest/meta-data/", "https://user:pass@127.0.0.1/", "javascript:alert(1)"):
    rec("F09-1 tb.endpoint", ep, wire(stmt_tb(ep))[:2] if not wire(stmt_tb(ep))[0] else (True, "ADMIT"), refused)
# 2. card transports
for ep in ("http://169.254.169.254/latest/meta-data/", "https://user:pass@127.0.0.1/", "javascript:alert(1)"):
    r = wire(p09.make_card(transports=[{"transport": "https", "address": ep}])) if "transports" in p09.make_card.__code__.co_varnames else None
    if r is None:
        card = p09.make_card(); card["transports"] = [{"transport": "https", "address": ep}]; r = wire(card)
    rec("F09-2 card.transports", ep, r[:2] if not r[0] else (True, "ADMIT"), refused)
# 3. wss locators
for u in ("wss://127.0.0.1/", "wss://169.254.169.254/"):
    rec("F09-3 wss LocatorUri", u, sl.validate_locator_uri(u), lambda x: x is False)
# 4. localdomain
for h in ("localhost.localdomain", "foo.localdomain"):
    rec("F09-4 .localdomain", h, sl.is_public_locator_host(h), lambda x: x is False)
# 5. IPv6 outside 2000::/3
for u in ("https://[100:0:0:1::1]/", "https://[::1:7f00:1]/", "https://[4000::1]/"):
    rec("F09-5 IPv6", u, sl.validate_https_uri(u), lambda x: x is False)
# 6. dangerous future schemes in Card.links
for u in ("ldaps://127.0.0.1/", "ssh://127.0.0.1/", "filesystem:https://evil.com/x", "view-source:https://127.0.0.1/"):
    rec("F09-6 future schemes", u, sl.validate_locator_uri(u), lambda x: x is False)
# 7. fake ipfs CIDv1 (no multibase/CID decoding)
for u in ("ipfs://b" + "2" * 50, "ipfs://f" + "00" * 32, "ipfs://b" + "a" * 50):
    rec("F09-7 fake ipfs CIDv1", u, sl.validate_locator_uri(u), lambda x: x is False)
# sibling probes (text scopes transport SSRF to '<scheme>://' forms only)
for ep, tr in (("169.254.169.254:80", "matrix"), ("[::1]:22", "ssh"), ("127.0.0.1", "xmpp"), ("localhost:5222", "xmpp")):
    r = wire(stmt_tb(ep, transport=tr, key_alg="ed25519", key_hex=sl.ed25519_pubkey(sl.deterministic_ed25519_seed("poc09-ed"))))
    rec("sibling scheme-less endpoint (text-silent)", f"{tr}:{ep}", r[:2] if not r[0] else (True, "ADMIT"), refused)
n_fixed = sum(1 for r in rows if r[3]); print(f"{n_fixed}/{len(rows)} probes refused on draft.24")
