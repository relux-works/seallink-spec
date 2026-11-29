#!/usr/bin/env python3
"""WIRE-03: Step 9b.2 admits `https://` LocatorUri with loopback / link-local / private IP literals.

SPEC-01 §7 Step 9b.2 (spec/SPEC-01-wire-and-crypto.md:225): every scheme in `allowed_schemes`
MUST satisfy its strict per-scheme syntax - "`https://<public-host-or-path>` with no
userinfo/loopback/link-local literal" - "refusing WIRE_STRING on violation".
registry/locator-schemes.json (SSOT) lists block_loopback 127.0.0.0/8, ::1/128 and
block_link_local 169.254.0.0/16, fe80::/10.

`_validate_locator_uri_step9b` (tools/seallink_verifier.py:78-84) only checks that the https
authority is non-empty and has none of `@ \\ ? #`. The host is never parsed, so loopback,
link-local (cloud metadata), RFC 1918 and even syntactically broken authorities are wire-valid
in `seallink-card/1` `avatar` / `avatars` / `links` and `seallink-statement/1` profile-section
`locators` - the exact fields rendering clients auto-fetch (content-addressed avatar).

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_03_locator_https_loopback_linklocal.py
Exit status 0 iff the defect reproduces.
"""
import ipaddress
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
V = sv.Tier1Verifier()  # default: enforce_schemas=True, enabled_modules={"core"}


def wire(obj):
    try:
        ok, res = V.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


CARD = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/mallory", "network": "main",
        "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}


def card_avatar(url):
    return dict(CARD, avatar={"sha256": "ab" * 32, "mime": "image/png", "bytes": 1024, "locators": [url]})


def card_link(url):
    return dict(CARD, links=[{"label": "home", "url": url}])


def profile_section(url):
    sk = sl.deterministic_privkey("poc-wire-03-issuer")
    payload = {
        "type": "seallink-statement/1", "network": "main", "genesis": GENESIS,
        "issuer": {"name": "id/mallory", "registration": {"txid": "cd" * 32, "vout": 0},
                   "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sk)}},
        "statement_kind": "profile-section", "subject": {"section_kind": "org.example/bio"},
        "seq": 1, "not_before": 1795220000, "not_after": 1795230000, "body_sha256": "ef" * 32,
        "locators": [url],
    }
    return sl.sign_envelope(payload, [sk])  # wire-valid self-consistent SignatureSet


def main() -> int:
    pos = "https://example.org/avatar.png"
    r_pos = [wire(card_avatar(pos)), wire(card_link(pos)), wire(profile_section(pos))]
    print(f"POSITIVE CONTROL  {pos:58} avatar/link/profile-section -> {r_pos}")

    negs = {
        "http://169.254.169.254/latest/meta-data/": "WIRE_STRING",   # forbidden scheme (Step 9b.2 works at all)
        "https://admin@127.0.0.1/": "WIRE_MEMBER",                    # userinfo: schema pattern (Step 8)
        "blossom://example.org:65536/" + "ab" * 32: "WIRE_STRING",    # per-scheme syntax IS enforced for blossom
    }
    neg_ok = True
    for url, want in negs.items():
        got = wire(card_avatar(url))
        neg_ok = neg_ok and got == want
        print(f"NEGATIVE CONTROL  {url[:58]:58} -> {got} (want {want})")

    attacks = [
        "https://127.0.0.1:8443/admin/shutdown?confirm=1",   # loopback literal (+ arbitrary port/path/query)
        "https://[::1]/a.png",                               # IPv6 loopback literal
        "https://169.254.169.254/latest/meta-data/iam/",     # link-local literal (cloud metadata)
        "https://[fe80::1]/a.png",                           # IPv6 link-local literal
        "https://[::ffff:127.0.0.1]/a.png",                  # IPv4-mapped loopback literal
        "https://10.0.0.1/a.png",                            # RFC 1918 (registry block_private_rfc1918)
    ]
    hits = 0
    print()
    for url in attacks:
        host = url[len("https://"):].split("/", 1)[0]
        lit = host[1:host.index("]")] if host.startswith("[") else host.split(":")[0]
        ip = ipaddress.ip_address(lit)
        mapped = getattr(ip, "ipv4_mapped", None)
        eff = mapped or ip
        klass = "loopback" if eff.is_loopback else "link-local" if eff.is_link_local else "private" if eff.is_private else "global"
        res = [wire(card_avatar(url)), wire(card_link(url)), wire(profile_section(url))]
        ok = all(r == "ADMIT" for r in res)
        hits += ok
        print(f"[{'VULN' if ok else ' ok '}] {url:52} ({klass:10}) avatar/link/profile-section -> {res}   spec: WIRE_STRING")

    # Secondary: the authority is not parsed at all (not RFC 3986 `host [":" port]`), still wire-valid.
    print()
    malformed = ["https://:443/x", "https://[/x", "https://a:b:c/x", "https://example.org:99999999/x"]
    for url in malformed:
        print(f"[info] malformed authority {url:36} -> {wire(card_link(url))}")

    print()
    if not (all(r == "ADMIT" for r in r_pos) and neg_ok):
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if hits == len(attacks):
        print("RESULT: VULNERABLE - loopback / link-local / private https:// IP literals pass Step 9b.2 (spec: WIRE_STRING)")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
