#!/usr/bin/env python3
"""
IDENTITY-09 — wire validity of IP-literal hosts (LocatorUri / HttpsUri / RelayUri, and through
`nostr.relays` the validity of the on-chain NAME VALUE) is decided by the Python stdlib
`ipaddress.is_global` table of the running interpreter, not by the registry that claims to be the SSOT.
A published vector can only be satisfied with ranges the registry does not list.

Citations
---------
  * registry/locator-schemes.json:2 — "$comment": "... Sole SSOT enforced in Step 9b"; :17-68 — the explicit
    `ssrf_protection_rules` CIDR lists (no 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 2001:2::/48,
    2001:10::/28, 3fff::/20).
  * spec/SPEC-03-identity-and-custody.md:168 — "ALL non-global RFC 6890 addresses (loopback, RFC 1918, CGNAT, ...)"
    (an open-ended reference to an IANA registry that keeps changing — e.g. 5f00::/16 and 3fff::/20 were added in
    2024) and "every URL in `NameValue.nostr.relays` MUST likewise pass `RelayUri` + SSRF checks".
  * tools/seallink_ref.py:4554-4556 and :4565-4567 — after the registry lists: `return ip6.is_global` /
    `return ip4.is_global`.
  * tools/seallink_verifier.py:2884-2890 — relay URIs are validated inside `_check_name_value_disjointness`
    => `NAME_VALUE_INVALID` (and, via tools/seallink_verifier.py:3190-3192, permanently for grants once such a
    value is in the owner-authored history).
  * vectors/security-conformance.json `d17-mut-uri-https-ipv6-blocked` — `https://[2001:db8::1]/x` MUST refuse
    WIRE_STRING.

What the PoC does
-----------------
1. Re-implements the registry-only decision (exactly the CIDR lists + DNS suffix rules in the registry) and
   lists IP literals where it differs from the reference.
2. Shows the published vector passes only because of `ipaddress.is_global`.
3. Shows the same host classification flips a name value between valid and NAME_VALUE_INVALID.
4. (illustration) swaps the interpreter's IPv6 special-purpose table for the pre-RFC-9637 one (as shipped by
   older CPython releases) and shows the reference verdict for the same on-chain bytes changes.
"""
import argparse
import copy
import ipaddress
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def registry_only_allows(ip_text: str) -> bool:
    reg = json.load(open(os.path.join(REPO, "registry", "locator-schemes.json")))
    ip = ipaddress.ip_address(ip_text)
    for v in reg["ssrf_protection_rules"].values():
        if isinstance(v, list):
            for cidr in v:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == ip.version and ip in net:
                    return False
    return True


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True
    print(f"interpreter: Python {sys.version.split()[0]}")
    probes = ["192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1", "2001:2::1", "2001:10::1", "3fff::1",
              "8.8.8.8", "2606:4700:4700::1111", "127.0.0.1", "2001:20::1"]
    only_stdlib = []
    for ip in probes:
        uri = f"https://[{ip}]/x" if ":" in ip else f"https://{ip}/x"
        ref_ok = sl.validate_https_uri(uri)
        reg_ok = registry_only_allows(ip)
        tag = ""
        if reg_ok and not ref_ok:
            tag = "<- refused ONLY by ipaddress.is_global (not in any registry list)"
            only_stdlib.append(ip)
        print(f"  {uri:36s} registry-lists-only: {'valid' if reg_ok else 'WIRE_STRING':11s} reference: {'valid' if ref_ok else 'WIRE_STRING':11s} {tag}")
    ok &= {"192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1"} <= set(only_stdlib)

    c = cases["d17-mut-uri-https-ipv6-blocked"]
    got = bss.execute_security_case(copy.deepcopy(c))
    url = c["inputs"]["object"]["links"][0]["url"]
    print(f"published d17-mut-uri-https-ipv6-blocked: url={url} expected={c['expected_refusal']} reference={got}; "
          f"registry-lists-only verdict would be {'valid' if registry_only_allows('2001:db8::1') else 'WIRE_STRING'}")
    ok &= got == ("REFUSE", "WIRE_STRING") and registry_only_allows("2001:db8::1")

    # name-value coupling
    base = cases["branch-manifest-hash-mismatch-only"]
    name = base["inputs"]["name"]
    nr = base["inputs"]["chain"]["names"][name]
    reg, opol = nr["registration"], nr["updates"][-1]["owner_policy"]
    cur = json.loads(sl.parse_name_output(bytes.fromhex(nr["updates"][-1]["output_script_hex"]))["value"])
    k = rm._kp("poc-relay-nostr")["xonly"]

    def resolve(relay: str) -> tuple:
        ch = copy.deepcopy(base["inputs"]["chain"])
        ch["names"][name] = sv.make_name_history(name, reg, opol, {"link": cur["link"], "nostr": {"names": {"_": k}, "relays": {k: [relay]}}})
        return bss.execute_security_case({"runner": "name_resolve", "module": "core",
                                          "inputs": {"chain": rm.normalize_chain_fixture(ch), "name": name}})

    r_pub = resolve("wss://relay.example.com")
    r_doc = resolve("wss://[2001:db8::1]")
    r_3fff = resolve("wss://[3fff::1]")
    print(f"name value with nostr.relays = wss://relay.example.com -> {r_pub}")
    print(f"name value with nostr.relays = wss://[2001:db8::1]     -> {r_doc}   (registry-lists-only: valid)")
    print(f"name value with nostr.relays = wss://[3fff::1]         -> {r_3fff}   (registry-lists-only: valid)")
    ok &= r_pub == ("ADMIT", None) and r_doc == ("REFUSE", "NAME_VALUE_INVALID")

    # illustration: the verdict follows the interpreter's IANA table
    try:
        consts = ipaddress._IPv6Constants
        saved = list(consts._private_networks)
        consts._private_networks = [n for n in saved if str(n) != "3fff::/20"]
        for prop in ("is_private", "is_global"):
            fget = getattr(ipaddress.IPv6Address, prop).fget
            if hasattr(fget, "cache_clear"):
                fget.cache_clear()
        r_old = resolve("wss://[3fff::1]")
        consts._private_networks = saved
        for prop in ("is_private", "is_global"):
            fget = getattr(ipaddress.IPv6Address, prop).fget
            if hasattr(fget, "cache_clear"):
                fget.cache_clear()
        print(f"illustration — same name value, interpreter table without 3fff::/20 (pre-RFC 9637 CPython): {r_old}; "
              f"current interpreter: {r_3fff}")
    except Exception as exc:  # pragma: no cover - stdlib internals differ between versions
        print(f"illustration skipped ({type(exc).__name__}: {exc})")

    if ok:
        print("CONFIRMED: the reference refuses registry-unlisted ranges via ipaddress.is_global (needed by vector "
              "d17-mut-uri-https-ipv6-blocked), so host classification — and with it NAME_VALUE_INVALID for nostr.relays — "
              "is not determined by registry/locator-schemes.json")
        return 0
    print("NOT REPRODUCED: reference classification equals the registry lists")
    return 1


if __name__ == "__main__":
    sys.exit(main())
