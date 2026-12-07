#!/usr/bin/env python3
"""Verified-clean: Step 9b.2 public-host rule (SPEC-01:236 + registry/locator-schemes.json) on the reference for the address
spellings listed in the slice brief.  Expected outcome derived from the text: canonical dotted-quad IPv4 outside blocked
CIDRs, bracketed IPv6 inside 2000::/3 outside blocked CIDRs, or lowercase multi-label DNS name outside blocked names/suffixes."""
import sys
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/tools")
import seallink_ref as sl
cases = [  # (https URL, expected public)
    ("https://10.0.0.1/", False), ("https://172.16.0.1/", False), ("https://192.168.1.1/", False), ("https://127.0.0.1/", False),
    ("https://169.254.169.254/", False), ("https://100.64.0.1/", False), ("https://100.127.255.255/", False), ("https://0.0.0.0/", False),
    ("https://224.0.0.1/", False), ("https://255.255.255.255/", False), ("https://192.0.2.1/", False), ("https://198.18.0.1/", False),
    ("https://2130706433/", False), ("https://0x7f.1/", False), ("https://127.1/", False), ("https://0177.0.0.1/", False), ("https://0x7f000001/", False),
    ("https://[::1]/", False), ("https://[::ffff:127.0.0.1]/", False), ("https://[::ffff:7f00:1]/", False), ("https://[0:0:0:0:0:ffff:7f00:1]/", False),
    ("https://[fc00::1]/", False), ("https://[fd12:3456::1]/", False), ("https://[fe80::1]/", False), ("https://[fe80::1%25eth0]/", False),
    ("https://[2001:db8::1]/", False), ("https://[64:ff9b::7f00:1]/", False), ("https://[2002:7f00:1::]/", False), ("https://[2001::1]/", False),
    ("https://[4000::1]/", False), ("https://[ff02::1]/", False), ("https://[3fff::1]/", False), ("https://[5f00::1]/", False),
    ("https://example.com@127.0.0.1/", False), ("https://127.0.0.1@example.com/", False), ("https://127.0.0.1%2f@example.com/", False),
    ("https://localhost/", False), ("https://LOCALHOST/", False), ("https://localhost./", False), ("https://example.com./", False),
    ("https://EXAMPLE.com/", False), ("https://exa_mple.com/", False), ("https://bücher.example/", False), ("https://metadata.internal/", False),
    ("https://x.localdomain/", False), ("https://localhost.localdomain/", False), ("https://router.lan/", False), ("https://nas.home.arpa/", False),
    ("https://" + "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61 + ".com/", False),  # 255 chars > 253
    ("https://example.com:0/", False), ("https://example.com:65536/", False), ("https://example.com:0443/", False),
    # public (expected accept)
    ("https://8.8.8.8/", True), ("https://100.63.255.255/", True), ("https://100.128.0.0/", True), ("https://[2606:4700::1111]/", True),
    ("https://xn--bcher-kva.example/", True), ("https://example.com:8443/x?y=1", True), ("https://a.b/", True),
]
bad = 0
for u, want in cases:
    got = sl.validate_https_uri(u)
    ok = got == want; bad += not ok
    print(f"{'OK  ' if ok else 'DIFF'} {u[:70]:72s} reference_public={got} text_public={want}")
print("CLEAN" if not bad else f"{bad} DIFF")
