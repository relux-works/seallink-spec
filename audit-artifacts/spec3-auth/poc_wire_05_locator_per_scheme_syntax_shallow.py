#!/usr/bin/env python3
"""WIRE-05: "strict per-scheme syntax" of allowed schemes is only shallowly enforced (ipfs / nostr / seallink).

SPEC-01 §7 Step 9b.2: every scheme in `allowed_schemes` MUST satisfy its strict per-scheme syntax
(`ipfs://<cid>`, `nostr:<nip19>`, `seallink://<name>...`), refusing WIRE_STRING on violation.
registry/locator-schemes.json: ipfs = "IPFS CIDv1 content-addressed URI (ipfs://<cidv1>[/<path>])",
nostr = "NIP-19 bech32 Nostr entity URI", seallink = "seallink://<name>[/<path>]".

`_validate_locator_uri_step9b` (tools/seallink_verifier.py):
  * ipfs     -> regex `^ipfs://[A-Za-z0-9][A-Za-z0-9._~-]*(/…)?$`: any hostname / IPv4 literal is a "CID";
  * nostr    -> regex on the bech32 charset only: the mandatory bech32 checksum is never verified;
  * seallink -> shares the generic https branch: authority only has to be non-empty without `@ \\ ? #`.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_05_locator_per_scheme_syntax_shallow.py
Exit status 0 iff the defect reproduces.
"""
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

V = sv.Tier1Verifier()
CARD = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/mallory", "network": "main",
        "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}


def wire(url):
    obj = dict(CARD, links=[{"label": "l", "url": url}])
    try:
        ok, res = V.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


# --- independent reference checks (no project code) -------------------------------------------
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_checksum_ok(s):
    """BIP-173 bech32 checksum (NIP-19 entities are bech32)."""
    hrp, _, data = s.rpartition("1")
    if not hrp or len(data) < 6 or any(c not in B32 for c in data):
        return False
    vals = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [B32.index(c) for c in data]
    chk = 1
    for v in vals:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk == 1


def looks_like_cidv1(authority):
    """A CIDv1 string is one multibase character + payload in that base's alphabet; '.' is in no CID multibase alphabet."""
    return bool(re.fullmatch(r"b[a-z2-7]{20,}|B[A-Z2-7]{20,}|z[1-9A-HJ-NP-Za-km-z]{20,}|f[0-9a-f]{20,}|F[0-9A-F]{20,}|k[0-9a-z]{20,}|u[A-Za-z0-9_-]{20,}", authority))


NAME_RE = re.compile(json.load(open(ROOT / "schemas" / "common.schema.json"))["$defs"]["NameStr"]["pattern"])


def main() -> int:
    good_cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
    # valid npub: hrp "npub", data = 52 'q' symbols (32 zero bytes) + a correctly computed BIP-173 checksum
    payload = "q" * 52
    vals = [ord(c) >> 5 for c in "npub"] + [0] + [ord(c) & 31 for c in "npub"] + [0] * 52 + [0] * 6
    chk = 1
    for v in vals:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    chk ^= 1
    good_npub = "npub1" + payload + "".join(B32[(chk >> 5 * (5 - i)) & 31] for i in range(6))
    assert bech32_checksum_ok(good_npub)

    controls = [
        ("ipfs://" + good_cid, "ADMIT"),
        ("nostr:" + good_npub, "ADMIT"),
        ("seallink://id/alice", "ADMIT"),
        ("ipfs:" + good_cid, "WIRE_STRING"),                 # missing '//': ipfs syntax IS checked
        ("nostr:nsec1" + "q" * 58, "WIRE_STRING"),           # wrong NIP-19 prefix: nostr syntax IS checked
        ("seallink:id/alice", "WIRE_STRING"),                # missing '//'
    ]
    ctl_ok = True
    for url, want in controls:
        got = wire(url)
        ctl_ok = ctl_ok and got == want
        print(f"CONTROL  {url[:66]:66} -> {got} (want {want})")

    bad_npub = good_npub[:-1] + ("q" if good_npub[-1] != "q" else "p")   # flip last checksum symbol
    attacks = [
        ("ipfs://127.0.0.1/api/v0/id", not looks_like_cidv1("127.0.0.1"), "authority is an IPv4 literal, not a CIDv1"),
        ("ipfs://localhost/x", not looks_like_cidv1("localhost"), "authority is a hostname, not a CIDv1"),
        ("ipfs://example.org/../../admin", not looks_like_cidv1("example.org"), "hostname + dot-dot path"),
        ("nostr:" + bad_npub, not bech32_checksum_ok(bad_npub), "bech32 checksum invalid -> not a NIP-19 entity"),
        ("seallink://NOT_A_NAME:99/x", not NAME_RE.search("NOT_A_NAME:99"), "authority violates NameStr"),
    ]
    hits = 0
    print()
    for url, independently_invalid, why in attacks:
        got = wire(url)
        ok = got == "ADMIT" and independently_invalid
        hits += ok
        print(f"[{'VULN' if ok else ' ok '}] {url[:60]:60} -> {got:11} ({why})   spec: WIRE_STRING")

    # The shipped POSITIVE conformance vector itself carries a nostr: locator that is not valid bech32.
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    for case in sec["cases"]:
        if case["id"] == "d13-c2-card-avatar-and-links-admit":
            blob = json.dumps(case)
            m = re.search(r"nostr:(npub1[a-z0-9]+)", blob)
            if m:
                print(f"\n[info] vector {case['id']} (expected {case['expected_verdict']}) uses nostr:{m.group(1)[:14]}…{m.group(1)[-8:]}"
                      f"  bech32 checksum valid: {bech32_checksum_ok(m.group(1))}")

    print()
    if not ctl_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if hits == len(attacks):
        print("RESULT: VULNERABLE - strings that are not <cid> / <nip19> / <name> pass the per-scheme Step 9b.2 check")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
