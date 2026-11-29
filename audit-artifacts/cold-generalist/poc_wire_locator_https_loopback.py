#!/usr/bin/env python3
"""PoC: Step 9b.2 LocatorUri policy — reference admits `https://` loopback / link-local literals that SPEC-01 §7
says MUST refuse WIRE_STRING.

Prose (spec/SPEC-01-wire-and-crypto.md:225, Step 9b.2):
  "every scheme in `allowed_schemes` MUST satisfy its strict per-scheme syntax (`https://<public-host-or-path>` with
   no userinfo/loopback/link-local literal, ...), refusing **`WIRE_STRING`** on violation"

Reference (tools/seallink_verifier.py:78-84 _validate_locator_uri_step9b):
    if scheme_l in ("https", "sftp", "seallink"):
        ... auth = rest[2:].split("/", 1)[0]
        if not auth or any(ch in auth for ch in "@\\?#"): return False
        return True                      <- no loopback / link-local literal check at all
registry/locator-schemes.json only lists `block_loopback` / `block_link_local` under fetch-time `ssrf_protection_rules`;
it defines no per-scheme wire syntax, so prose and code/registry disagree about what Step 9b refuses.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    v = sv.Tier1Verifier()
    h = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731

    def card(locator: str) -> dict:
        return {
            "avatar": {"bytes": 4096, "locators": [locator], "mime": "image/webp", "sha256": h("av")},
            "contact": "a@example.org", "display": "Alice", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "engineer", "seq": 1, "transports": [], "type": "seallink-card/1",
        }

    def run(locator: str) -> str:
        ok, res = v._verify_object_wire(card(locator), expected_type="seallink-card/1")
        return "ADMIT" if ok else f"REFUSE {res}"

    cases = [
        # (locator in card.avatar.locators[0], expected by prose, is-target-of-finding)
        ("https://cdn.example.org/a.webp", "ADMIT", False),
        ("http://cdn.example.org/a.webp", "REFUSE WIRE_STRING", False),
        ("https://127.0.0.1/a.webp", "REFUSE WIRE_STRING", True),
        ("https://127.0.0.1:8443/admin", "REFUSE WIRE_STRING", True),
        ("https://[::1]/a.webp", "REFUSE WIRE_STRING", True),
        ("https://169.254.169.254/latest/meta-data/", "REFUSE WIRE_STRING", True),
        ("https://[fe80::1]/a.webp", "REFUSE WIRE_STRING", True),
    ]
    print("prose : spec/SPEC-01-wire-and-crypto.md:225  https://<public-host-or-path> with no userinfo/loopback/link-local literal -> WIRE_STRING")
    print("code  : tools/seallink_verifier.py:78-84")
    print(f"{'card.avatar.locators[0]':46s} {'prose':20s} reference")
    hits = 0
    controls_ok = True
    for loc, want, target in cases:
        got = run(loc)
        flag = ""
        if target and got == "ADMIT":
            hits += 1
            flag = "   <-- contradiction"
        if not target and got != want:
            controls_ok = False
        print(f"{loc:46s} {want:20s} {got}{flag}")
    confirmed = controls_ok and hits == sum(1 for c in cases if c[2])
    print()
    print(f"loopback/link-local https literals admitted by reference: {hits}/{sum(1 for c in cases if c[2])}")
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
