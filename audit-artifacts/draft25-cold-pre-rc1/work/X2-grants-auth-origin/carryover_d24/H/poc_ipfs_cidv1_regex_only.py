#!/usr/bin/env python3
"""H-05 PoC (LOW): SPEC-01:237 requires `ipfs://` LocatorUris to "carry a valid CIDv1 multibase identifier"; the reference checks
only a multibase-alphabet regex, so strings that decode to CID version 0 / no multihash pass Step 9b.2 and a full card wire
validation (R23-3 F-09 item 7, claimed closed by D24-FIX-13).  No vector exercises the difference.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import base64, json, sys
from pathlib import Path
try:
    ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
    sys.path.insert(0, str(ROOT / "tools"))
    import seallink_ref as sl, seallink_verifier as sv
    text = "MUST carry a valid CIDv1 multibase identifier" in (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()[236]
    def varint(b, i):
        x = sh = 0
        while i < len(b):
            c = b[i]; i += 1; x |= (c & 0x7F) << sh; sh += 7
            if not c & 0x80:
                return x, i
        return None, i
    def cid_v1_valid(cid: str) -> bool:
        try:
            if cid[0] == "b":
                s = cid[1:].upper(); raw = base64.b32decode(s + "=" * ((8 - len(s) % 8) % 8))
            elif cid[0] == "f":
                raw = bytes.fromhex(cid[1:])
            else:
                return False
        except Exception:
            return False
        ver, i = varint(raw, 0); codec, i = varint(raw, i) if ver == 1 else (None, i)
        mh, i = varint(raw, i) if codec is not None else (None, i); ln, i = varint(raw, i) if mh is not None else (None, i)
        return ver == 1 and ln is not None and len(raw) - i == ln
    v = sv.Tier1Verifier()
    card = {"contact": "a@example.org", "display": "A", "kind": "person", "name": "id/alice", "network": "main", "relays": [], "replaces": 0,
            "role": "r", "seq": 1, "transports": [], "type": "seallink-card/1"}
    real = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
    probes = [real, "b" + "a" * 50, "b" + "2" * 50, "f" + "00" * 32]
    bad_admitted = 0
    for cid in probes:
        u = "ipfs://" + cid
        c = dict(card, links=[{"label": "x", "url": u}])
        ok, res = v.verify_wire_bytes(sl.jcs_encode(c))
        valid = cid_v1_valid(cid)
        print(f"{u[:70]:72s} CIDv1-decodes={valid} validate_locator_uri={sl.validate_locator_uri(u)} card-wire={'ADMIT' if ok else res}")
        if ok and not valid:
            bad_admitted += 1
    if text and bad_admitted:
        print(f"RESULT: CONFIRMED -- {bad_admitted} ipfs:// locators that are not valid CIDv1 pass Step 9b.2 (text requires a valid CIDv1)")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- invalid CIDs are refused or text does not require CIDv1 validity")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
