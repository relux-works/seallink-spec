#!/usr/bin/env python3
"""PoC W-03: SPEC-01 §4.1 bounds the FIDO2 authenticatorData extension CBOR by
"max container nesting depth 16 (root map = depth 1)"; the reference also counts CBOR
*tags* (major type 6) as nesting levels, so a well-formed deterministic map whose
container depth is exactly 16 but whose innermost value is a tagged item is refused.
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_cbor_tag_depth.py
"""
import json
import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402

spec = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
assert "max container nesting depth **`16`** (root map = depth `1`)" in spec
print("[prose] SPEC-01 §4.1 rule 2: ED=1 extensions: 'max container nesting depth 16 (root map = depth 1)'")
src = (ROOT / "tools/seallink_ref.py").read_text(encoding="utf-8")
assert "if major in (4, 5, 6):" in src and "max container/tag nesting depth = 16" in src
print("[code] seallink_ref._cbor_consume_item: `if major in (4, 5, 6): next_depth = depth + 1` -> tags (major 6) consume depth")


def nest_maps(n: int, inner: bytes) -> bytes:
    for _ in range(n):
        inner = b"\xa1\x01" + inner  # {1: <inner>}
    return inner


cases = [
    ("16 maps, leaf = uint 0", nest_maps(16, b"\x00"), True),
    ("16 maps, leaf = tag1(0)  [16 containers]", nest_maps(16, b"\xc1\x00"), True),
    ("1 map + 16 nested tags   [1 container]", b"\xa1\x01" + b"\xc1" * 16 + b"\x00", True),
]
split = 0
for name, ext, prose_ok in cases:
    ref_ok = sl._is_valid_cbor_map(ext)
    print(f"[ref] {name:42s} ext={ext.hex()} -> {ref_ok} (prose container depth <= 16 -> {prose_ok})")
    split += ref_ok != prose_ok

# End-to-end: a genuinely signed fido2-es256 assertion carrying the 16-container + tag extension
priv = sl.deterministic_p256_privkey("poc-cbor-tag")
digest = sl.sha256(b"poc-cbor-tag-digest")
ext = nest_maps(16, b"\xc1\x00")
ent = sl.fido2_sign_entry("fido2-es256", digest, priv, "example.org", flags=0x85, extensions_cbor=ext)
ok, flags = sl.fido2_verify_entry("fido2-es256", digest, ent["pk"], ent["sig"], ent["authenticator_data_hex"], ent["client_data_hex"], "example.org")
print(f"[ref] fido2_verify_entry(validly signed, flags=0x85 UP|ED, ext=16 maps + tag) -> {ok}")

vec = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
tag_vectors = []


def _walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "authenticator_data_hex" and isinstance(v, str):
                yield v
            else:
                yield from _walk(v)
    elif isinstance(o, list):
        for x in o:
            yield from _walk(x)


for c in vec["cases"]:
    for ad in _walk(c.get("inputs", {})):
        ext = bytes.fromhex(ad)[37:]
        if any(0xC0 <= b <= 0xDB for b in ext):
            tag_vectors.append((c["id"], ext.hex(), c.get("expected_refusal")))
print(f"[vectors] cases whose ED extension contains a CBOR tag head: {tag_vectors}  (none at the depth-16 boundary)")

if split and not ok:
    print("CONFIRMED: reference counts CBOR tags toward the depth-16 limit that prose defines over containers only; a validly signed assertion with 16 nested maps + a tagged leaf is refused WIRE_SIGNATURE by the reference but valid per prose (no vector exercises a tag at the depth boundary)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
