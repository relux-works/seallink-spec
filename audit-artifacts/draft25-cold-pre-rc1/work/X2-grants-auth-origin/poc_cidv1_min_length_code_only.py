"""PoC X2-05: `ipfs://` CIDv1 validity carries an unstated minimum length in the reference
(`_IPFS_CIDV1_RE`: b >= 50 chars, z >= 46, f >= 64 hex), so text-valid CIDv1s with short multihashes — e.g. the
standard git-raw (0x78) + sha1 (0x11, 20 B) CIDs IPFS uses for git objects, or identity multihashes — are refused
`WIRE_STRING`, while SPEC-01:237 / registry/locator-schemes.json define validity only by multibase + minimal uvarints
+ exact multihash length. Usage: python poc_cidv1_min_length_code_only.py [checkout]
"""
import base64, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X


def b32(raw):
    return "b" + base64.b32encode(raw).decode().rstrip("=").lower()


def text_valid(raw):
    """Literal SPEC-01:237 binary rule: minimal uvarints version==1, codec, mh_code, mh_len>=1, exact digest, no trailing."""
    def uv(pos):
        val = shift = 0
        start = pos
        while pos < len(raw):
            b = raw[pos]; pos += 1
            if pos - start > 1 and b == 0:
                return None, pos
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                return val, pos
            shift += 7
        return None, pos
    v, p = uv(0)
    if v != 1:
        return False
    c, p = uv(p)
    m, p = uv(p)
    ln, p = uv(p)
    return None not in (c, m, ln) and ln >= 1 and len(raw) - p == ln


def main():
    bss, sv, sl, rm = X.mods()
    print(X.quote("spec/SPEC-01-wire-and-crypto.md", "whose decoded binary payload parses cleanly as minimal unsigned-LEB128 varints", 260))
    print(X.quote("registry/locator-schemes.json", "IPFS CIDv1 content-addressed URI", 300))
    sha1 = hashlib.sha1(b"blob 5\0hello").digest()
    cases = {
        "control raw+sha2-256 (36 B)": bytes([1, 0x55, 0x12, 0x20]) + hashlib.sha256(b"x").digest(),
        "git-raw+sha1 (24 B)": bytes([1, 0x78, 0x11, 0x14]) + sha1,
        "raw+identity 4 B (8 B)": bytes([1, 0x55, 0x00, 0x04]) + b"abcd",
        "dag-pb+sha2-256 truncated 16 B (20 B)": bytes([1, 0x70, 0x12, 0x10]) + hashlib.sha256(b"y").digest()[:16],
    }
    div = 0
    for lbl, raw in cases.items():
        for enc in ("f" + raw.hex(), b32(raw)):
            uri = f"ipfs://{enc}"
            ref = sl.validate_locator_uri(uri)
            tv = text_valid(raw)
            mark = "" if ref == tv else "   <-- DIVERGES"
            div += ref != tv
            print(f"  {lbl:40s} {enc[:22]+'…':24s} len={len(enc):3d} text-valid={tv!s:5s} reference={ref!s:5s}{mark}")
    print(f"  reference regex: {sl._IPFS_CIDV1_RE.pattern}")
    X.result(div > 0, f"{div} text-valid CIDv1 locator encodings are refused by the reference's unstated minimum-length regex")


X.main_guard(main)
