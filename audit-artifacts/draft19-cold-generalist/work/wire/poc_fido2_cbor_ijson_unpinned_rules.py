#!/usr/bin/env python3
"""
PoC WIRE-05: several normative `webauthn-fido2` parsing MUSTs (two of them new in draft.19 / D19-FIX-11) are
pinned by NO vector, and other accept/reject decisions are not specified at all - independent implementations
that pass 100% of the published vectors still disagree on whether a FIDO2-signed object is wire-valid.

Normative text
--------------
SPEC-01 §4.1 rule 2 (spec/SPEC-01-wire-and-crypto.md:81): ED=1 extension bytes MUST be one deterministic RFC 8949
§4.2.1 CBOR map, "max nesting depth 16 counting both containers (arrays/maps) AND CBOR Major Type 6 tags",
"indefinite-length items forbidden, non-shortest-form ... forbidden, non-canonical floats forbidden, and duplicate
map keys (including numeric duplicates across integer/float encodings) forbidden".
SPEC-01 §4.1 rule 3 (:84): clientDataJSON parsed by a strict I-JSON parser "with max nesting depth 16 that rejects
duplicate member names at any depth, non-finite numbers (...1e9999), integer values outside the I-JSON safe range
[-(2^53 - 1), 2^53 - 1], unpaired surrogates, Unicode noncharacters ... and non-object roots".
Any failure is `WIRE_SIGNATURE` at wire Step 9b.4 (:239), i.e. it decides wire validity of the signed object.

What the PoC shows
------------------
1. The 12 ED=1 extension blobs and 61 clientDataJSON blobs in all published suites never contain: a tag that
   changes the depth verdict, an indefinite-length item, a non-canonical float, an unsorted map, a text-string map
   key (the only kind real WebAuthn extensions use), any JSON number, any nesting, any \\uXXXX escape.
2. Four alternative CBOR validators (tags not counted towards depth / indefinite lengths accepted / floats not
   canonicalised / map order not enforced) and three alternative clientDataJSON parsers (no depth limit / no
   safe-integer rule / no surrogate+noncharacter rule) agree with the reference on EVERY published blob, i.e.
   pass every published vector, yet disagree with the reference on the unpinned probes.
3. Inputs on which the prose is silent or ambiguous and the reference's answer is an implementation choice:
   CBOR unassigned simple values / `undefined`, invalid UTF-8 text strings, -0.0 vs 0 as "numeric duplicate" keys,
   unvalidated tag content; clientDataJSON `1e16` / `9007199254740993.0` (integers outside the safe range written
   in float form are ACCEPTED, the same value in integer form is rejected), leading/trailing whitespace.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os
import struct
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402


# ---------------------------------------------------------------------------------------------------------------
# Alternative CBOR validator with switches (all switches True == the rule set of the reference)
# ---------------------------------------------------------------------------------------------------------------
def alt_cbor_map_ok(ext: bytes, *, count_tags=True, forbid_indef=True, canon_floats=True, sorted_keys=True) -> bool:
    def head(pos):
        ib = ext[pos]
        major, ai = ib >> 5, ib & 0x1F
        pos += 1
        if ai <= 23:
            return major, ai, ai, pos
        n = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
        if n is None:
            return major, ai, None, pos
        if pos + n > len(ext):
            raise ValueError
        return major, ai, int.from_bytes(ext[pos:pos + n], "big"), pos + n

    def item(pos, depth):
        if pos >= len(ext):
            raise ValueError
        start = pos
        major, ai, val, pos = head(pos)
        if val is None:
            if ai == 31 and not forbid_indef and major in (2, 3, 4, 5):
                if major in (4, 5):
                    if depth + 1 > 16:
                        raise ValueError
                    while ext[pos] != 0xFF:
                        pos = item(pos, depth + 1)
                    return pos + 1
                while ext[pos] != 0xFF:
                    pos = item(pos, depth)
                return pos + 1
            raise ValueError
        if major != 7 and ((ai == 24 and val < 24) or (ai == 25 and val < 256) or (ai == 26 and val < 65536) or (ai == 27 and val < 2 ** 32)):
            raise ValueError
        if major in (0, 1):
            return pos
        if major in (2, 3):
            if pos + val > len(ext):
                raise ValueError
            if major == 3:
                ext[pos:pos + val].decode("utf-8")
            return pos + val
        if major == 4:
            if depth + 1 > 16:
                raise ValueError
            for _ in range(val):
                pos = item(pos, depth + 1)
            return pos
        if major == 5:
            if depth + 1 > 16:
                raise ValueError
            prev = None
            seen = set()
            for _ in range(val):
                ks = pos
                pos = item(pos, depth + 1)
                k = ext[ks:pos]
                if prev is not None and (k == prev or (sorted_keys and k < prev)):
                    raise ValueError
                if not sorted_keys and k in seen:
                    raise ValueError
                seen.add(k)
                prev = k if sorted_keys else prev
                ki = sl._cbor_numeric_int_key(k)
                if ki is not None:
                    if ("n", ki) in seen:
                        raise ValueError
                    seen.add(("n", ki))
                pos = item(pos, depth + 1)
            return pos
        if major == 6:
            nd = depth + 1 if count_tags else depth
            if nd > 16:
                raise ValueError
            if val in (2, 3):
                if pos >= len(ext) or (ext[pos] >> 5) != 2:
                    raise ValueError
                end = item(pos, nd)
                _, bai, _, bpos = head(pos)
                payload = ext[bpos:end]
                if len(payload) < 9 or payload[0] == 0:
                    raise ValueError
                return end
            return item(pos, nd)
        # major 7
        if ai == 24 and val < 32:
            raise ValueError
        if canon_floats:
            raw = ext[start + 1:pos]
            if ai == 25:
                f = struct.unpack(">e", raw)[0]
                if math.isnan(f) and raw != b"\x7e\x00":
                    raise ValueError
            elif ai in (26, 27):
                f = struct.unpack(">f" if ai == 26 else ">d", raw)[0]
                if math.isnan(f) or math.isinf(f):
                    raise ValueError
                try:
                    small = struct.unpack(">e" if ai == 26 else ">f", struct.pack(">e" if ai == 26 else ">f", f))[0]
                    if small == f:
                        raise ValueError
                except OverflowError:
                    pass
        return pos

    try:
        if not ext or (ext[0] >> 5) != 5:
            return False
        return item(0, 0) == len(ext)
    except (ValueError, IndexError, UnicodeDecodeError, struct.error):
        return False


# ---------------------------------------------------------------------------------------------------------------
# Alternative clientDataJSON parsers with switches (all True == the rule set of the reference)
# ---------------------------------------------------------------------------------------------------------------
def alt_cdj_ok(cd: bytes, *, depth_limit=True, safe_ints=True, scalar_rule=True) -> bool:
    try:
        text = cd.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if depth_limit:
        d, bal = sl._scan_container_depth(text)
        if d > 16 or not bal:
            return False

    def pairs(ps):
        out = {}
        for k, v in ps:
            if k in out:
                raise ValueError
            out[k] = v
        return out

    def pint(s):
        if safe_ints and (len(s) > 17 or not (-(2 ** 53 - 1) <= int(s) <= 2 ** 53 - 1)):
            raise ValueError
        return 0 if len(s) > 400 else int(s)

    def pfloat(s):
        v = float(s)
        if not math.isfinite(v):
            raise ValueError
        return v

    def const(_):
        raise ValueError

    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_int=pint, parse_float=pfloat, parse_constant=const)
    except Exception:
        return False
    if not isinstance(obj, dict):
        return False
    return (not scalar_rule) or sl._ijson_tree_ok(obj)


def collect_blobs() -> tuple[dict, dict]:
    ext, cdj = collections.OrderedDict(), collections.OrderedDict()

    def scan(o, cid):
        if isinstance(o, dict):
            adh, cdh = o.get("authenticator_data_hex"), o.get("client_data_hex")
            if isinstance(adh, str):
                try:
                    ad = bytes.fromhex(adh)
                    if len(ad) > 37 and (ad[32] & 0x80):
                        ext.setdefault(ad[37:], []).append(cid)
                except ValueError:
                    pass
            if isinstance(cdh, str):
                try:
                    cdj.setdefault(bytes.fromhex(cdh), []).append(cid)
                except ValueError:
                    pass
            for v in o.values():
                scan(v, cid)
        elif isinstance(o, list):
            for v in o:
                scan(v, cid)

    for name in ("security-conformance", "refusal-coverage-matrix", "wire-jcs-and-hashes", "constraints-and-schemas",
                 "trace-01-mail-offline-revoke", "trace-02-guardian-succession-assent", "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake"):
        doc = json.loads((ROOT / "vectors" / f"{name}.json").read_text(encoding="utf-8"))
        if "cases" in doc:
            for c in doc["cases"]:
                scan(c.get("inputs"), c.get("id") or c.get("code"))
        else:
            scan(doc, name)
    return ext, cdj


def main() -> int:
    ext_blobs, cdj_blobs = collect_blobs()
    print(f"published ED=1 extension blobs: {len(ext_blobs)}; published clientDataJSON blobs: {len(cdj_blobs)}")

    # sanity: the alternative validators with all switches on reproduce the reference
    cbor_variants = {
        "reference rules (all switches on)": {},
        "tags NOT counted in depth": {"count_tags": False},
        "indefinite lengths accepted": {"forbid_indef": False},
        "floats not canonicalised": {"canon_floats": False},
        "map key order not enforced": {"sorted_keys": False},
    }
    cbor_probes = [
        ("{0: tag(1)^15 (0)}  -> depth 16 incl. tags", b"\xa1\x00" + b"\xc1" * 15 + b"\x00"),
        ("{0: tag(1)^16 (0)}  -> depth 17 incl. tags", b"\xa1\x00" + b"\xc1" * 16 + b"\x00"),
        ("{0: [_ 0]} indefinite array", bytes.fromhex("a1009f00ff")),
        ("{0: float32 1.5} (non-shortest float)", b"\xa1\x00\xfa" + struct.pack(">f", 1.5)),
        ('{"hmac-secret":true,"credProtect":2} unsorted text keys', b"\xa2\x6bhmac-secret\xf5\x6bcredProtect\x02"),
        ('{"credProtect":2,"hmac-secret":true} sorted text keys', b"\xa2\x6bcredProtect\x02\x6bhmac-secret\xf5"),
    ]
    print("\n-- CBOR: agreement with the reference on the published blobs, and verdicts on unpinned probes --")
    cbor_ok = True
    table = {}
    for vname, kw in cbor_variants.items():
        agree = sum(1 for b in ext_blobs if alt_cbor_map_ok(b, **kw) == sl._is_valid_cbor_map(b))
        table[vname] = [alt_cbor_map_ok(b, **kw) for _, b in cbor_probes]
        cbor_ok &= agree == len(ext_blobs)
        print(f"  {vname:36s} agrees on {agree}/{len(ext_blobs)} published blobs")
    print(f"  {'probe':58s} {'reference':9s} " + " ".join(f"{n[:14]:14s}" for n in list(cbor_variants)[1:]))
    cbor_diffs = 0
    for i, (label, b) in enumerate(cbor_probes):
        ref = sl._is_valid_cbor_map(b)
        row = [table[n][i] for n in list(cbor_variants)[1:]]
        cbor_ok &= table["reference rules (all switches on)"][i] == ref
        cbor_diffs += sum(1 for x in row if x != ref)
        print(f"  {label:58s} {str(ref):9s} " + " ".join(f"{str(x):14s}" for x in row))
    feats = collections.Counter()
    for b in ext_blobs:
        feats["blobs with text-string (major 3) item"] += any((x >> 5) == 3 for x in b[:1]) or b"\x6b" in b or b"\x65" in b
        feats["blobs with indefinite head (0x5f/7f/9f/bf)"] += any(x in b for x in (b"\x5f", b"\x7f", b"\x9f", b"\xbf"))
        feats["blobs with float32/64 head (0xfa/0xfb)"] += (b"\xfa" in b or b"\xfb" in b)
        feats["blobs with a tag (major 6)"] += any(0xC0 <= x <= 0xDB for x in b)
    print("  published-blob features:", dict(feats))

    print("\n-- CBOR: inputs on which the prose is silent (reference's choice shown) --")
    silent = [
        ("{0: simple(0)} unassigned simple value", bytes.fromhex("a100e0")),
        ("{0: undefined}", bytes.fromhex("a100f7")),
        ("{0: text with invalid UTF-8}", bytes.fromhex("a10062c080")),
        ("{0: text with noncharacter U+FFFE}", bytes.fromhex("a10063efbfbe")),
        ("{0: 0, -0.0: 0} (is -0.0 a numeric duplicate of 0?)", bytes.fromhex("a20000f9800000")),
        ("{0: tag(0)(int)} invalid date-tag content", bytes.fromhex("a100c000")),
    ]
    for label, b in silent:
        print(f"  {label:58s} reference -> {'accept' if sl._is_valid_cbor_map(b) else 'reject'}")

    print("\n-- clientDataJSON --")
    base = '{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com"%s}'
    cdj_variants = {
        "reference rules (all switches on)": {},
        "no depth limit": {"depth_limit": False},
        "no safe-integer rule": {"safe_ints": False},
        "no surrogate/noncharacter rule": {"scalar_rule": False},
    }
    cdj_probes = [
        ("extra member nested 17 deep", (base % (',"x":' + "[" * 16 + "]" * 16)).encode()),
        ("extra member 9007199254740992 (int form)", (base % ',"x":9007199254740992').encode()),
        ('extra member "\\ud800" (unpaired surrogate)', (base % ',"x":"\\ud800"').encode()),
        ("extra member 1e16 (same class, float form)", (base % ',"x":1e16').encode()),
        ("extra member 9007199254740993.0", (base % ',"x":9007199254740993.0').encode()),
        ("leading + trailing whitespace", ("  " + base % "" + "\n").encode()),
    ]
    cdj_ok = True
    ctable = {}
    for vname, kw in cdj_variants.items():
        agree = sum(1 for b in cdj_blobs if alt_cdj_ok(b, **kw) == (sl._parse_fido2_client_data(b) is not None))
        ctable[vname] = [alt_cdj_ok(b, **kw) for _, b in cdj_probes]
        cdj_ok &= agree == len(cdj_blobs)
        print(f"  {vname:36s} agrees on {agree}/{len(cdj_blobs)} published blobs")
    print(f"  {'probe':46s} {'reference':9s} " + " ".join(f"{n[:16]:16s}" for n in list(cdj_variants)[1:]))
    cdj_diffs = 0
    for i, (label, b) in enumerate(cdj_probes):
        ref = sl._parse_fido2_client_data(b) is not None
        row = [ctable[n][i] for n in list(cdj_variants)[1:]]
        cdj_ok &= ctable["reference rules (all switches on)"][i] == ref
        cdj_diffs += sum(1 for x in row if x != ref)
        print(f"  {label:46s} {('accept' if ref else 'reject'):9s} " + " ".join(f"{('accept' if x else 'reject'):16s}" for x in row))
    nums = nested = esc = 0
    for b in cdj_blobs:
        obj = sl._parse_fido2_client_data(b)
        if obj is None:
            continue
        nums += any(isinstance(v, (int, float)) and not isinstance(v, bool) for v in obj.values())
        nested += any(isinstance(v, (dict, list)) for v in obj.values())
        esc += b"\\u" in b
    print(f"  published clientDataJSON blobs with a JSON number: {nums}; with nesting: {nested}; with a \\uXXXX escape: {esc}")
    ref_1e16 = sl._parse_fido2_client_data(cdj_probes[3][1]) is not None
    ref_int = sl._parse_fido2_client_data(cdj_probes[1][1]) is not None
    print(f"  reference: integer 2^53 in int form -> {'accept' if ref_int else 'reject'}; 1e16 (> 2^53, float form) -> {'accept' if ref_1e16 else 'reject'}")

    ok = cbor_ok and cdj_ok and cbor_diffs >= 4 and cdj_diffs >= 3 and nums == 0 and nested == 0 and esc == 0 and ref_1e16 and not ref_int
    if ok:
        print(f"CONFIRMED: validators that drop the tag-depth / indefinite-length / canonical-float / key-order rules (CBOR) or the depth / safe-integer / surrogate rules (clientDataJSON) agree with the reference on all {len(ext_blobs)}+{len(cdj_blobs)} published blobs but not on the unpinned probes")
        return 0
    print("NOT REPRODUCED: published vectors do pin the listed rules")
    return 1


if __name__ == "__main__":
    sys.exit(main())
