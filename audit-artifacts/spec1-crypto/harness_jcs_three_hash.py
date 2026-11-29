#!/usr/bin/env python3
"""
VERIFICATION HARNESS (no exploit found) — Restricted RFC 8785 JCS (SPEC-01 §1–§2, §7 steps 1–5) and the
three-hash discipline / domain separation (SPEC-01 §3, §4.2, §5).

1. Rule table: every SL-WIRE-001..009 edge the audit brief lists (UTF-8, BOM, whitespace, duplicate keys
   after escape decoding, `null` precedence, uint53 boundaries, malformed number tokens, lone / paired
   surrogate escapes, DEL / C1, the exact four `\\n` allow-list paths, UTF-16 key order, depth 16/17).
2. Differential: an INDEPENDENT canonical serializer + restriction checker written from the spec text is
   compared with `sl.jcs_encode` / `sl.jcs_validate` on generated values and on ~60k byte-level mutants:
     * the reference never raises,
     * anything it accepts is byte-identical to the independent canonical form and satisfies every
       restriction (so there is no accept-side parser differential).
3. Three hashes: formulas, the published `seallink-clause/1` vector, internal tags vs registered object
   types, guardian-approval digest injectivity, and closed envelope shapes (an object can never be read
   both as a payload and as an envelope, so `object_id` and `content_addr` cannot be confused).

Exit code 0 == every expectation holds (VERIFIED — NO EXPLOIT FOUND).
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import random
import struct

from _common import ROOT, Report, core_verifier, sl, sv

R = Report("HARNESS  Restricted JCS + three-hash discipline / domain separation")

# ============================================================================== 1. rule table
R.section("1. SL-WIRE rule table (expected first refusal code)")
J = sl.jcs_validate


def expect(label: str, raw: bytes, want: str, **kw: object) -> None:
    try:
        ok, res = J(raw, **kw)
        got = "OK" if ok else res
    except Exception as exc:  # noqa: BLE001
        got = f"EXCEPTION {type(exc).__name__}"
    R.check(f"{label:58s} -> {want}", got == want, f"got {got}")


expect("empty input", b"", "WIRE_JSON")
expect("minimal object {}", b"{}", "OK")
expect("leading space", b" {}", "WIRE_JSON")
expect("trailing LF", b"{}\n", "WIRE_JSON")
expect("UTF-8 BOM", b"\xef\xbb\xbf{}", "WIRE_JSON")
expect("array root", b"[]", "WIRE_JSON")
expect("string root", b'"a"', "WIRE_JSON")
expect("two concatenated objects", b"{}{}", "WIRE_JSON")
expect("invalid UTF-8 byte", b'{"a":"\xff"}', "WIRE_JSON")
expect("overlong UTF-8 (C0 AF)", b'{"a":"\xc0\xaf"}', "WIRE_JSON")
expect("UTF-8-encoded surrogate (ED A0 80)", b'{"a":"\xed\xa0\x80"}', "WIRE_JSON")
expect("code point above U+10FFFF (F4 90 80 80)", b'{"a":"\xf4\x90\x80\x80"}', "WIRE_JSON")
expect("NaN literal", b'{"a":NaN}', "WIRE_JSON")
expect("-Infinity literal", b'{"a":-Infinity}', "WIRE_JSON")
expect("non-ASCII digit (U+0661)", '{"a":\u0661}'.encode(), "WIRE_JSON")
expect("raw TAB inside a string (invalid JSON)", b'{"a":"\t"}', "WIRE_JSON")
expect("duplicate member", b'{"a":1,"a":2}', "WIRE_DUPLICATE")
expect("duplicate after escape decoding", b'{"a":1,"\\u0061":2}', "WIRE_DUPLICATE")
expect("nested duplicate", b'{"x":{"a":1,"a":1}}', "WIRE_DUPLICATE")
expect("duplicate beats null / number / string", b'{"a":null,"a":1.5,"b":"\\t"}', "WIRE_DUPLICATE")
expect("null", b'{"a":null}', "WIRE_VALUE")
expect("null beats bad string", b'{"a":"\\t","b":null}', "WIRE_VALUE")
expect("null beats bad number", b'{"a":1.5,"b":[null]}', "WIRE_VALUE")
expect("negative integer", b'{"a":-1}', "WIRE_NUMBER")
expect("negative zero", b'{"a":-0}', "WIRE_NUMBER")
expect("fraction", b'{"a":1.0}', "WIRE_NUMBER")
expect("exponent", b'{"a":1e2}', "WIRE_NUMBER")
expect("2^53 - 1 (max uint53)", b'{"a":9007199254740991}', "OK")
expect("2^53", b'{"a":9007199254740992}', "WIRE_NUMBER")
expect("17-digit integer", b'{"a":10000000000000000}', "WIRE_NUMBER")
expect("5000-digit integer (no host int() blow-up)", b'{"a":' + b"9" * 5000 + b"}", "WIRE_NUMBER")
expect("leading zero 01", b'{"a":01}', "WIRE_NUMBER")
expect("explicit plus +1", b'{"a":+1}', "WIRE_NUMBER")
expect("leading dot .5", b'{"a":.5}', "WIRE_NUMBER")
expect("trailing dot 1.", b'{"a":1.}', "WIRE_NUMBER")
expect("bare exponent 1e", b'{"a":1e}', "WIRE_NUMBER")
expect("number beats bad string", b'{"a":"\\t","b":1.5}', "WIRE_NUMBER")
expect("escaped TAB", b'{"a":"\\t"}', "WIRE_STRING")
expect("escaped CR", b'{"a":"\\r"}', "WIRE_STRING")
expect("escaped NUL", b'{"a":"\\u0000"}', "WIRE_STRING")
expect("DEL U+007F", b'{"a":"\x7f"}', "WIRE_STRING")
expect("C1 control U+0085", '{"a":"\u0085"}'.encode(), "WIRE_STRING")
expect("lone high surrogate escape", b'{"a":"\\ud800"}', "WIRE_STRING")
expect("lone low surrogate escape in member name", b'{"\\udc00":1}', "WIRE_STRING")
expect("LF in an untyped object", b'{"a":"x\\ny"}', "WIRE_STRING")
expect("LF in a member NAME", b'{"a\\nb":1}', "WIRE_STRING")
expect("unsorted members", b'{"b":1,"a":2}', "WIRE_NOT_CANONICAL")
expect("insignificant whitespace", b'{"a": 1}', "WIRE_NOT_CANONICAL")
expect("\\u0041 escape for 'A'", b'{"a":"\\u0041"}', "WIRE_NOT_CANONICAL")
expect("escaped solidus \\/", b'{"a":"\\/"}', "WIRE_NOT_CANONICAL")
expect("paired surrogate escapes (must be literal UTF-8)", b'{"a":"\\ud83d\\ude00"}', "WIRE_NOT_CANONICAL")
expect("escaped U+2028 (must be literal)", b'{"a":"\\u2028"}', "WIRE_NOT_CANONICAL")
expect("literal U+2028 / U+FEFF / noncharacter U+FFFF inside a string", '{"a":"\u2028\ufeff\uffff"}'.encode(), "OK")
# UTF-16 code-unit ordering: U+1F600 (D83D DE00) sorts BEFORE U+E000, opposite to code-point order
expect("UTF-16 key order: U+1F600 before U+E000", '{"\U0001f600":1,"\ue000":2}'.encode(), "OK")
expect("code-point key order (wrong)", '{"\ue000":2,"\U0001f600":1}'.encode(), "WIRE_NOT_CANONICAL")
expect("depth 16", b'{"a":' * 15 + b"{}" + b"}" * 15, "OK")
expect("depth 17", b'{"a":' * 16 + b"{}" + b"}" * 16, "WIRE_SIZE")
expect("depth 17 via arrays", b'{"a":' + b"[" * 16 + b"]" * 16 + b"}", "WIRE_SIZE")
expect("brackets inside strings do not count as depth", b'{"a":"' + b"[{" * 40 + b'"}', "OK")
expect("pre-parse size ceiling", b'{"a":"' + b"x" * 64 + b'"}', "WIRE_SIZE", max_bytes=32)

R.section("1b. The exact four `\\n` allow-list paths (SL-WIRE-005)")
expect("card.role", b'{"role":"a\\nb","type":"seallink-card/1"}', "OK")
expect("card: LF in another member", b'{"display":"a\\nb","type":"seallink-card/1"}', "WIRE_STRING")
expect("grant payload terms_text (payload_bytes form)", b'{"terms_text":"a\\nb","type":"seallink-grant/1"}', "OK")
expect("grant envelope payload.terms_text", b'{"payload":{"terms_text":"a\\nb","type":"seallink-grant/1"}}', "OK")
expect("grant: LF nested deeper than the allow-listed path", b'{"payload":{"x":{"terms_text":"a\\nb"},"type":"seallink-grant/1"}}', "WIRE_STRING")
expect("termination payload.reason", b'{"payload":{"reason":"a\\nb","type":"seallink-termination/1"}}', "OK")
expect("termination: terms_text is NOT allow-listed there", b'{"payload":{"terms_text":"a\\nb","type":"seallink-termination/1"}}', "WIRE_STRING")
expect("statement: no LF exception", b'{"payload":{"reason":"a\\nb","type":"seallink-statement/1"}}', "WIRE_STRING")
expect("CR never allowed even on an allow-listed path", b'{"role":"a\\rb","type":"seallink-card/1"}', "WIRE_STRING")
clause_ok = sl.clause_commit("00" * 32, {"text": "line1\nline2"})
R.check("standalone ClauseObject.text may carry LF (clause_commit)", len(clause_ok) == 64)
try:
    sl.clause_commit("00" * 32, {"terms_text": "line1\nline2"})
    lf_other = False
except ValueError:
    lf_other = True
R.check("ClauseObject: LF outside `text` refused", lf_other)

# ============================================================================== 2. differential
R.section("2. Differential against an independent canonical serializer / restriction checker")
MAX53 = 2 ** 53 - 1
LF_PATHS = {
    "seallink-grant/1": {("payload", "terms_text"), ("terms_text",)},
    "seallink-termination/1": {("payload", "reason"), ("reason",)},
    "seallink-card/1": {("role",)},
}


def utf16_units(s: str) -> list[int]:
    b = s.encode("utf-16-le", "surrogatepass")
    return [b[i] | (b[i + 1] << 8) for i in range(0, len(b), 2)]


def root_type_of(v: dict) -> str | None:
    if isinstance(v.get("type"), str):
        return v["type"]
    p = v.get("payload")
    if isinstance(p, dict) and isinstance(p.get("type"), str):
        return p["type"]
    return None


def indep_string_ok(s: str, lf_ok: bool) -> bool:
    for ch in s:
        c = ord(ch)
        if c == 0x0A and lf_ok:
            continue
        if c < 0x20 or 0x7F <= c <= 0x9F or 0xD800 <= c <= 0xDFFF:
            return False
    return True


def indep_canon(v: object, rt: str | None, path: tuple, depth: int) -> str:
    """Independent Restricted-JCS serializer; raises ValueError when the value violates SPEC-01 §1–§2."""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if not 0 <= v <= MAX53:
            raise ValueError("number")
        return "%d" % v
    if isinstance(v, str):
        if not indep_string_ok(v, path in LF_PATHS.get(rt or "", ())):
            raise ValueError("string")
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'
    if isinstance(v, list):
        if depth + 1 > 16:
            raise ValueError("depth")
        return "[" + ",".join(indep_canon(x, rt, path + ("[]",), depth + 1) for x in v) + "]"
    if isinstance(v, dict):
        if depth + 1 > 16:
            raise ValueError("depth")
        out = []
        for k in sorted(v, key=utf16_units):
            if not isinstance(k, str) or not indep_string_ok(k, False):
                raise ValueError("key")
            out.append(indep_canon(k, None, (), 0) + ":" + indep_canon(v[k], rt, path + (k,), depth + 1))
        return "{" + ",".join(out) + "}"
    raise ValueError("value")


rnd = random.Random(0x5EA11)
ALPH = ["a", "b", "z", "A", "0", " ", "/", "<", "&", "\u00e9", "\u2028", "\ue000", "\uffff", "\U0001f600", "\U00010000", '"', "\\", "~", "\u00a0", "\ud7ff"]
TYPES = ["seallink-grant/1", "seallink-termination/1", "seallink-card/1", "seallink-statement/1"]


def gen_str() -> str:
    return "".join(rnd.choice(ALPH) for _ in range(rnd.randint(0, 6)))


def gen(depth: int) -> object:
    r = rnd.random()
    if depth >= 5 or r < 0.35:
        return rnd.choice([True, False, 0, 1, MAX53, rnd.randrange(MAX53), gen_str(), gen_str()])
    if r < 0.6:
        return [gen(depth + 1) for _ in range(rnd.randint(0, 4))]
    return {gen_str(): gen(depth + 1) for _ in range(rnd.randint(0, 5))}


def gen_root() -> dict:
    d = {gen_str(): gen(1) for _ in range(rnd.randint(0, 5))}
    r = rnd.random()
    if r < 0.3:
        d["type"] = rnd.choice(TYPES)
        d[rnd.choice(["role", "reason", "terms_text"])] = "l1\nl2" if rnd.random() < 0.5 else "plain"
    elif r < 0.5:
        d["payload"] = {"type": rnd.choice(TYPES), rnd.choice(["reason", "terms_text", "role"]): "l1\nl2"}
    return d


n_val = n_inv = 0
agree = True
for _ in range(4000):
    v = gen_root()
    try:
        mine = indep_canon(v, root_type_of(v), (), 0).encode("utf-8")
    except ValueError:
        mine = None
    try:
        ref = sl.jcs_encode(v)
    except ValueError:
        ref = None
    if (mine is None) != (ref is None) or (mine is not None and mine != ref):
        agree = False
        R.info(f"DISAGREEMENT on value {v!r}: independent={mine!r} reference={ref!r}")
        break
    if mine is None:
        n_inv += 1
        continue
    n_val += 1
    ok, res = sl.jcs_validate(mine)
    if not ok or res != v:
        agree = False
        R.info(f"reference refused canonical bytes {mine!r}: {res}")
        break
R.check(f"4000 generated documents: serializers agree byte-for-byte ({n_val} valid, {n_inv} invalid)", agree)

corpus: list[bytes] = []
while len(corpus) < 300:
    v = gen_root()
    try:
        corpus.append(indep_canon(v, root_type_of(v), (), 0).encode("utf-8"))
    except ValueError:
        pass
TOKENS = [b"null", b"-0", b"1.0", b"1e9", b"01", b"\\u0041", b"\\ud800", b"\\n", b"\\t", b" ", b"\n", b",", b":", b"{", b"}", b"[", b"]",
          b'"', b"\\", b"\xff", b"\xc0\xaf", b"\xed\xa0\x80", b"\xef\xbb\xbf", b"9007199254740992", b"NaN", b"true", b'"a":1,', b"\x00", b"\x7f"]
crashes = 0
bad_accepts = 0
accepted = refused = 0
codes: dict[str, int] = {}
for raw0 in corpus:
    for _ in range(200):
        b = bytearray(raw0)
        for _ in range(rnd.randint(1, 3)):
            op = rnd.random()
            pos = rnd.randrange(len(b) + 1)
            if op < 0.3 and b:
                b[min(pos, len(b) - 1)] ^= 1 << rnd.randrange(8)
            elif op < 0.6:
                b[pos:pos] = rnd.choice(TOKENS)
            elif op < 0.8 and b:
                del b[min(pos, len(b) - 1)]
            else:
                j = rnd.randrange(len(b) + 1)
                lo, hi = min(pos, j), max(pos, j)
                b[lo:lo] = b[lo:hi]
        raw = bytes(b)
        try:
            ok, res = sl.jcs_validate(raw)
        except Exception as exc:  # noqa: BLE001
            crashes += 1
            R.info(f"EXCEPTION {type(exc).__name__} on {raw[:80]!r}")
            continue
        if ok:
            accepted += 1
            try:
                if indep_canon(res, root_type_of(res), (), 0).encode("utf-8") != raw:
                    bad_accepts += 1
            except ValueError:
                bad_accepts += 1
        else:
            refused += 1
            codes[res] = codes.get(res, 0) + 1
R.info(f"mutants: {accepted + refused + crashes}  accepted: {accepted}  refused: {refused}  codes: {dict(sorted(codes.items()))}")
R.check("reference never raises on mutated input", crashes == 0)
R.check("every accepted mutant is exactly the independent canonical form of a valid value", bad_accepts == 0)
R.check("only registered WIRE_* codes are produced",
        set(codes) <= {"WIRE_SIZE", "WIRE_JSON", "WIRE_DUPLICATE", "WIRE_VALUE", "WIRE_NUMBER", "WIRE_STRING", "WIRE_NOT_CANONICAL"})

# ============================================================================== 3. three hashes
R.section("3. Three hashes and domain separation")
payload = {"type": "seallink-statement/1", "x": "y"}
env = sl.sign_envelope(payload, [sl.deterministic_privkey("audit:3h")])
pb = sl.jcs_encode(payload)
tag = hashlib.sha256(b"seallink-statement/1").digest()
R.check("id = SHA256(payload_bytes)", sl.object_id(payload) == hashlib.sha256(pb).hexdigest())
R.check("digest = SHA256(SHA256(tag) || SHA256(tag) || payload_bytes)", sl.signing_digest(payload) == hashlib.sha256(tag + tag + pb).digest())
R.check("content_addr = SHA256(signed_bytes)", sl.content_addr(env) == hashlib.sha256(sl.jcs_encode(env)).hexdigest())
R.check("the three values are pairwise distinct", len({sl.object_id(payload), sl.signing_digest(payload).hex(), sl.content_addr(env)}) == 3)
R.check("published clause vector (SPEC-01 §5)", sl.clause_commit(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", {"text": "Room inspection"})
    == "b030a8a82ef79e9d6829f08c2e0bfc74db8b6c259a3b052988027ecc50ffd368")
reg = sv.registered_types()
internal = ["seallink-guardian-approval/1", "seallink-clause/1", "seallink-journal/1", "seallink-merkle-leaf/1", "seallink-merkle-node/1",
            "seallink-set-slot/1", "seallink-set-mask/1", "seallink-batch-empty/1", "seallink-log-ckpt-empty/1"]
R.check("no internal hash tag is a registered (signable) object type", all(t not in reg for t in internal))
R.check("'seallink-issuance/1' (tag reused for anchoring) is registered as an UNSIGNED type", reg["seallink-issuance/1"]["signed"] is False)

gd = sl.guardian_approval_digest
sd = sl.signing_digest(payload)
R.check("guardian digest formula", gd(payload, 3, "id/g") == sl.tagged_hash("seallink-guardian-approval/1", sd + struct.pack(">I", 3) + b"id/g"))
variants = {gd(payload, s, n) for s in (1, 2, 12, 32) for n in ("id/g", "id/g2", "2", "\x02id/g")}
R.check("guardian digest is injective over (slot, guardian_name) incl. boundary-shifting names", len(variants) == 16)
R.check("guardian digest differs from the plain signing digest and across payloads",
        gd(payload, 1, "id/g") != sd and gd(payload, 1, "id/g") != gd({**payload, "x": "z"}, 1, "id/g"))
bad_slots = 0
for s in (0, 33, -1, True, "1"):
    try:
        gd(payload, s, "id/g")  # type: ignore[arg-type]
    except ValueError:
        bad_slots += 1
R.check("guardian digest refuses slots outside 1..32 and non-integers", bad_slots == 5)

R.section("3b. Closed shapes: no object is simultaneously a payload and an envelope (object_id vs content_addr)")
seen: dict[str, dict] = {}


def walk(o: object) -> None:
    if isinstance(o, dict):
        t = o.get("type") if isinstance(o.get("type"), str) else (o["payload"].get("type") if isinstance(o.get("payload"), dict) else None)
        if isinstance(t, str) and t in reg and t not in seen:
            seen[t] = o
        for x in o.values():
            walk(x)
    elif isinstance(o, list):
        for x in o:
            walk(x)


for f in sorted(glob.glob(os.path.join(ROOT, "vectors", "*.json"))):
    with open(f, encoding="utf-8") as fh:
        walk(json.load(fh))
v_all = sv.Tier1Verifier(enabled_modules=set(sv.ALL_OPTIONAL_MODULES))
closed = True
n_checked = 0
for t, o in sorted(seen.items()):
    ok0, _ = v_all.verify_wire_bytes(sl.jcs_encode(o))
    if not ok0:
        continue
    n_checked += 1
    if "payload" in o:   # signed envelope: adding a top-level `type` must not yield a valid unsigned object
        probe = {**o, "type": t}
    else:                # unsigned object: wrapping it as an envelope must not yield a valid signed object
        probe = {"payload": o, "signatures": env["signatures"]}
    ok1, code1 = v_all.verify_wire_bytes(sl.jcs_encode(probe))
    if ok1:
        closed = False
        R.info(f"dual-shape object accepted for {t}")
R.check(f"{n_checked} registered types sampled from the vectors: dual-shape probes all refused", closed and n_checked >= 30, f"{n_checked} types")

R.finish(
    "VERIFIED — NO EXPLOIT FOUND in Restricted JCS parsing or the three-hash / domain-tag discipline.",
    "UNEXPECTED — at least one JCS / hash expectation failed (inspect the unchecked lines above).",
)
