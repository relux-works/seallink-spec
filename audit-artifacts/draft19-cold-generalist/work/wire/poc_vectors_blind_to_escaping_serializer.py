#!/usr/bin/env python3
"""
PoC WIRE-04: the published vectors cannot tell a correct Restricted-JCS serializer from one that HTML-escapes
`<`, `>`, `&`, U+2028, U+2029 (the default behaviour of Go `encoding/json`) - the exact failure the prose warns
about - and they never exercise the two mandatory escapes `\\"` / `\\\\` nor several negative string classes.

Claim
-----
SPEC-01 §1 implementation note (spec/SPEC-01-wire-and-crypto.md:24): "Standard library JSON serializers that
HTML-escape `<`, `>`, `&`, or `U+2028` ... violate SL-WIRE-006".  SL-WIRE-006 (:22) fixes the canonical string
form ("literal UTF-8 strings with ONLY `\\"`, `\\\\`, and `\\n`").  CONFORMANCE.md §4 (:64) makes the rc1 gate
"Go and Rust ... pass 100% of all 9 vectors/*.json suites with byte-identical NDJSON outputs (identical object
IDs, digests, content addresses ...)".

But across all 9 suites:
  * no string that is ever hashed, signed or round-tripped contains `<`, `>`, `&`, U+2028, U+2029, `"` or `\\`
    (the only `&` occurrences are 4 magnet URLs inside decoded `object` inputs whose expected output is a verdict);
  * no golden hash covers a non-ASCII string (the single non-ASCII positive vector is validity-only);
  * no raw-byte vector contains a `\\uXXXX` escape (escaped lone surrogate / escaped noncharacter / escaped
    duplicate key / non-canonical escape), invalid UTF-8, or a raw control byte inside a string.

So a serializer with Go's default HTML escaping reproduces every golden hash and every raw-wire verdict in the
suites, while computing a DIFFERENT object_id / signing_digest / content_addr for any real object containing
`&` (e.g. a card `display` "R&D", or a `service.endpoint` / `links[].url` with `?a=1&b=2`) and refusing the
reference's canonical bytes with WIRE_NOT_CANONICAL: a split-brain on IDs and signatures that the dual-impl gate
would not detect.

Scenario
--------
Monkey-patch `seallink_ref._encode_jcs_str` with the HTML-escaping variant, re-run every raw-byte and golden-hash
vector of `wire-jcs-and-hashes.json`, the 13 matrix `wire_raw` cases and all 162 security `raw_wire` cases, then
show the divergence on a one-character-different real object.
"""
from __future__ import annotations

import argparse
import collections
import copy
import glob
import json
import os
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
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402

ORIG_ENCODE = sl._encode_jcs_str
HTML = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", " ": "\\u2028", " ": "\\u2029"}


def go_default_encode(s: str) -> str:
    """String encoder with Go encoding/json default HTML escaping (SetEscapeHTML(true)); otherwise identical."""
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch in HTML:
            out.append(HTML[ch])
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


DOC_ONLY = {"note", "notes", "description", "$comment", "invariance_note"}
# fields holding a whole raw document / foreign text (analysed separately as raw bytes), not a JSON string VALUE
RAW_TEXT = {"input_utf8", "raw_bytes_utf8", "canonical_jcs", "armored_sig", "value"}


def scan_strings() -> tuple[dict, dict]:
    """Classify every string (keys and values) in every vector suite by sensitive character class."""
    hits: dict[str, list] = collections.defaultdict(list)
    raw_feats: dict[str, int] = collections.Counter()

    def chk(s: str, where: str, f: str, doc: bool) -> None:
        for ch, nm in (("<", "lt"), (">", "gt"), ("&", "amp"), (" ", "u2028"), (" ", "u2029"), ('"', "dquote"), ("\\", "backslash")):
            if ch in s and not doc:
                hits[nm].append((f, where))
        if not doc and any(ord(c) > 0x7E for c in s):
            hits["non_ascii"].append((f, where))

    def walk(v, where: str, f: str, doc: bool) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                d2 = doc or k in DOC_ONLY or k in RAW_TEXT
                chk(k, where + "/" + k + "(key)", f, d2)
                walk(x, where + "/" + k, f, d2)
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{where}[{i}]", f, doc)
        elif isinstance(v, str):
            chk(v, where, f, doc)

    raws: list[bytes] = []
    for path in sorted(glob.glob(str(ROOT / "vectors" / "*.json"))):
        f = os.path.basename(path)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        walk(doc, "", f, False)
        if f == "wire-jcs-and-hashes.json":
            raws += [bytes.fromhex(c["input_hex"]) for c in doc["jcs_negative"]] + [c["input_utf8"].encode() for c in doc["jcs_positive"]]
        if f == "refusal-coverage-matrix.json":
            raws += [bytes.fromhex(c["inputs"]["raw_hex"]) for c in doc["cases"] if c["runner"] == "wire_raw"]
        if f == "security-conformance.json":
            for c in doc["cases"]:
                if c["runner"] == "raw_wire":
                    if "raw_bytes_utf8" in c["inputs"]:
                        raws.append(c["inputs"]["raw_bytes_utf8"].encode())
                    elif "raw_bytes_hex" in c["inputs"]:
                        raws.append(bytes.fromhex(c["inputs"]["raw_bytes_hex"]))
    raw_feats["raw_byte_vectors_total"] = len(raws)
    for r in raws:
        raw_feats["contains \\uXXXX escape"] += b"\\u" in r
        raw_feats['contains \\" escape'] += b'\\"' in r
        raw_feats["contains \\\\ escape"] += b"\\\\" in r
        raw_feats["contains \\/ or \\b \\f \\r escape"] += any(x in r for x in (b"\\/", b"\\b", b"\\f", b"\\r"))
        try:
            r.decode("utf-8")
        except UnicodeDecodeError:
            raw_feats["invalid UTF-8"] += 1
        body = r[:-1] if r.endswith(b"\n") else r
        raw_feats["raw control byte (<0x20) inside document"] += any(b < 0x20 for b in body)
        raw_feats["array nesting >= 17"] += b"[" * 16 in r
        raw_feats["contains < > & or U+2028/9"] += any(x in r for x in (b"<", b">", b"&", b"\xe2\x80\xa8", b"\xe2\x80\xa9"))
    return hits, raw_feats


def run_vectors_with_current_serializer() -> tuple[int, int, list[str]]:
    """Re-run raw-byte + golden-hash vectors with whatever `sl._encode_jcs_str` currently is."""
    total = 0
    fails: list[str] = []
    w = json.loads((ROOT / "vectors" / "wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
    for c in w["jcs_positive"]:
        total += 1
        ok, res = sl.jcs_validate(c["input_utf8"].encode("utf-8"))
        if not ok:
            fails.append(f"jcs_positive:{c['id']}:{res}")
    for c in w["jcs_negative"]:
        total += 1
        ok, res = sl.jcs_validate(bytes.fromhex(c["input_hex"]))
        if ok or res != c["expected_refusal"]:
            fails.append(f"jcs_negative:{c['id']}:{res}")
    goldens = [v for v in w["three_hashes_and_signatureset"].values() if isinstance(v, dict) and "object" in v]
    goldens += [v for v in w["device_signature_algorithms"].values() if isinstance(v, dict) and "object" in v]
    for g in goldens:
        total += 1
        env = g["object"]
        got = (sl.jcs_encode(env).decode(), sl.object_id(env["payload"]), sl.signing_digest(env["payload"]).hex(), sl.content_addr(env))
        if got != (g["canonical_jcs"], g["object_id"], g["signing_digest"], g["content_addr"]):
            fails.append("golden:" + g["object_id"][:12])
    cc = w["clause_commitment"]
    total += 1
    if sl.clause_commit(cc["salt_hex"], cc["clause_obj"]) != cc["commitment_hex"]:
        fails.append("clause_commitment")
    jc = w["journal_commit_vectors"]
    total += 1
    c_prev = sl.journal_commit_init(jc["journal_id"], jc["network"], jc["genesis"])
    if c_prev != jc["c0"]:
        fails.append("journal c0")
    for st in jc["steps"]:
        total += 1
        c_prev = sl.journal_commit_step(c_prev, st["entry"])
        if c_prev != st["c_after"]:
            fails.append("journal " + st["id"])
    pg = w["artifact_and_log_primitives"]["pii_disclosure_golden"]
    total += 1
    if sl.pii_disclosure_digest(pg["holder"], pg["recipient"], pg["vault"], pg["fields"]) != pg["expected_fields_sha256"]:
        fails.append("pii golden")
    for t in w["artifact_and_log_primitives"]["artifact_target_ids"]:
        total += 1
        if sl.artifact_target_id(t["artifact_identity"]) != t["target_id"]:
            fails.append("target_id " + t["id"])
    t2 = json.loads((ROOT / "vectors" / "trace-02-guardian-succession-assent.json").read_text(encoding="utf-8"))["machine_clause_0_disclosure"]
    total += 1
    if sl.clause_commit(t2["salt_hex"], t2["clause"]) != t2["commitment_hex"]:
        fails.append("trace-02 clause commitment")
    m = json.loads((ROOT / "vectors" / "refusal-coverage-matrix.json").read_text(encoding="utf-8"))
    for c in m["cases"]:
        if c["runner"] == "wire_raw":
            total += 1
            if rm.execute_matrix_case(c) != c["expected_refusal"]:
                fails.append("matrix:" + c["code"])
    s = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    for c in s["cases"]:
        if c["runner"] == "raw_wire":
            total += 1
            if bss.execute_security_case(c) != (c["expected_verdict"], c["expected_refusal"]):
                fails.append("security:" + c["id"])
    return total, len(fails), fails[:5]


def main() -> int:
    hits, raw_feats = scan_strings()
    print("== strings in vectors/*.json outside documentation-only fields (note/notes/description/$comment) ==")
    for nm in ("lt", "gt", "amp", "u2028", "u2029", "dquote", "backslash", "non_ascii"):
        locs = hits.get(nm, [])
        print(f"  {nm:10s} {len(locs):3d}  " + "; ".join(f"{f}:{w[-58:]}" for f, w in locs[:4]))
    print("== features of the published raw-byte wire vectors ==")
    for k, v in raw_feats.items():
        print(f"  {k:48s} {v}")

    base_total, base_fail, _ = run_vectors_with_current_serializer()
    sl._encode_jcs_str = go_default_encode
    try:
        mut_total, mut_fail, mut_examples = run_vectors_with_current_serializer()
        card = {"display": "R&D <Lab>", "kind": "organization", "name": "id/lab", "type": "seallink-card/1"}
        mut_bytes = sl.jcs_encode(card)
        mut_id = sl.object_id(card)
    finally:
        sl._encode_jcs_str = ORIG_ENCODE
    ref_bytes = sl.jcs_encode(card)
    ref_id = sl.object_id(card)
    sl._encode_jcs_str = go_default_encode
    try:
        mut_on_ref = sl.jcs_validate(ref_bytes)
    finally:
        sl._encode_jcs_str = ORIG_ENCODE
    ref_on_mut = sl.jcs_validate(mut_bytes)
    print(f"\nreference serializer   : {base_total} raw-byte/golden-hash vector checks, {base_fail} failures")
    print(f"HTML-escaping serializer: {mut_total} raw-byte/golden-hash vector checks, {mut_fail} failures {mut_examples}")
    print("\ndivergence on an object the vectors never exercise:", json.dumps(card))
    print("  reference canonical bytes :", ref_bytes.decode())
    print("  HTML-escaping bytes       :", mut_bytes.decode())
    print("  object_id reference / HTML-escaping:", ref_id[:16], "/", mut_id[:16])
    print("  HTML-escaping validator on reference bytes ->", mut_on_ref[1] if not mut_on_ref[0] else "VALID")
    print("  reference validator on HTML-escaped bytes  ->", ref_on_mut[1] if not ref_on_mut[0] else "VALID")

    hashed_special = [x for nm in ("lt", "gt", "u2028", "u2029", "dquote", "backslash") for x in hits.get(nm, [])]
    # every remaining non-ASCII string value sits in a case whose expected outcome is REFUSE (never hashed into a golden)
    sdoc = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    na = []
    for f, w in hits.get("non_ascii", []):
        if f == "security-conformance.json" and w.startswith("/cases["):
            c = sdoc[int(w[len("/cases["):w.index("]")])]
            na.append((c["id"], c["expected_verdict"]))
        else:
            na.append((f + ":" + w[-40:], "n/a"))
    print("  non-ASCII string values live in:", sorted(set(na)))
    non_ascii_all_refuse = all(v == "REFUSE" for _, v in na)
    amp_only_urls = all("/url" in w or "/locators" in w for _, w in hits.get("amp", []))
    ok = (
        base_fail == 0 and mut_fail == 0 and ref_id != mut_id
        and not mut_on_ref[0] and mut_on_ref[1] == "WIRE_NOT_CANONICAL"
        and not hashed_special and amp_only_urls and non_ascii_all_refuse
        and raw_feats["contains \\uXXXX escape"] == 0 and raw_feats['contains \\" escape'] == 0 and raw_feats["contains \\\\ escape"] == 0
        and raw_feats["invalid UTF-8"] == 0
    )
    if ok:
        print(f"CONFIRMED: a serializer with Go-default HTML escaping passes all {mut_total} raw-byte and golden-hash vector checks yet yields a different object_id for an object containing '&'/'<'; no vector contains \\\" / \\\\ / \\uXXXX escapes or invalid UTF-8")
        return 0
    print("NOT REPRODUCED: vectors do distinguish the escaping serializer or contain the listed classes")
    return 1


if __name__ == "__main__":
    sys.exit(main())
