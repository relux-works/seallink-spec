#!/usr/bin/env python3
"""PoC E2-F1: Tier-2 empty terminal continuation page with expected_cursor.tip_value_validated == false.

Normative text (profiles/PROFILE-artifact-v1.md:68 and :70) mandates TICKET_PROOF_INVALID; the vector
security-conformance.json#d21-fix09-t2-empty-tail-unvalidated-tip-refuse expects NAME_VALUE_INVALID
(and the canonical NDJSON pins refusal_code NAME_VALUE_INVALID with ok:true).

Derivation here is clean-room: only the PROFILE text, schemas and the vector data are used.
Run from repo root:  python poc_t2_empty_tail_code.py
"""
import hashlib, json, os, re, struct, sys

CASE = "d21-fix09-t2-empty-tail-unvalidated-tip-refuse"
REF_NDJSON = os.environ.get("REF_NDJSON", "/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson")


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact_to_target(nbits):
    size, word = nbits >> 24, nbits & 0x007FFFFF
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))


def main():
    try:
        prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read().splitlines()
        with open("vectors/security-conformance.json", "rb") as f:
            doc = json.loads(f.read())
    except Exception as e:  # pragma: no cover
        print("RESULT: ERROR", e)
        return 2
    case = next(c for c in doc["cases"] if c["id"] == CASE)
    inp, page, ec = case["inputs"], case["inputs"]["page"], case["inputs"]["expected_cursor"]

    # ---- 1. normative anchors (verbatim substrings) ----------------------------------------
    l68, l70, l52 = prof[67], prof[69], prof[51]
    a1 = "`expected_cursor.tip_value_validated == true` whenever `writer_verified == true` (`TICKET_PROOF_INVALID` otherwise, closing the empty-terminal-page bypass!)"
    a2 = "enforce **`tip_value_validated == true`** whenever `writer_verified == true` (`TICKET_PROOF_INVALID` on violation)"
    print("anchor PROFILE-artifact-v1.md:68 contains rule:", a1 in l68)
    print("anchor PROFILE-artifact-v1.md:70 contains rule:", a2 in l70)
    print("PROFILE-artifact-v1.md:52 refusal list mentions NAME_VALUE_INVALID:", "NAME_VALUE_INVALID" in l52)
    print("PROFILE-artifact-v1.md (whole file) mentions NAME_VALUE_INVALID:", any("NAME_VALUE_INVALID" in l for l in prof))

    # ---- 2. clean-room evaluation of the case per PROFILE §3 (empty terminal continuation page) ----
    steps = []
    # schema (Step 8) using the published closed schemas
    try:
        import jsonschema
        from referencing import Registry, Resource
        reg = Registry()
        for fn in os.listdir("schemas"):
            if fn.endswith(".schema.json"):
                s = json.load(open(os.path.join("schemas", fn)))
                reg = reg.with_resource(s["$id"], Resource.from_contents(s))
        pa = json.load(open("schemas/profile-artifact.schema.json"))
        base = pa["$id"]
        v_page = jsonschema.Draft202012Validator({"$ref": base + "#/$defs/Tier2NameHistoryPage"}, registry=reg)
        v_cur = jsonschema.Draft202012Validator({"$ref": base + "#/$defs/NameHistoryCursor"}, registry=reg)
        e1 = [e.message for e in v_page.iter_errors(page)]
        e2 = [e.message for e in v_cur.iter_errors(ec)]
        steps.append(("Step 8 page schema valid", not e1, e1[:2]))
        steps.append(("expected_cursor NameHistoryCursor schema valid", not e2, e2[:2]))
    except ImportError:
        steps.append(("Step 8 schema check skipped (jsonschema missing)", True, []))
    # network / genesis
    steps.append(("network regtest == pinned_network", page["network"] == inp["pinned_network"] == "regtest", []))
    steps.append(("genesis == pinned_genesis", page["genesis"] == inp["pinned_genesis"], []))
    # headers: PoW + chain_id/base_ver (PROFILE §3.1); single header -> no MTP/linkage step
    h = page["headers"][0]
    hdr = bytes.fromhex(h["header_hex"])
    ver, nbits = struct.unpack_from("<I", hdr, 0)[0], struct.unpack_from("<I", hdr, 72)[0]
    pow_ok = int.from_bytes(sha256d(hdr), "little") <= compact_to_target(nbits) <= int("7" + "f" * 63, 16)
    steps.append(("header PoW (regtest powLimit) passes", pow_ok, []))
    steps.append(("header chain_id==1, base_ver>=4, non-AuxPoW", (ver >> 16) == 1 and (ver & 0xFF) >= 4 and not ver & 0x100, []))
    # cursor binding
    cb = (page["name"] == ec["name"] and page["registration"] == ec["registration"] and page["cursor_txid"] == ec["txid"]
          and page["cursor_vout"] == ec["vout"] and page["cursor_height"] == ec["height"]
          and page["cursor_owner_policy"] == ec["owner_policy"])
    steps.append(("page cursor_* / name / registration match expected_cursor", cb, []))
    # liveness: prev_h >= prev_h_u and prev_h < prev_h_u + 30 (regtest D)
    prev_h, prev_h_u = page["headers"][-1]["height"], ec["height"]
    steps.append(("tip liveness prev_h >= prev_h_u and prev_h < prev_h_u + 30", prev_h >= prev_h_u and prev_h < prev_h_u + 30, []))
    steps.append(("expected_cursor.owner_policy satisfies expected_owner_policy", ec["owner_policy"] == inp["expected_owner_policy"], []))
    steps.append(("require_writer default false for tier2_name_history (RUNNERS §2.0)", "require_writer" not in inp, []))
    for name, ok, extra in steps:
        print("  [%s] %s %s" % ("ok" if ok else "FAIL", name, extra if extra else ""))
    pre_ok = all(ok for _, ok, _ in steps)
    # the decisive rule
    derived = None
    if pre_ok and page["has_more"] is False and page["updates"] == [] and ec["writer_verified"] is True and ec["tip_value_validated"] is False:
        derived = ("REFUSE", "TICKET_PROOF_INVALID")
    print("text-derived verdict:", derived)
    exp = (case["expected_verdict"], case["expected_refusal"])
    print("vector expected     :", exp)
    ref_row = None
    if os.path.exists(REF_NDJSON):
        for line in open(REF_NDJSON, encoding="utf-8"):
            if '"id":"%s"' % CASE in line:
                ref_row = line.strip()
        print("canonical NDJSON row:", ref_row)
    sibling = [c["id"] + "->" + str(c["expected_refusal"]) for c in doc["cases"]
               if c.get("runner") == "tier2_name_history" and re.search(r"name-value|bad-jcs|non-jcs|disjoint|casefold|spoofed-tip", c["id"])]
    print("sibling Tier-2 invalid-value vectors:", sibling)
    if derived and derived != exp:
        print("RESULT: CONFIRMED text mandates %s but vector/NDJSON pin %s for %s" % (derived[1], exp[1], CASE))
        return 0
    print("RESULT: NOT-CONFIRMED derived=%s expected=%s" % (derived, exp))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
