#!/usr/bin/env python3
"""Slice W (clean-room): derive EVERY new draft.24 row of the three direct ("Phase A") suites from the text.

Inputs: the 41-file corpus + vectors/*.json data only (plus `git show 945e99c:vectors/<file>` to know which items are
new).  The canonical NDJSON is opened ONLY at the very end, after all rows are derived, to compare.
Output: derive_new_direct_rows.json (per-row derivation, anchors, classification) + stdout log.
Run from the repo root with the venv python:  python -P -s <this file>
"""
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_fido as F  # noqa: E402
import wcl_pipeline as P  # noqa: E402
import wcl_script as S  # noqa: E402
import wcl_wire as W  # noqa: E402

D23 = "945e99c"
RUN = "vectors/RUNNERS.md"
SP1 = "spec/SPEC-01-wire-and-crypto.md"
SP2 = "spec/SPEC-02-ledger-and-names.md"
CON = "registry/constraints.json"


def L(path, needle):
    n = W.spec_line(path, needle)
    assert n, (path, needle)
    return "%s:%d" % (path, n)


def old_ids(fname, section, sub=None):
    raw = subprocess.run(["git", "show", "%s:vectors/%s" % (D23, fname)], capture_output=True, check=True).stdout
    d = json.loads(raw)
    sec = d[section] if sub is None else d[section][sub]
    return {it["id"] for it in sec}


ROWS = []


def row(suite, rid, verdict, code, cls, anchors, why, extra=None):
    r = {"suite": suite, "id": rid, "derived_verdict": verdict, "derived_refusal_code": code, "class": cls,
         "anchors": anchors, "why": why}
    if extra:
        r.update(extra)
    ROWS.append(r)


# =============================================================================== predicates (SPEC-01 §6.2)
U53 = 2 ** 53 - 1
U64 = 2 ** 64 - 1


def canon_u64(x):
    return isinstance(x, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", x) is not None and int(x) <= U64


def is_u53(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= U53


def operand_ok(pred):
    """SPEC-01:177-183 'Operand Form' column (== common.schema.json ConstraintPredicate)."""
    (op, x), = pred.items()
    if op == "eq":
        return isinstance(x, (str, bool))
    if op in ("in", "not_in"):
        return isinstance(x, list) and x and all(isinstance(e, str) for e in x)
    if op in ("prefix", "suffix"):
        return isinstance(x, str) and len(x) > 0
    if op == "range":
        return isinstance(x, list) and len(x) == 2 and all(canon_u64(e) for e in x) and int(x[0]) <= int(x[1])
    if op == "hash_eq":
        return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) is not None
    return False


def match_prose(v, pred, validate=True):
    """SPEC-01:177-183 'Invocation Match' column."""
    if validate and not operand_ok(pred):
        return False
    (op, x), = pred.items()
    if op == "eq":
        return (type(v) is type(x) and v == x) or (is_u53(v) and canon_u64(x) and v == int(x))
    if op == "in":
        return (isinstance(v, str) and v in x) or (is_u53(v) and any(canon_u64(e) and v == int(e) for e in x))
    if op == "not_in":
        return (isinstance(v, str) and v not in x) or (is_u53(v) and not any(canon_u64(e) and v == int(e) for e in x))
    if op == "prefix":
        return isinstance(v, str) and v.startswith(x)
    if op == "suffix":
        return isinstance(v, str) and v.endswith(x)
    if op == "range":
        return (canon_u64(v) or is_u53(v)) and int(x[0]) <= int(v) <= int(x[1])
    if op == "hash_eq":
        return isinstance(v, str) and hashlib.sha256(v.encode()).hexdigest() == x
    return False


def match_registry_literal(arg, pred):
    """registry/constraints.json predicates[].match_rule transcribed literally (2^53-1 read as 2**53-1)."""
    (op, operand), = pred.items()
    is_canonical_uint64_str = canon_u64
    if op == "eq":
        return (type(arg) == type(operand) and arg == operand) or (
            isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= U53
            and is_canonical_uint64_str(operand) and arg == int(operand))
    if op == "in":
        return (isinstance(arg, str) and arg in operand) or (
            isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= U53
            and any(is_canonical_uint64_str(v) and arg == int(v) for v in operand))
    if op == "not_in":
        return (isinstance(arg, str) and arg not in operand) or (
            isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= U53
            and not any(is_canonical_uint64_str(v) and arg == int(v) for v in operand))
    if op == "range":
        mn, mx = operand
        return (isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= U53
                or is_canonical_uint64_str(arg)) and int(mn) <= int(arg) <= int(mx)
    return match_prose(arg, pred, validate=False)


def narrow_prose(child, parent, validate=True):
    """SPEC-01:177-183 'Conservative Attenuation' column."""
    if validate and not (operand_ok(child) and operand_ok(parent)):
        return False
    (cop, c), = child.items()
    (pop, p), = parent.items()
    if pop == "eq":
        return cop == "eq" and type(c) is type(p) and c == p
    if pop == "in":
        return (cop == "in" and set(c) <= set(p)) or (cop == "eq" and isinstance(c, str) and c in p)
    if pop == "not_in":
        return (cop == "not_in" and set(p) <= set(c)) or (cop == "in" and not set(c) & set(p)) or \
            (cop == "eq" and isinstance(c, str) and c not in p)
    if pop == "prefix":
        return (cop == "prefix" and c.startswith(p)) or (cop == "eq" and isinstance(c, str) and c.startswith(p)) or \
            (cop == "in" and all(isinstance(e, str) and e.startswith(p) for e in c))
    if pop == "suffix":
        return (cop == "suffix" and c.endswith(p)) or (cop == "eq" and isinstance(c, str) and c.endswith(p)) or \
            (cop == "in" and all(isinstance(e, str) and e.endswith(p) for e in c))
    if pop == "range":
        mn, mx = int(p[0]), int(p[1])
        if cop == "range":
            return mn <= int(c[0]) <= int(c[1]) <= mx
        if cop == "eq":
            return canon_u64(c) and mn <= int(c) <= mx
        if cop == "in":
            return all(canon_u64(e) and mn <= int(e) <= mx for e in c)
        return False
    if pop == "hash_eq":
        return cop == "hash_eq" and c == p
    return False


def narrow_registry_literal(child, parent):
    (cop, c), = child.items()
    (pop, p), = parent.items()
    if pop == "eq":
        return cop == "eq" and type(c) == type(p) and c == p
    if pop == "range":
        return (cop == "range" and int(p[0]) <= int(c[0]) <= int(c[1]) <= int(p[1])) or (
            cop == "eq" and canon_u64(c) and int(p[0]) <= int(c) <= int(p[1])) or (
            cop == "in" and all(canon_u64(v) and int(p[0]) <= int(v) <= int(p[1]) for v in c))
    if pop == "in":
        return (cop == "in" and set(c) <= set(p)) or (cop == "eq" and isinstance(c, str) and c in set(p))
    return narrow_prose(child, parent, validate=False)


def derive_constraints():
    d = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    suite = "constraints-and-schemas.json"
    # ---- negative_schema_fixtures (RUNNERS §5.3 bullet 3)
    new = {it["id"] for it in d["negative_schema_fixtures"]} - old_ids(suite, "negative_schema_fixtures")
    for it in d["negative_schema_fixtures"]:
        if it["id"] not in new:
            continue
        errs = W.schema_errors(it["schema"], it["object"])
        fixed = json.loads(json.dumps(it["object"]))
        fixed["signatures"]["policy"]["rp_id"] = "example.org"
        errs_fixed = W.schema_errors(it["schema"], fixed)
        ad = it["object"]["signatures"]["sigs"][0]["authenticator_data_hex"]
        rp_hash_is = {h: hashlib.sha256(h.encode()).hexdigest() == ad[:64] for h in ("example.org", "example.org.")}
        verdict = ("REFUSE", "WIRE_MEMBER") if errs else ("PASS", "")
        row(suite, "negative_schema_fixtures#" + it["id"], *verdict,
            "DERIVABLE" if errs and not errs_fixed else "AMBIGUOUS",
            [L(RUN, "`negative_schema_fixtures[]`: wire objects failing Step 8"), L(SP1, "`RpIdStr` (`schemas/common.schema.json`"),
             "schemas/common.schema.json#/$defs/RpIdStr", L(SP1, "8. **Closed Draft 2020-12 JSON Schema validation")],
            "Step 8 error(s): %s; the same object with rp_id 'example.org' validates: %s (isolated). authData rpIdHash "
            "matches %s" % (errs, not errs_fixed, rp_hash_is),
            {"isolated": not errs_fixed})
    # ---- negative_semantic_fixtures (RUNNERS §5.3 bullet 4)
    new = {it["id"] for it in d["negative_semantic_fixtures"]} - old_ids(suite, "negative_semantic_fixtures")
    for it in d["negative_semantic_fixtures"]:
        if it["id"] not in new:
            continue
        v, code, tr = P.run(it["object"], schema_pointer=it.get("schema"))
        # isolation: replace the offending value by a public equivalent and re-run Steps 1-9b.2
        obj2 = json.loads(json.dumps(it["object"]))
        p2 = obj2.get("payload", obj2)
        if "locators" in p2:
            p2["locators"] = ["https://example.org/x"]
        elif p2.get("statement_kind") == "transport-binding":
            p2["subject"]["endpoint"] = ("ssh://git.example.org:22" if p2["subject"]["transport"] == "ssh"
                                         else "https://example.org/api")
        elif "transports" in p2:
            for t in p2["transports"]:
                t["address"] = "wss://relay.example.org/r" if t["transport"] == "nostr" else "https://example.org/x"
        v2, code2, tr2 = P.run(obj2)
        passed_9b2 = any(x.startswith("9b.2 pass") for x in tr2)
        ptr_note = [x for x in tr if x.startswith("NOTE")]
        row(suite, "negative_semantic_fixtures#" + it["id"], v, code,
            "DERIVABLE" if (v, code) == ("REFUSE", "WIRE_STRING") and passed_9b2 else "CHECK",
            [L(RUN, "`negative_semantic_fixtures[]`: schema-valid objects failing Step 7b/9a"),
             L(SP1, "2. **`WIRE_STRING` pass (`LocatorUri`, `HttpsUri`, `RelayUri`"),
             L(SP1, "**Canonical `<public-host>` syntax"), "registry/locator-schemes.json"],
            " | ".join(tr[-3:]) + ((" | " + ptr_note[0]) if ptr_note else ""),
            {"isolated_public_variant_passes_9b2": passed_9b2, "public_variant_result": [v2, code2, tr2[-1]],
             "expected_refusal_field": it.get("expected_refusal")})
    # ---- predicate_matches (RUNNERS §5.3 bullet 5)
    new = {it["id"] for it in d["predicate_matches"]} - old_ids(suite, "predicate_matches")
    for it in d["predicate_matches"]:
        if it["id"] not in new:
            continue
        a, p = it["arg"], it["pred"]
        s_val, s0, rl = match_prose(a, p), match_prose(a, p, validate=False), match_registry_literal(a, p)
        verdict = ("PASS", "") if s_val else ("FAIL", "")
        agree_all = s_val == s0 == rl
        cls = "DERIVABLE" if agree_all and s_val == it["expected"] else (
            "AMBIGUOUS" if s_val == it["expected"] else "CONTRADICTED")
        row(suite, "predicate_matches#" + it["id"], *verdict, cls,
            [L(RUN, "`predicate_matches[]`: Constraint Algebra evaluation"), L(SP1, "| `eq` | `string \\| bool` |"),
             L(CON, '"op": "eq"')],
            "prose(operand-form validated)=%s prose(literal match column)=%s registry match_rule literal=%s; "
            "vector expected=%s" % (s_val, s0, rl, it["expected"]),
            {"readings": {"prose_validated": s_val, "prose_literal": s0, "registry_literal": rl}})
    # ---- predicate_narrowing (RUNNERS §5.3 bullet 6)
    new = {it["id"] for it in d["predicate_narrowing"]} - old_ids(suite, "predicate_narrowing")
    for it in d["predicate_narrowing"]:
        if it["id"] not in new:
            continue
        c, p = it["child"], it["parent"]
        s_val, s0, rl = narrow_prose(c, p), narrow_prose(c, p, validate=False), narrow_registry_literal(c, p)
        verdict = ("PASS", "") if s_val else ("REFUSE", "GRANT_CHILD_WIDER")
        cls = "DERIVABLE" if s_val == s0 == rl == it["expected"] else (
            "AMBIGUOUS" if s_val == it["expected"] else "CONTRADICTED")
        row(suite, "predicate_narrowing#" + it["id"], *verdict, cls,
            [L(RUN, "`predicate_narrowing[]`: monotonic child-vs-parent narrowing"),
             L(SP1, "| `range` | `[uint64_str min, uint64_str max]`"), L(CON, '"op": "range"')],
            "prose(validated)=%s prose(literal)=%s registry literal=%s; expected=%s" % (s_val, s0, rl, it["expected"]),
            {"readings": {"prose_validated": s_val, "prose_literal": s0, "registry_literal": rl}})


def derive_wire():
    d = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    suite = "wire-jcs-and-hashes.json"
    # ---- fido2_wire_checks (RUNNERS §5.1)
    new = {it["id"] for it in d["fido2_wire_checks"]} - old_ids(suite, "fido2_wire_checks")
    for it in d["fido2_wire_checks"]:
        if it["id"] not in new:
            continue
        args = (it["alg"], it["pubkey_hex"], it["rp_id"], bytes.fromhex(it["digest_hex"]),
                it["authenticator_data_hex"], it["client_data_hex"], it["sig_hex"])
        kw = dict(expected_hosts=it.get("expected_hosts"), allowed_origins=it.get("allowed_origins", ()))
        init_fail = None
        try:
            ok, why = F.verify(*args, **kw)
        except F.ConfigError as e:
            ok, why, init_fail = False, "verifier init fails closed: %s" % e, str(e)
        sig_ok = F.sig_valid_ignoring_rules(it["alg"], it["pubkey_hex"], it["authenticator_data_hex"],
                                            it["client_data_hex"], it["sig_hex"])
        # does dropping the named rule flip the verdict? (isolation)
        flips = {}
        for rule in ("underflow", "safe-range", "c1", "port-syntax", "rp-binding", "expected-hosts", "eh-scheme",
                     "challenge-exact"):
            try:
                ok2, _ = F.verify(*args, skip=frozenset({rule}), **kw)
            except F.ConfigError:
                ok2 = False
            if ok2 != ok:
                flips[rule] = ok2
        if init_fail is not None:
            try:  # with the invalid allowlist entries filtered out instead of failing init
                ok3, why3 = F.verify(*args, expected_hosts=it.get("expected_hosts"), allowed_origins=())
            except F.ConfigError:
                ok3, why3 = None, None
            flips["init-check(filter instead of fail)"] = [ok3, why3]
        verdict = ("PASS", "") if ok else ("REFUSE", "WIRE_SIGNATURE")
        code_src = "SPEC-01:72 'WIRE_SIGNATURE on any failure'"
        cls = "DERIVABLE" if ok == it["expected_valid"] else "CONTRADICTED"
        if not ok and "expected_refusal" not in it:
            cls = "DERIVABLE*" if cls == "DERIVABLE" else cls  # code needs SPEC-01:72, RUNNERS names a missing field
        if init_fail is not None and cls.startswith("DERIVABLE"):
            cls = "AMBIGUOUS"
        row(suite, "fido2_wire_checks#" + it["id"], *verdict, cls,
            [L(RUN, "`fido2_wire_checks[]`: WebAuthn/FIDO2 authenticatorData"),
             L(SP1, "When `\"webauthn-fido2\"` IS enabled, EVERY FIDO2 signature entry MUST satisfy ALL"),
             L(SP1, "*(a) Native-client allowlist only:*"), L(SP1, "*(b) Canonical web origin")],
            "%s; raw signature valid=%s; rule-drop flips=%s; code source=%s; item has expected_refusal field: %s"
            % (why, sig_ok, flips, code_src, "expected_refusal" in it),
            {"signature_valid": sig_ok, "flips": flips, "init_failure": init_fail})
    # ---- jcs_negative (RUNNERS §5.1)
    new = {it["id"] for it in d["jcs_negative"]} - old_ids(suite, "jcs_negative")
    for it in d["jcs_negative"]:
        if it["id"] not in new:
            continue
        raw = bytes.fromhex(it["input_hex"])
        tr = []
        try:
            W.parse_strict(raw, trace=tr)
            got = ("PASS", "")
            why = "no refusal"
        except W.Refuse as e:
            got = ("REFUSE", e.code)
            why = e.why
        alt = None
        if it["id"] == "neg-trailing-depth-17-wire-size":
            # draft.23 reading of Step 2a ("leading or trailing bytes" rejected byte-level) -> WIRE_JSON
            alt = "draft.23-style Step 2a (any trailing byte after root '}' is WIRE_JSON) -> WIRE_JSON"
        row(suite, "jcs_negative#" + it["id"], got[0], got[1],
            "DERIVABLE" if got == ("REFUSE", it["expected_refusal"]) else "CONTRADICTED",
            [L(RUN, "`jcs_negative[]`: raw byte hex"), L(SP1, "`a.` **Byte-level pre-scan:**"),
             L(SP1, "`b.` **Iterative lexical container depth scan"), L(SP1, "`c.` Any replaced lexical malformed numeric token"),
             L(SP1, "`d.` Any forbidden string code point")],
            "%s (input %r)%s" % (why, raw.decode("utf-8", "backslashreplace"), ("; alt: " + alt) if alt else ""))
    # ---- negative_signaturesets (RUNNERS §5.1 three_hashes_and_signatureset)
    sec = d["three_hashes_and_signatureset"]["negative_signaturesets"]
    new = {it["id"] for it in sec} - old_ids(suite, "three_hashes_and_signatureset", "negative_signaturesets")
    for it in sec:
        if it["id"] not in new:
            continue
        mods = {"core"} | ({it["module"]} if it.get("module") else set())
        v, code, tr = P.run(it["object"], enabled_modules=frozenset(mods))
        v_core, code_core, _ = P.run(it["object"], enabled_modules=frozenset({"core"}))
        extra = {"core_only_result": [v_core, code_core], "module_tag": it.get("module")}
        why = " | ".join(tr[-2:])
        o = it["object"]
        sg = o["signatures"]["sigs"][0]
        dig = W.signing_digest(o)
        if o["signatures"]["policy"].get("alg") == "ed25519":
            reasons = []
            import wcl_ec as EC
            ok = EC.ed25519_verify(sg["pk"], dig, sg["sig"], why=reasons)
            Rdec = EC.ed_decode(bytes.fromhex(sg["sig"][:64]))
            S_ = int.from_bytes(bytes.fromhex(sg["sig"][64:]), "little")
            extra["ed25519"] = {"verify": ok, "fail_reason": reasons, "R_decodes": Rdec is not None,
                                "R_small_order": (Rdec is not None and EC.ed_small_order(Rdec)), "S_lt_L": S_ < EC.ED_L,
                                "pk_valid": EC.ed25519_valid_pk(sg["pk"])}
        else:
            pol = o["signatures"]["policy"]
            extra["fido_sig_equation_valid"] = F.sig_valid_ignoring_rules(pol["alg"], sg["pk"], sg["authenticator_data_hex"],
                                                                         sg["client_data_hex"], sg["sig"])
            cd = json.loads(bytes.fromhex(sg["client_data_hex"]))
            extra["clientData"] = cd
            extra["challenge_ok"] = cd.get("challenge") == F.b64url_nopad(dig)
            extra["rpIdHash_ok"] = sg["authenticator_data_hex"][:64] == hashlib.sha256(pol["rp_id"].encode()).hexdigest()
            ok2, why2 = F.verify(pol["alg"], sg["pk"], pol["rp_id"], dig, sg["authenticator_data_hex"],
                                 sg["client_data_hex"], sg["sig"], skip=frozenset({"rp-binding"}))
            extra["with_origin_rule_dropped"] = [ok2, why2]
        cls = "DERIVABLE" if (v, code) == ("REFUSE", it["expected_refusal"]) else "CONTRADICTED"
        if cls == "DERIVABLE" and it.get("module"):
            cls = "DERIVABLE*"  # module enablement for this section is not stated in RUNNERS §5.1 (W-04)
        row(suite, "negative_signaturesets#" + it["id"], v, code, cls,
            [L(RUN, "`three_hashes_and_signatureset`: golden"), L(SP1, "4. **`WIRE_SIGNATURE` pass"),
             L(SP1, "| `ed25519` (device / auth / grant recipient keys)")], why, extra)


def derive_ledger():
    d = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    suite = "ledger-scripts-and-opreturn.json"
    new = {it["id"] for it in d["script_policies_negative"]} - old_ids(suite, "script_policies_negative")
    for it in d["script_policies_negative"]:
        if it["id"] not in new:
            continue
        res = S.validate(it["policy"])
        res_wo = S.validate(it["policy"], skip=frozenset({"two-of-two-on-a"}))
        a, b = it["policy"]["keys"]["a"], it["policy"]["keys"]["b"]
        verdict = ("REFUSE", res[0]) if res else ("PASS", "")
        row(suite, "script_policies_negative#" + it["id"], *verdict,
            "DERIVABLE" if verdict == ("REFUSE", it["expected_refusal"]) and res_wo is None else "CHECK",
            [L(RUN, "`script_policies_negative[]`"), L(SP2, "**forbidding `a` from being a `2-of-2` `BranchKeySpec`**"),
             L(SP2, "**Strict canonical input order & distinct x-coordinates:**"),
             L(SP1, "6. **`CHAIN_SCRIPT_UNSUPPORTED` pass")],
            "validate=%s; without the 2-of-2-on-a rule=%s (isolated if None); JCS(a)<JCS(b)=%s"
            % (res, res_wo, W.jcs(a) < W.jcs(b)), {"isolated": res_wo is None})


def main():
    derive_constraints()
    derive_wire()
    derive_ledger()
    # ------------------------------------------------------------------ diagnostic comparison (after derivation)
    canon = {}
    for line in open("audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson", encoding="utf-8"):
        r = json.loads(line)
        canon[(r["suite"], r["id"])] = r
    mism = 0
    for r in ROWS:
        c = canon.get((r["suite"], r["id"]))
        r["canonical"] = [c["verdict"], c["refusal_code"]] if c else None
        r["match_canonical"] = bool(c) and [c["verdict"], c["refusal_code"]] == [r["derived_verdict"], r["derived_refusal_code"]]
        mism += 0 if r["match_canonical"] else 1
    json.dump(ROWS, open(os.path.join(HERE, "derive_new_direct_rows.json"), "w"), indent=1, sort_keys=True)
    from collections import Counter
    for r in ROWS:
        print("%-4s %-11s %-100s %s/%s  %s" % ("ok" if r["match_canonical"] else "DIFF", r["class"], r["suite"][:12] + ":" + r["id"],
                                             r["derived_verdict"], r["derived_refusal_code"] or "-", r["why"][:260]))
    by_suite = Counter(r["suite"] for r in ROWS)
    print("rows derived:", len(ROWS), dict(by_suite))
    print("classes:", dict(Counter(r["class"] for r in ROWS)))
    print("mismatches vs canonical NDJSON:", mism)
    return 0 if len(ROWS) == 75 else 2


if __name__ == "__main__":
    sys.exit(main())
