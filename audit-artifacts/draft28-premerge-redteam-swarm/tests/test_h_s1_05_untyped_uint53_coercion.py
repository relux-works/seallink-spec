"""H-S1-05 -- Badge I -- tier-3 -- int->uint64_str coercion for an argument whose type is unknown.

Statement. SPEC-01 §6.2 restricts the integer/uint64_str coercion of `eq`, `in`,
`not_in` and `range` to a "schema-typed non-negative `uint53` integer" and says "An
absent type is unknown" (RUNNERS §2.2: "Resolve absent types as unknown"). The
registry match rules (registry/constraints.json) coerce ANY JSON integer in
[0, 2^53-1], regardless of declared type. The reference follows the registry: the
invocation path calls `match_predicate(pred, arguments[k])` without an `arg_type`
(tools/seallink_verifier.py:20743), so for a local unregistered action whose profile
declares no type for `page` (no `arg_types` entry, no `args_schema`), a grant
`where {"page": {"eq": "10"}}` matches invocation argument `page: 10` and the
invocation is ADMITted. Under the SPEC-01 prose the integer is not schema-typed, no
disjunct of the `eq` row holds, and the invocation must refuse
INVOKE_CONSTRAINT_FAILED. The rulebook contradicts itself and the reference picks the
reading the prose forbids (Badge I). Tier-3: no authority widening (the coerced value
is numerically equal), and the standalone `predicate_matches` vectors (no arg_type,
e.g. `eq-uint53-str-int-ok`) already pin coercion of type-less integers.

Rulebook: spec/SPEC-01-wire-and-crypto.md:177, :182, :185; vectors/RUNNERS.md:101;
registry/constraints.json:12, :52; vectors/constraints-and-schemas.json:4114.
Code: tools/seallink_ref.py:3382-3388 (`argument_type_matches` returns True for an
unknown type), tools/seallink_ref.py:3391-3401 (`match_predicate` coerces any
uint53 int), tools/seallink_verifier.py:20743 (invocation evaluates `where` without
arg_type).
Inputs are rebuilt from `d27-sbug001-string-eq-prefix-narrowing-admit` and re-signed
with the deterministic builder keys `matrix:alice-grant`, `matrix:del-key`,
`matrix:agent-req` via public seallink_ref helpers.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl

SPEC01 = "spec/SPEC-01-wire-and-crypto.md"
h.assert_text(SPEC01, 177, "OR `v` is a schema-typed non-negative `uint53` integer and `op` is a canonical `uint64_str` with `v == int(op)`")
h.assert_text(SPEC01, 182, "or schema-typed `uint53` integer with `min <= int(v) <= max`")
h.assert_text(SPEC01, 185, "An absent type is unknown.")
h.assert_text("vectors/RUNNERS.md", 101, "Resolve absent types as unknown.")
h.assert_text("registry/constraints.json", 12, "(isinstance(arg, int) and not isinstance(arg, bool) and 0 <= arg <= 9007199254740991 and is_canonical_uint64_str(operand) and arg == int(operand))")

BASE = "d27-sbug001-string-eq-prefix-narrowing-admit"
ACTION = "org.example/paged-read"


def kp(label):
    sk = sl.deterministic_privkey(f"matrix:{label}")
    return sk, sl.xonly_pubkey(sk)


ALICE_SK, ALICE_X = kp("alice-grant")
DEL_SK, DEL_X = kp("del-key")
AGENT_SK, AGENT_X = kp("agent-req")


def iss_digest(env):
    gp = env["payload"]
    return sl.signing_digest({"genesis": gp["genesis"], "grant_content_addr": sl.content_addr(env),
                              "grant_id": sl.object_id(gp), "type": "seallink-issuance/1"}).hex()


def build(page_pred, inv_page, typed):
    case = h.find_case(BASE)
    inp = case["inputs"]
    g0, g1 = inp["bundle"]["grants"]
    assert g0["signatures"]["policy"]["pks"] == [ALICE_X]
    assert g1["signatures"]["policy"]["pks"] == [DEL_X]
    assert inp["invocation"]["signatures"]["policy"]["pks"] == [AGENT_X]
    rg = copy.deepcopy(g0["payload"])
    rg["capabilities"][0]["where"]["page"] = page_pred
    rg["delegate"]["groups"][0]["template"]["capabilities"][0]["where"]["page"] = page_pred
    rg_env = sl.sign_envelope(rg, [ALICE_SK])
    cg = copy.deepcopy(g1["payload"])
    cg["parent"]["grant_id"] = sl.object_id(rg)
    cg["capabilities"][0]["where"] = {"folder": {"eq": "Invoices"}, "page": page_pred}
    cg_env = sl.sign_envelope(cg, [DEL_SK])
    pp = inp["invocation"]["payload"]["proof_path"]
    for env, ent in ((rg_env, pp[0]), (cg_env, pp[1])):
        tx = inp["chain"]["txs"][ent["issuance_txid"]]
        tx.pop("opreturn_hex", None)
        tx["outputs"]["0"] = {"script_pubkey_hex": sl.encode_opreturn(0x01, iss_digest(env)).hex(), "value_sat": 0}
    inv = copy.deepcopy(inp["invocation"]["payload"])
    inv["arguments"] = {"folder": "Invoices", "page": inv_page}
    inv["proof_path"] = [{"grant_id": sl.object_id(rg), "issuance_txid": pp[0]["issuance_txid"]},
                         {"grant_id": sl.object_id(cg), "issuance_txid": pp[1]["issuance_txid"]}]
    inp["invocation"] = sl.sign_envelope(inv, [AGENT_SK])
    inp["bundle"]["grants"] = [rg_env, cg_env]
    prof = inp["executor_cfg"]["action_profiles"][ACTION]
    if not typed:
        prof["arg_types"].pop("page")   # declared type of `page` is now absent -> unknown
        prof.pop("args_schema")         # no schema types `page` either
    return case


def schema_valid_security_case(case):
    """Strict Draft 2020-12 check of a case against runner-contract SecurityCase (schemas/ + conformance/schemas/)."""
    import json
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for d in ("schemas", "conformance/schemas"):
        for p in sorted((h.ROOT / d).glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    rc_id = json.loads((h.ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))["$id"]
    val = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=Registry().with_resources(res))
    return next(val.iter_errors(case), None) is None


# DEMONSTRATION: unknown-type argument, JSON integer vs uint64_str operand.
untyped_case = build({"eq": "10"}, 10, typed=False)
assert "page" not in untyped_case["inputs"]["executor_cfg"]["action_profiles"][ACTION]["arg_types"]
assert schema_valid_security_case(untyped_case), "mutated case must stay a schema-valid SecurityCase"
got = h.run_case(untyped_case)
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"untyped page=10 vs where eq('10') -> {got}; SPEC-01:177 requires a schema-typed uint53 for coercion -> INVOKE_CONSTRAINT_FAILED")
got_r = h.run_case(build({"range": ["5", "20"]}, 10, typed=False))
h.check(got_r == ("ADMIT", None), "DEMONSTRATION", f"untyped page=10 vs where range(5,20) -> {got_r} (SPEC-01:182 also requires schema-typed uint53)")
h.check(sl.match_predicate({"eq": "10"}, 10) is True and sl.argument_type_matches(10, None) is True, "DEMONSTRATION",
        "public match_predicate coerces an int whose arg_type is None (registry/constraints.json:12 reading)")

# CONTROL: with `page` declared uint53 both readings admit 10 and refuse 11; the published base admits.
h.check(h.run_case(build({"eq": "10"}, 10, typed=True)) == ("ADMIT", None), "CONTROL", "typed uint53 page=10 vs eq('10') -> ADMIT")
h.check(h.run_case(build({"eq": "10"}, 11, typed=True)) == ("REFUSE", "INVOKE_CONSTRAINT_FAILED"), "CONTROL", "typed uint53 page=11 vs eq('10') -> INVOKE_CONSTRAINT_FAILED")
h.check(h.run_case(h.find_case(BASE)) == ("ADMIT", None), "CONTROL", f"{BASE} unmodified -> ADMIT")
h.done("H-S1-05")
