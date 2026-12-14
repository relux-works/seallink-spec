"""H-S6-04 - Badge II - tier-3.

The conformance role table does not match the suites it requires. CONFORMANCE.md:11 says a role
"MUST pass every ... conformance vector listed for that role". CONFORMANCE.md:15 gives the Core Wire
Library only `SPEC-00`, `SPEC-01`, six registries and "all 15 `schemas/*.schema.json`", yet requires
it to pass `vectors/constraints-and-schemas.json` and `vectors/wire-jcs-and-hashes.json`. CONFORMANCE.md:26
says every untagged case is `module = "core"` and "MUST pass with `enabled_modules = {"core"}`". Those
two suites contain untagged (core) rows whose expected outcome comes from outside the Core Wire scope:
(a) `negative_guardian_consistency_fixtures`: SPEC-04 SL-ORIG-015/016 guardian-policy invariants;
(b) `negative_chainview_schema_fixtures`: validated against `conformance/schemas/chainview.schema.json`,
which is not in the Core Wire schema list;
(c) `artifact_and_log_primitives.auxpow_parent_is_auxpow_reject`: a `CAuxPow::check` primitive that
refuses `TICKET_PROOF_INVALID`. CONFORMANCE.md:33 assigns both to the OPTIONAL `artifact-notarization`
module, which CONFORMANCE.md:23 says a base implementation "is NOT required to implement".
A clean-room Core Wire library built only from its listed specs and schemas can read the role two
ways: (A) implement these rows (vector list wins), or (B) leave them out of scope. Under (B) its rows
come out ok:false, or are missing, because the closed NDJSON verdict enum has no SKIP/not-applicable
value (RUNNERS.md:392-394). The vectors pin the expected outcome of each row, and full Tier-1 / gate
implementations are unaffected. Only the role-scoped conformance claim and its NDJSON are
ambiguous, hence tier-3.

Rulebook: CONFORMANCE.md:11, :15, :23, :26, :33; vectors/RUNNERS.md:332-333, :392-394; spec/SPEC-04-origin-and-guardianship.md:90.
Code (reference outcomes used below): tools/seallink_ref.py:3903 (`check_guardian_policy_consistency`),
:5473 (`verify_namecoin_auxpow`); tools/speclint.py:1374-1379, :1557-1566, :1088-1093 (emits these rows as core rows).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import seallink_ref as sl
import seallink_verifier as sv

h.assert_text("CONFORMANCE.md", 11, "MUST pass every required specification section, registry invariant, JSON Schema, and conformance vector listed for that role")
h.assert_text("CONFORMANCE.md", 15, "| **Core Wire Library** | `SPEC-00`, `SPEC-01` |")
h.assert_text("CONFORMANCE.md", 15, "all 15 `schemas/*.schema.json` | `vectors/wire-jcs-and-hashes.json`, `vectors/constraints-and-schemas.json` |")
h.assert_text("CONFORMANCE.md", 23, "is NOT required to implement an optional module it does not advertise")
h.assert_text("CONFORMANCE.md", 26, "Every `module = \"core\"` vector MUST pass with `enabled_modules = {\"core\"}`")
h.assert_text("CONFORMANCE.md", 33, "exact Namecoin `nc28.0` `CAuxPow::check` (`!parentBlock.IsAuxpow()`)")
h.assert_text("CONFORMANCE.md", 33, "| `TICKET_PROOF_INVALID`, `ARTIFACT_POLICY_DENIED` |")
h.assert_text("vectors/RUNNERS.md", 392, "`verdict` (`string`, closed enum)")
h.assert_text("spec/SPEC-04-origin-and-guardianship.md", 90, "Guardianship Consistency Invariants (`SL-ORIG-016`")

cs = h.load_json("vectors/constraints-and-schemas.json")
wj = h.load_json("vectors/wire-jcs-and-hashes.json")

# (a) SPEC-04 guardian invariants inside a Core Wire suite, untagged => core.
guard = cs["negative_guardian_consistency_fixtures"]
guard_core = all("module" not in g for g in guard)
guard_rules = sorted({g["rule"] for g in guard})
guard_ref = [sl.check_guardian_policy_consistency(g["guardian_policy"], prev_roster=g.get("prev_roster")) for g in guard]
guard_match = all((not ok) and code == g["expected_refusal"] for (ok, code), g in zip(guard_ref, guard))
# (b) ChainView-schema fixtures (conformance/schemas/, not in the Core Wire schema list), untagged => core.
cvf = cs["negative_chainview_schema_fixtures"]
cv_core = all("module" not in c for c in cvf) and all(c["schema"].startswith("conformance/schemas/chainview.schema.json") for c in cvf)
# (c) Artifact-notarization CAuxPow primitive inside a Core Wire suite, untagged => core.
ax = wj["artifact_and_log_primitives"]["auxpow_parent_is_auxpow_reject"]
ax_core = "module" not in ax and "module" not in wj["artifact_and_log_primitives"]
ax_rules = wj["artifact_and_log_primitives"]["rules"]
ax_ref_refuses = not sl.verify_namecoin_auxpow(ax["header_hex"], ax["auxpow"], network=ax["network"], height=int(ax["height"]))

h.check(
    guard_core and guard_match and guard_rules == ["SL-ORIG-015", "SL-ORIG-016"]
    and cv_core and len(cvf) == 17
    and ax_core and "SL-ARTF-002" in ax_rules and ax_ref_refuses,
    "DEMONSTRATION",
    f"Core Wire suites carry {len(guard)} untagged SPEC-04 {guard_rules} rows (reference refusals come from the guardian-policy "
    f"checker), {len(cvf)} untagged rows validated against conformance/schemas/chainview.schema.json, and the untagged "
    f"artifact-notarization CAuxPow row (rules {ax_rules}, REFUSE/TICKET_PROOF_INVALID) - all outside the Core Wire "
    "spec/schema columns and with no SKIP verdict for a role that does not implement them",
)

# CONTROL 1: an in-scope Core Wire row (closed schemas/*.schema.json, Step 8) is decided by a core-only verifier.
nsf = cs["negative_schema_fixtures"][0]
v = sv.Tier1Verifier(require_jsonschema=True)
ok_w, code_w = v.verify_wire_bytes(sl.jcs_encode(nsf["object"]))
h.check(nsf["schema"].startswith("schemas/") and "module" not in nsf and not ok_w and code_w == nsf["expected_refusal"] == "WIRE_MEMBER",
        "CONTROL", f"in-scope row negative_schema_fixtures#{nsf['id']} -> core-only Tier1Verifier REFUSE/{code_w}")
# CONTROL 2: where the corpus does tag optional-module rows, the CONFORMANCE.md:26 selection rule resolves scope.
fido = wj["fido2_wire_checks"]
h.check(len(fido) == 77 and all(f.get("module") == "webauthn-fido2" for f in fido), "CONTROL",
        "all 77 fido2_wire_checks rows carry module=webauthn-fido2, so a core-only runner can deselect them")

h.done("H-S6-04")
