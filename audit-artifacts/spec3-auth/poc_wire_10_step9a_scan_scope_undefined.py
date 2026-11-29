#!/usr/bin/env python3
"""WIRE-10: Step 9a (`webauthn-fido2` gate) scan scope - spec text and reference verifier disagree.

SPEC-01 §4.1 (spec/SPEC-01-wire-and-crypto.md:72): whenever `enabled_modules` does NOT include
"webauthn-fido2", "ANY object containing `alg ∈ {fido2-es256, fido2-eddsa}`, `auth_alg ∈ {…}`,
`presence ∈ {up, uv}`, `min_presence ∈ {up, uv}`, `authenticator_data_hex`, or `client_data_hex`
MUST refuse at Step 9a with ACTION_UNSUPPORTED". §7 Step 9a (line 215): "Inspect the
schema-validated object for any FIDO2 construct (…). If any is present … refuse immediately".
Neither sentence carves out user-keyed maps. The ONLY opaque-map carve-out in §7 is in Step 9b.3
(WIRE_KEY pass), and it lists five maps: Credential.claims, Credential.claim_commitments,
Origin.claims.identity_commitments, ArtifactIdentity.params, Invocation.arguments.

`_uses_webauthn_fido2` (tools/seallink_verifier.py:348-365) silently applies `_is_opaque_user_map`
to Step 9a as well, and that helper additionally skips ANY member named `extensions` at any depth
(not in the spec list). Result for a core-only verifier (the mandatory default):

    credential  claims    = {"alg": "fido2-es256"}   reference: ADMIT   spec text: ACTION_UNSUPPORTED
    invocation  arguments = {"presence": "uv"}       reference: ADMIT   spec text: ACTION_UNSUPPORTED

Two independent implementations built "solely from spec/, schemas/, registry/" (CONFORMANCE.md §4
dual-impl bar) therefore return different verdicts for the same bytes.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_10_step9a_scan_scope_undefined.py
Exit status 0 iff the divergence reproduces.
"""
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CORE = sv.Tier1Verifier()                                   # enabled_modules = {"core"}
FIDO = sv.Tier1Verifier(enabled_modules=["core", "webauthn-fido2"])
FIDO_NAMES = {"alg": ("fido2-es256", "fido2-eddsa"), "auth_alg": ("fido2-es256", "fido2-eddsa"),
              "presence": ("up", "uv"), "min_presence": ("up", "uv")}


def wire(obj, v=CORE):
    try:
        ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def spec_text_step9a(node):
    """Literal SPEC-01 §4.1 / §7 Step 9a: 'any object containing …' - whole-tree, no carve-out."""
    if isinstance(node, dict):
        for k, vals in FIDO_NAMES.items():
            v = node.get(k)
            if isinstance(v, str) and v in vals:
                return True
        if "authenticator_data_hex" in node or "client_data_hex" in node:
            return True
        return any(spec_text_step9a(v) for v in node.values())
    if isinstance(node, list):
        return any(spec_text_step9a(v) for v in node)
    return False


def find_first(node, pred):
    if isinstance(node, dict):
        if pred(node):
            return node
        for v in node.values():
            r = find_first(v, pred)
            if r is not None:
                return r
    elif isinstance(node, list):
        for v in node:
            r = find_first(v, pred)
            if r is not None:
                return r
    return None


def main() -> int:
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    sk = sl.deterministic_privkey("poc-wire-10")

    def typed(t):
        return lambda n: isinstance(n.get("payload"), dict) and n["payload"].get("type") == t and "signatures" in n

    cred = find_first(sec, lambda n: typed("seallink-credential/1")(n) and wire(n, FIDO) == "ADMIT")
    inv = find_first(sec, lambda n: typed("seallink-invocation/1")(n) and wire(n, FIDO) == "ADMIT"
                     and n["payload"]["action"] not in sv.ACTION_PROFILES)
    real_fido = find_first(sec, lambda n: n.get("type") == "seallink-auth-entry/1" and n.get("alg") in ("fido2-es256", "fido2-eddsa")
                           and wire(n, FIDO) == "ADMIT")
    if cred is None or inv is None or real_fido is None:
        print("fixtures not found")
        return 2

    def cred_with(claims):
        p = copy.deepcopy(cred["payload"])
        p["claims"] = claims
        return sl.sign_envelope(p, [sk])

    def inv_with(args):
        p = copy.deepcopy(inv["payload"])
        p["arguments"] = args
        return sl.sign_envelope(p, [sk])

    c_base, i_base = wire(cred_with({"role": "member"})), wire(inv_with({"x": "y"}))
    r_neg = wire(real_fido)
    print(f"POSITIVE CONTROL  credential claims={{'role':'member'}} (core-only)          -> {c_base}")
    print(f"POSITIVE CONTROL  invocation {inv['payload']['action']} arguments={{'x':'y'}} (core-only) -> {i_base}")
    print(f"NEGATIVE CONTROL  real FIDO2 construct: auth-entry alg={real_fido['alg']} (core-only) -> {r_neg} (want ACTION_UNSUPPORTED)")
    print()

    cases = [
        ("credential claims={'alg':'fido2-es256'}", cred_with({"alg": "fido2-es256"})),
        ("credential claims={'presence':'up'}", cred_with({"presence": "up"})),
        ("invocation arguments={'presence':'uv'}", inv_with({"presence": "uv"})),
        ("invocation arguments={'client_data_hex':'aa'}", inv_with({"client_data_hex": "aa"})),
        ("invocation arguments={'nested':{'auth_alg':'fido2-eddsa'}}", inv_with({"nested": {"auth_alg": "fido2-eddsa"}})),
    ]
    hits = 0
    for label, obj in cases:
        ref = wire(obj)
        lit = "ACTION_UNSUPPORTED" if spec_text_step9a(obj) else "ADMIT"
        ok = ref == "ADMIT" and lit == "ACTION_UNSUPPORTED"
        hits += ok
        print(f"[{'DIVERGE' if ok else '  ok   '}] {label:58} reference: {ref:8} literal §4.1/§7-9a: {lit}")

    # The reference is not even self-consistent about "user-keyed": the invocation ARGUMENT named
    # `client_data_hex` is ignored, but the grant `where` key constraining that very argument is a "FIDO2 construct".
    grant = find_first(sec, lambda n: typed("seallink-grant/1")(n) and wire(n, FIDO) == "ADMIT")

    def grant_with(where):
        p = copy.deepcopy(grant["payload"])
        p["capabilities"] = [{"action": inv["payload"]["action"], "target": "t:1", "where": where}]
        return sl.sign_envelope(p, [sk])

    g_ctl = wire(grant_with({"client_data": {"eq": "aa"}}))
    g_atk = wire(grant_with({"client_data_hex": {"eq": "aa"}}))
    g_fido = wire(grant_with({"client_data_hex": {"eq": "aa"}}), FIDO)
    print()
    print(f"POSITIVE CONTROL  grant where={{'client_data': {{'eq':'aa'}}}} (core-only)        -> {g_ctl}")
    print(f"[{'DIVERGE' if g_atk == 'ACTION_UNSUPPORTED' else '  ok   '}] grant where={{'client_data_hex': {{'eq':'aa'}}}} (core-only)      -> {g_atk}"
          f"   (webauthn-fido2 enabled: {g_fido}; the matching invocation argument above was ADMITTED)")
    hits += g_atk == "ACTION_UNSUPPORTED" and g_fido == "ADMIT"
    cases.append(("grant where client_data_hex", None))

    controls_ok = c_base == "ADMIT" and i_base == "ADMIT" and r_neg == "ACTION_UNSUPPORTED" and g_ctl == "ADMIT"
    print()
    if not controls_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if hits == len(cases):
        print("RESULT: REPRODUCED - Step 9a scan scope is not defined by the spec; reference skips opaque maps, literal text does not")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
