#!/usr/bin/env python3
"""WIRE-01: unhandled TypeError (no refusal code) on a schema-valid grant / card.

`Capability.where` is a user-keyed map `arg_name -> ConstraintPredicate` (SPEC-01 §6.1,
schemas/common.schema.json#/$defs/Capability/properties/where: no propertyNames limit).
The Step 9a detector `_uses_webauthn_fido2` and the Step 9b.3 walker
`_collect_curve_key_errors` (tools/seallink_verifier.py) classify dicts by MEMBER NAME and do
not treat `where` (nor `seallink-card/1` `avatars`) as a user-keyed map. When an argument is
literally named `alg` / `auth_alg` (Step 9a) or `auth_alg`+`auth_pubkey` / `key_alg`+`key_hex`
(Step 9b.3) the predicate object (a dict) is used in a frozenset membership test / dict lookup:

    obj.get("alg") in sl.FIDO2_ALGS            -> TypeError: unhashable type: 'dict'
    _CURVE_VALIDATORS.get(obj["auth_alg"])     -> TypeError: unhashable type: 'dict'

`verify_wire_bytes` (and every entry point built on `_verify_object_wire`, e.g.
`verify_invocation` Step 3) raises instead of returning ADMIT or a registered refusal code.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_01_where_argname_typeerror_crash.py
Exit status 0 iff the defect reproduces.
"""
import copy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402  (imported as a module only; nothing is rebuilt)

CORE = None  # enabled_modules omitted -> fail-closed default {"core"} (CONFORMANCE.md §1.1)
FIDO = ["core", "webauthn-fido2"]


def wire(obj, mods=CORE):
    """Runner `wire_raw` (vectors/RUNNERS.md): Tier1Verifier.verify_wire_bytes on canonical JCS bytes."""
    v = sv.Tier1Verifier(enabled_modules=mods)
    try:
        ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:  # the defect: an exception escapes the wire pipeline
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def invoke(fx, mods=CORE):
    """Runner `invocation`: Tier1Verifier.verify_invocation exactly as build_refusal_matrix.execute_matrix_case."""
    v = sv.Tier1Verifier(enabled_modules=mods)
    try:
        res = v.verify_invocation(
            fx["invocation"],
            fx["bundle"],
            sv.ChainView(fx["chain"]),
            sv.FencedJournal.from_dict(fx["journal"]),
            fx["executor_cfg"],
            actual_message_meta=fx.get("actual_message_meta"),
        )
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return res.verdict if res.refusal_code is None else res.refusal_code


def fixture_with_extra_capability(where):
    """Valid base fixture whose root grant gets ONE extra capability; re-signed by the real
    issuer key (alice link.grant) and re-anchored on the ChainView (brm._reanchor_grant)."""
    fx = brm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"].append({"action": "com.example/sign", "target": "key:1", "where": where})
    brm._reanchor_grant(fx, gp)
    return fx


def stale_sig_fixture(where):
    """Unauthenticated presenter: tampers with the bundled grant, does NOT own any key."""
    fx = brm._base_invocation_fixture()
    g = copy.deepcopy(fx["bundle"]["grants"][0])
    g["payload"]["capabilities"].append({"action": "com.example/sign", "target": "key:1", "where": where})
    fx["bundle"]["grants"] = [g]
    return fx


def main() -> int:
    rows = []

    def check(label, observed, expected_spec, reproduces):
        rows.append(reproduces)
        print(f"[{'VULN' if reproduces else ' ok '}] {label}\n        observed: {observed}\n        spec    : {expected_spec}")

    pred = {"eq": "ed25519"}

    # ---- A. real entry point verify_invocation (default core-only verifier) ----------------
    base = invoke(brm._base_invocation_fixture())
    ctl = invoke(fixture_with_extra_capability({"algo": pred}))
    print(f"POSITIVE CONTROL  unmodified fixture                           -> {base}")
    print(f"POSITIVE CONTROL  extra capability where={{'algo': {pred}}}     -> {ctl}")
    controls_ok = base == "ADMIT" and ctl == "ADMIT"

    atk = invoke(fixture_with_extra_capability({"alg": pred}))
    check("issuer-signed, chain-anchored grant, where={'alg': {'eq': 'ed25519'}} (core-only)",
          atk, "ADMIT (schema-valid; `where` keys are free arg names, SPEC-01 §6.1)", atk.startswith("EXCEPTION TypeError"))

    atk_fido = invoke(fixture_with_extra_capability({"alg": pred}), FIDO)
    print(f"CROSS-CHECK       same grant, enabled_modules={FIDO}  -> {atk_fido}  (proves the object itself is admissible)")
    controls_ok = controls_ok and atk_fido == "ADMIT"

    atk2 = invoke(fixture_with_extra_capability({"auth_alg": {"eq": "x"}, "auth_pubkey": {"eq": "y"}}), FIDO)
    check("where={'auth_alg':…, 'auth_pubkey':…} with webauthn-fido2 ENABLED (Step 9b.3 walker)",
          atk2, "ADMIT", atk2.startswith("EXCEPTION TypeError"))

    atk3 = invoke(fixture_with_extra_capability({"key_alg": {"eq": "x"}, "key_hex": {"eq": "y"}}))
    check("where={'key_alg':…, 'key_hex':…} (Step 9b.3 walker, any module set)",
          atk3, "ADMIT", atk3.startswith("EXCEPTION TypeError"))

    # unauthenticated presenter: negative control must be a clean WIRE_SIGNATURE
    neg = invoke(stale_sig_fixture({"algo": pred}))
    print(f"NEGATIVE CONTROL  tampered grant (stale signature), where key 'algo' -> {neg}")
    controls_ok = controls_ok and neg == "WIRE_SIGNATURE"
    atk4 = invoke(stale_sig_fixture({"alg": pred}))
    check("UNAUTHENTICATED presenter: tampered grant (stale signature), where key 'alg'",
          atk4, "WIRE_SIGNATURE (deterministic refusal, CONFORMANCE.md §2.1)", atk4.startswith("EXCEPTION TypeError"))

    # ---- B. runner wire_raw on the bare grant and on seallink-card/1 avatars ----------------
    g_ctl = fixture_with_extra_capability({"algo": pred})["bundle"]["grants"][0]
    g_atk = fixture_with_extra_capability({"alg": pred})["bundle"]["grants"][0]
    w_ctl, w_atk = wire(g_ctl), wire(g_atk)
    print(f"POSITIVE CONTROL  wire_raw grant where key 'algo'               -> {w_ctl}")
    controls_ok = controls_ok and w_ctl == "ADMIT"
    check("wire_raw grant where key 'alg'", w_atk, "ADMIT", w_atk.startswith("EXCEPTION TypeError"))

    av = {"sha256": "ab" * 32, "mime": "image/png", "bytes": 1024, "locators": ["https://example.org/a.png"]}
    card = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}
    c_ctl = wire(dict(card, avatars={"algo": av}))
    c_atk = wire(dict(card, avatars={"alg": av}))
    print(f"POSITIVE CONTROL  wire_raw card avatars={{'algo': AvatarRef}}      -> {c_ctl}")
    controls_ok = controls_ok and c_ctl == "ADMIT"
    check("wire_raw card avatars={'alg': AvatarRef} (propertyNames ^[a-z0-9][a-z0-9._-]{0,31}$ allows 'alg')",
          c_atk, "ADMIT", c_atk.startswith("EXCEPTION TypeError"))

    print()
    if not controls_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if all(rows):
        print("RESULT: VULNERABLE - schema-valid objects make the wire pipeline raise TypeError instead of ADMIT / a refusal code")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
