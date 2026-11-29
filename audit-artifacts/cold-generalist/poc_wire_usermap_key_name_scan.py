#!/usr/bin/env python3
"""PoC: Step 9a / Step 9b.3 scans are member-NAME heuristics, not schema-path-driven -> crash / false refusals.

Prose:
  spec/SPEC-01-wire-and-crypto.md:161  `where` = map of `arg_name -> ConstraintPredicate` (arbitrary argument names;
      schemas/common.schema.json $defs/Capability.where has NO propertyNames restriction).
  spec/SPEC-01-wire-and-crypto.md:226-227  WIRE_KEY pass is "schema-path-driven ... Validate EVERY typed key field at
      its schema-defined path".
  spec/SPEC-01-wire-and-crypto.md:193  "ensuring 100% identical refusal codes across Rust, Go, TypeScript, and Python".
  schemas/card.schema.json properties.avatars: user-chosen names matching ^[a-z0-9][a-z0-9._-]{0,31}$.

Reference (tools/seallink_verifier.py):
  :333-345  _is_opaque_user_map() skips only extensions / artifact_identity.params / Credential.claims(+commitments) /
            Invocation.arguments / Origin identity_commitments  -> `Capability.where` and `card.avatars` are NOT skipped.
  :354      `obj.get("alg") in sl.FIDO2_ALGS` (frozenset) -> TypeError: unhashable type when the user-keyed map has
            a member literally named "alg" / "auth_alg" (value is an object).
  :434-446  any object having members "m" and "pks" is treated as a ThresholdPolicy -> WIRE_KEY.
  :358      any member named authenticator_data_hex / client_data_hex -> ACTION_UNSUPPORTED (core-only).

Every input below is schema-valid; a schema-path-driven implementation admits all of them at wire level.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def run(v: sv.Tier1Verifier, obj: dict, expected_type: str) -> str:
    try:
        ok, res = v._verify_object_wire(obj, expected_type=expected_type)
        return "ADMIT" if ok else f"REFUSE {res}"
    except Exception as exc:  # noqa: BLE001 - the uncaught exception IS the finding
        return f"UNCAUGHT {type(exc).__name__}: {exc}"


def main() -> int:
    fx = copy.deepcopy(rm._base_invocation_fixture())
    core = sv.Tier1Verifier()  # default enabled_modules = {"core"}
    gp0 = fx["bundle"]["grants"][0]["payload"]
    issuer_sk = fx["_keys"]["alice_gr"]["sk"]

    def grant(where: dict) -> dict:
        gp = copy.deepcopy(gp0)
        gp["capabilities"] = [{"action": "com.example/sign", "target": "res:1", "where": where}]
        env = sl.sign_envelope(gp, [issuer_sk])
        assert sv.validate_against_schema("schemas/grant.schema.json", env) is None, "input must be schema-valid"
        return env

    h = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731
    av = {"bytes": 4096, "locators": ["https://cdn.example.org/a.webp"], "mime": "image/webp", "sha256": h("av")}

    def card(avatar_names: list[str]) -> dict:
        c = {"avatars": {n: av for n in avatar_names}, "contact": "a@example.org", "display": "Alice", "kind": "person",
             "name": "id/alice", "network": "main", "relays": [], "replaces": 0, "role": "engineer", "seq": 1,
             "transports": [], "type": "seallink-card/1"}
        assert sv.validate_against_schema("schemas/card.schema.json", c) is None, "input must be schema-valid"
        return c

    rows: list[tuple[str, str, str]] = []
    rows.append(("control: grant where {x: eq}", "ADMIT", run(core, grant({"x": {"eq": "a"}}), "seallink-grant/1")))
    rows.append(("grant where key 'alg'", "ADMIT", run(core, grant({"alg": {"eq": "es256"}}), "seallink-grant/1")))
    rows.append(("grant where key 'auth_alg'", "ADMIT", run(core, grant({"auth_alg": {"eq": "x"}}), "seallink-grant/1")))
    rows.append(("grant where keys 'key_alg'+'key_hex'", "ADMIT",
                 run(core, grant({"key_alg": {"eq": "x"}, "key_hex": {"eq": "y"}}), "seallink-grant/1")))
    rows.append(("grant where keys 'm'+'pks'", "ADMIT",
                 run(core, grant({"m": {"range": ["1", "3"]}, "pks": {"eq": "k"}}), "seallink-grant/1")))
    rows.append(("grant where key 'client_data_hex'", "ADMIT",
                 run(core, grant({"client_data_hex": {"eq": "00"}}), "seallink-grant/1")))
    rows.append(("control: card avatars {small}", "ADMIT", run(core, card(["small"]), "seallink-card/1")))
    rows.append(("card avatars {alg}", "ADMIT", run(core, card(["alg"]), "seallink-card/1")))
    rows.append(("card avatars {m, pks}", "ADMIT", run(core, card(["m", "pks"]), "seallink-card/1")))
    rows.append(("card avatars {authenticator_data_hex}", "ADMIT",
                 run(core, card(["authenticator_data_hex"]), "seallink-card/1")))

    # Inconsistency inside the reference: the same member names inside Invocation.arguments are skipped.
    inv_p = copy.deepcopy(fx["invocation"]["payload"])
    inv_p.update({"action": "com.example/sign", "target": "res:1",
                  "arguments": {"alg": "fido2-es256", "client_data_hex": "00", "presence": "uv"}})
    inv_env = sl.sign_envelope(inv_p, [fx["_keys"]["agent_req"]["sk"]])
    inv_res = run(core, inv_env, "seallink-invocation/1")

    print("prose : spec/SPEC-01-wire-and-crypto.md:161 (where = arbitrary arg_name map), :226-227 (schema-path-driven), :193")
    print("code  : tools/seallink_verifier.py:333-345 (opaque-map skip list), :354, :358, :434-446")
    print(f"{'input (schema-valid)':46s} {'prose/schema':12s} reference(core-only)")
    for label, want, got in rows:
        print(f"{label:46s} {want:12s} {got}")
    print(f"{'invocation arguments {alg:fido2-es256,...}':46s} {'(9a literal: ACTION_UNSUPPORTED)':12s} {inv_res}")

    got = {label: res for label, _, res in rows}
    crash = got["grant where key 'alg'"].startswith("UNCAUGHT TypeError") and got["card avatars {alg}"].startswith("UNCAUGHT TypeError")
    false_key = got["grant where keys 'm'+'pks'"] == "REFUSE WIRE_KEY" and got["card avatars {m, pks}"] == "REFUSE WIRE_KEY"
    false_mod = got["grant where key 'client_data_hex'"] == "REFUSE ACTION_UNSUPPORTED"
    controls = got["control: grant where {x: eq}"] == "ADMIT" and got["control: card avatars {small}"] == "ADMIT"
    print()
    print(f"uncaught exception on schema-valid input : {crash}")
    print(f"false WIRE_KEY on user-keyed map         : {false_key}")
    print(f"false ACTION_UNSUPPORTED on user-keyed map: {false_mod}")
    confirmed = controls and crash and false_key and false_mod
    print("RESULT: CONFIRMED" if confirmed else "RESULT: NOT REPRODUCED")
    return 0 if confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
