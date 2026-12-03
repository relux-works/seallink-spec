#!/usr/bin/env python3
"""Measure ordinary 32-of-32 lifecycle envelopes with real deterministic test signatures."""
from copy import deepcopy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as wire
import seallink_verifier as verifier

TYPES = ("seallink-end/1", "seallink-log-revocation/1",
         "seallink-log-reinstatement/1", "seallink-log-checkpoint/1")


def envelopes(value):
    if isinstance(value, dict):
        if ("signatures" in value or "guardian_approvals" in value) and isinstance(value.get("payload"), dict):
            yield value
        for child in value.values():
            yield from envelopes(child)
    elif isinstance(value, list):
        for child in value:
            yield from envelopes(child)


def main():
    cases = json.loads((ROOT / "vectors/security-conformance.json").read_bytes())["cases"]
    templates = {}
    registry = verifier.registered_types()
    check = verifier.Tier1Verifier()
    for envelope in envelopes(cases):
        kind = envelope["payload"].get("type")
        if kind in TYPES and kind not in templates:
            if verifier.validate_against_schema(registry[kind]["schema"], envelope) is None:
                templates[kind] = envelope["payload"]
        if len(templates) == len(TYPES):
            break
    keys = [wire.deterministic_privkey(f"draft19-public-capacity-test-{i}") for i in range(32)]
    print("Lower bound from hex text alone = 32 * (64 + 64 + 128) = 8192 bytes.")
    for threshold in (1, 32):
        signers = keys[:threshold]
        policy = {"m": threshold, "pks": sorted(wire.xonly_pubkey(sk) for sk in signers)}
        for kind in TYPES:
            payload = deepcopy(templates[kind])
            payload["issuer"]["role_policy"] = policy
            env = wire.sign_envelope(payload, signers, m=threshold)
            assert verifier.validate_against_schema(registry[kind]["schema"], env) is None
            assert wire.verify_envelope_signatures(env, expected_policy=policy)[0]
            raw = wire.jcs_encode(env)
            ok, result = check.verify_wire_bytes(raw)
            expected_ok = threshold == 1 or kind == "seallink-log-checkpoint/1"
            assert ok == expected_ok and (ok or result == "WIRE_SIZE")
            print(f"{threshold:2}-of-{threshold:<2} {kind:30} {len(raw):5} B / "
                  f"{registry[kind]['max_bytes']:5} B  schema=pass signatures=pass "
                  f"wire={'pass' if ok else result}")

    kind = "seallink-grant/1"
    ward = next(env for env in envelopes(cases)
                if "guardian_approvals" in env and env["payload"]["type"] == kind
                and check.verify_wire_bytes(wire.jcs_encode(env))[0])
    payload = ward["payload"]
    approvals = []
    for slot in range(1, 9):
        signers = [wire.deterministic_privkey(f"draft19-ward-{slot}-{i}") for i in range(32)]
        approvals.append({"slot": slot, "revision": payload["guardian_context"]["revision"],
                          "guardian_name": f"id/guardian-{slot}", "signers": signers, "m": 32})
    env = wire.sign_guardian_envelope(payload, approvals)
    assert wire.verify_envelope_signatures(env)[0]
    raw = wire.jcs_encode(env)
    assert check.verify_wire_bytes(raw)[0]
    print(f"Ward grant with 8 distinct 32-of-32 signer groups: {len(raw)} / "
          f"{registry[kind]['max_bytes']} bytes, 256 slot-bound signatures and wire pass.")


if __name__ == "__main__":
    main()
