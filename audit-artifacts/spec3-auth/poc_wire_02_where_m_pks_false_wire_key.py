#!/usr/bin/env python3
"""WIRE-02: schema-valid grant / card falsely refused `WIRE_KEY` (name-heuristic key walker).

SPEC-01 §7 Step 9b.3 mandates a *schema-path-driven* key validation ("Validate EVERY typed key
field at its schema-defined path"). `_collect_curve_key_errors` (tools/seallink_verifier.py) is
instead driven by member NAMES: any dict that has members `m` and `pks` and no `kind` is treated
as a ThresholdPolicy. `Capability.where` (arg_name -> ConstraintPredicate) and `seallink-card/1`
`avatars` (context-name -> AvatarRef) are user-keyed maps that the walker does not skip, so a
map whose user keys happen to be `m` and `pks` is "a ThresholdPolicy whose pks is not a list"
-> bad_key -> `WIRE_KEY`, although the document contains no invalid key at all.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_02_where_m_pks_false_wire_key.py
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
import build_refusal_matrix as brm  # noqa: E402  (module import only)


def wire(obj):
    v = sv.Tier1Verifier()
    try:
        ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def invoke(fx):
    v = sv.Tier1Verifier()
    try:
        res = v.verify_invocation(
            fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]),
            sv.FencedJournal.from_dict(fx["journal"]), fx["executor_cfg"],
            actual_message_meta=fx.get("actual_message_meta"),
        )
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return res.verdict if res.refusal_code is None else res.refusal_code


def fixture_with_extra_capability(where):
    """Base fixture + one extra custom capability, re-signed by the real issuer key and re-anchored."""
    fx = brm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"].append({"action": "com.example/multisig-create", "target": "wallet:1", "where": where})
    brm._reanchor_grant(fx, gp)
    return fx


def main() -> int:
    # A wallet-style capability: threshold must be 1..3, signer set label must be one of two values.
    p_m = {"range": ["1", "3"]}
    p_pks = {"in": ["set-a", "set-b"]}

    base = invoke(brm._base_invocation_fixture())
    ctl = invoke(fixture_with_extra_capability({"threshold": p_m, "signers": p_pks}))
    ctl_m = invoke(fixture_with_extra_capability({"m": p_m}))
    atk = invoke(fixture_with_extra_capability({"m": p_m, "pks": p_pks}))
    print(f"POSITIVE CONTROL  unmodified fixture                                  -> {base}")
    print(f"POSITIVE CONTROL  where={{'threshold':…, 'signers':…}} (same predicates) -> {ctl}")
    print(f"POSITIVE CONTROL  where={{'m':…}} only                                 -> {ctl_m}")
    print(f"ATTACK            where={{'m':…, 'pks':…}} (same predicates)            -> {atk}")
    print("                  spec: ADMIT - no typed key field in the document is invalid (SPEC-01 §7 Step 9b.3)")

    g_atk = fixture_with_extra_capability({"m": p_m, "pks": p_pks})["bundle"]["grants"][0]
    w_atk = wire(g_atk)
    print(f"ATTACK            wire_raw on that grant                              -> {w_atk}")

    av = {"sha256": "ab" * 32, "mime": "image/png", "bytes": 1024, "locators": ["https://example.org/a.png"]}
    card = {"contact": "x@example.org", "display": "X", "kind": "person", "name": "id/alice", "network": "main",
            "relays": [], "replaces": 0, "role": "x", "seq": 1, "transports": [], "type": "seallink-card/1"}
    c_ctl = wire(dict(card, avatars={"sm": av, "lg": av}))
    c_atk = wire(dict(card, avatars={"m": av, "pks": av}))
    print(f"POSITIVE CONTROL  card avatars={{'sm':…, 'lg':…}}                       -> {c_ctl}")
    print(f"ATTACK            card avatars={{'m':…, 'pks':…}}                       -> {c_atk}  (spec: ADMIT)")

    # NEGATIVE CONTROL: a real invalid key in the same grant is (correctly) WIRE_KEY - the code path is the same one.
    fx_bad = brm._base_invocation_fixture()
    gp_bad = copy.deepcopy(fx_bad["bundle"]["grants"][0]["payload"])
    gp_bad["executor"]["key"] = "00" * 32  # x = 0 is not on secp256k1
    neg = wire(sl.sign_envelope(gp_bad, [fx_bad["_keys"]["alice_gr"]["sk"]]))
    print(f"NEGATIVE CONTROL  grant with a genuinely off-curve executor.key        -> {neg}")

    controls_ok = base == "ADMIT" and ctl == "ADMIT" and ctl_m == "ADMIT" and c_ctl == "ADMIT" and neg == "WIRE_KEY"
    print()
    if not controls_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if atk == "WIRE_KEY" and w_atk == "WIRE_KEY" and c_atk == "WIRE_KEY":
        print("RESULT: VULNERABLE - valid objects refused WIRE_KEY purely because two user-chosen map keys are named 'm' and 'pks'")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
