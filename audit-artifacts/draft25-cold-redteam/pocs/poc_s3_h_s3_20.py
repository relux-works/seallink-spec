#!/usr/bin/env python3
"""PoC for H-S3-20 (Class I — LOW Spec + Schema + Code Self-Inconsistency):
  1. Part A: `seallink-origin/1` with a `2-of-2` `BranchKeySpec` `disposer_pk` PASSES strict
     Draft 2020-12 schema & `_verify_object_wire`, and `seallink-guardian/1` (`0x12`) with a
     `3-of-3` `BranchKeySpec` `guardian_seal_pk` passes `schemas/guardian.schema.json` —
     yet `either_of_2(disposer_pk, guardian_seal_pk)` is MATHEMATICALLY UNENCODABLE under
     `tools/seallink_ref.py:2508` (`CHAIN_SCRIPT_UNSUPPORTED`) because canonical JCS ordering
     places `2-of-2` `disposer_pk` on branch `a` (`{"m":2,...} < {"m":3,...}`)!
  2. Part B: `SPEC-04 §3.2` line 90 declares `guardian_seal_pk` a `BranchKeySpec` inside
     `pending_policy`, yet BOTH `schemas/common.schema.json:480` AND `tools/seallink_ref.py:2560`
     reject any non-string `BranchKeySpec` for `guardian_slot_pending.keys.guardian`!
  3. Part C: `seallink-guardian-roster/1` with `prev_revision = 1, revision = 99` PASSES
     strict Draft 2020-12 schema AND `Tier1Verifier._verify_object_wire` (Steps 1-10) with
     `ok == True` because Step 9b.1 (`seallink_verifier.py:2506`, `seallink_ref.py:3586`)
     omits `revision == prev_revision + 1`!
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import ALL_OPTIONAL_MODULES, Tier1Verifier, validate_against_schema

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-20:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-20:{label}".encode()).hex()


def main() -> None:
    kd1, kd2, ka, kc = _kp("d1"), _kp("d2"), _kp("arb"), _kp("chal")
    kg1, kg2, kg3 = _kp("g1"), _kp("g2"), _kp("g3")
    ki_o, ki_cred, kw_o, k_bs, k_ss = _kp("io"), _kp("ic"), _kp("wo"), _kp("bs"), _kp("ss")

    disposer_2of2 = {"m": 2, "pks": sorted([kd1["pk33"], kd2["pk33"]])}
    guardian_3of3 = {"m": 3, "pks": sorted([kg1["pk33"], kg2["pk33"], kg3["pk33"]])}
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disposer_2of2, ka["pk33"])}
    iss_rpin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": {"txid": _h32("ifu"), "vout": 0}, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    g1_pin = {"name": "id/g1", "owner_policy": kg1["owner_pol"], "registration": {"txid": _h32("gfu"), "vout": 0}}
    q1 = {"den": 1, "min": 1, "num": 1}

    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # 1. Part A: Origin with 2-of-2 disposer_pk passes strict schema & _verify_object_wire!
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": _h32("bs"), "vout": 0},
        "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": disposer_2of2,
            "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1},
            "revision": 1, "revision_size": 1, "roster_seal": {"script_policy": vac_pol, "txid": _h32("ros"), "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(_h32("ds"), g1_pin), "slot": 1, "vacant_utxo": {"txid": _h32("vac"), "vout": 0}}],
        },
        "issuer": iss_rpin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": disposer_2of2, "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": _h32("rs"), "vout": 0}},
        "network": "main", "origin_class": "agent", "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": _h32("ss"), "vout": 0},
        "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    orig_e = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    ok_o, _ = v._verify_object_wire(orig_e, expected_type="seallink-origin/1")
    assert ok_o is True

    # Yet active_policy = either_of_2(disposer_2of2, guardian_3of3) passes guardian.schema.json,
    # then FAILS compile_script_policy (CHAIN_SCRIPT_UNSUPPORTED) at seallink_ref.py:2508!
    act_pol_unenc = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disposer_2of2, guardian_3of3)}
    assert act_pol_unenc["keys"]["a"] == disposer_2of2  # {"m":2,...} < {"m":3,...}
    grec_e = sl.sign_envelope({
        "activation_mode": "initial", "active_policy": act_pol_unenc, "active_vout": 1, "genesis": GENESIS,
        "guardian": g1_pin, "issuer": iss_rpin, "network": "main", "origin_id": sl.object_id(orig_p),
        "prev_outpoint": {"txid": _h32("vac"), "vout": 0}, "revision": 1, "slot": 1, "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }, [ki_cred["sk"]])
    assert validate_against_schema("schemas/guardian.schema.json", grec_e, require_jsonschema=True) is None
    ok_g, err_g = v._verify_object_wire(grec_e, expected_type="seallink-guardian/1")
    assert ok_g is False and err_g == "CHAIN_SCRIPT_UNSUPPORTED", (ok_g, err_g)
    # Negative Control Part A: Single CompressedPubkey66 guardian_seal_pk sorts BEFORE object BranchKeySpec ('"' < '{'), so it compiles cleanly!
    act_pol_ok = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disposer_2of2, kg1["pk33"])}
    assert act_pol_ok["keys"]["a"] == kg1["pk33"] and sl.compile_script_policy(act_pol_ok)[0][:2] == b"\x00\x20"
    print("[CONFIRMED — Part A] 2-of-2 disposer_pk + 3-of-3 BranchKeySpec guardian_seal_pk passes origin.schema.json & guardian.schema.json, yet either_of_2 is unencodable -> CHAIN_SCRIPT_UNSUPPORTED (seallink_ref.py:2508)!")

    # 2. Part B: guardian_slot_pending rejects BranchKeySpec for keys.guardian (contradicting SPEC-04 §3.2 line 90)
    pend_bks = {"delay_blocks": 144, "keys": {"challenger": kc["pk33"], "disposer": disposer_2of2, "guardian": guardian_3of3}, "kind": "branch", "template": "guardian_slot_pending"}
    assert validate_against_schema("schemas/common.schema.json#/$defs/ScriptPolicy", pend_bks, require_jsonschema=True) is not None
    try:
        sl.compile_script_policy(pend_bks)
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert str(exc) == "CHAIN_SCRIPT_UNSUPPORTED"
    print("[CONFIRMED — Part B] guardian_slot_pending rejects BranchKeySpec keys.guardian (common.schema.json:480 & seallink_ref.py:2560 vs SPEC-04 §3.2 L90)")

    # 3. Part C: seallink-guardian-roster/1 with prev_revision=1, revision=99 PASSES strict schema & _verify_object_wire (Step 9b.1 gap)!
    ros_bad_p = {
        "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": disposer_2of2,
        "effective_delay_blocks": 144, "genesis": GENESIS, "issuer": iss_rpin, "network": "main",
        "next_roster_policy": vac_pol, "next_roster_vout": 1, "origin_id": sl.object_id(orig_p),
        "prev_revision": 1, "prev_roster_outpoint": {"txid": _h32("ros"), "vout": 0},
        "quorums": orig_p["guardian_policy"]["quorums"], "revision": 99, "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pol, "new_vacant_vout": 2, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    ros_bad_e = sl.sign_envelope(ros_bad_p, [ki_cred["sk"]])
    ok_r, _ = v._verify_object_wire(ros_bad_e, expected_type="seallink-guardian-roster/1")
    assert ok_r is True
    print("[CONFIRMED — Part C] seallink-guardian-roster/1 with prev_revision=1, revision=99 PASSES strict schema & _verify_object_wire (Step 9b.1 omits revision == prev_revision + 1)!")
    print("ALL H-S3-20 ASSERTIONS PASSED (Class I — LOW).")


if __name__ == "__main__":
    main()
