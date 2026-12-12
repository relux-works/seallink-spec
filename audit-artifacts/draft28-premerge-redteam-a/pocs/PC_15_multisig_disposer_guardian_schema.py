#!/usr/bin/env python3
"""PC-15 (= S3-H07): an m-of-n `disposer_pk` is valid in `origin/1` but no `seallink-guardian/1`
can ever activate a slot under it (guardian.schema.json vs SPEC-04:96/:73).

Class: II (schema contradicts normative prose; the reference follows the schema and fails closed)
Severity: MEDIUM (fail-closed liveness: the configuration SPEC-04:276 recommends for institutions
          -- a native m-of-n disposer -- leaves every ward in State 2 until a 0x0f roster rotates
          the disposer to a single key, which itself forces new_vacant on every slot)

Claim
-----
SPEC-04:73 / origin.schema.json allow `guardian_policy.disposer_pk` to be a `BranchKeySpec`
m-of-n multisig.  SPEC-04:96: "Every `active_policy` MUST compile to
`either_of_2(guardian_seal_pk, active_roster.disposer_pk)`".  But
schemas/guardian.schema.json (both GuardianRecord branches) restricts `active_policy.keys.a/b`
to `CompressedPubkey66` ("both canonical keys are single compressed public keys").  Hence with a
multisig disposer:
  * the prose-conformant record (b = the multisig disposer) fails Step 8 (WIRE_MEMBER), and
  * every schema-valid record (single-key a/b) cannot contain the disposer, so the reference
    burns the slot (0x12: tools/seallink_verifier.py:10254-10266; 0x0d: :10347-10365).
Evidence: (1) the origin of pinned vector d19-mc3-0x0e-multisig-disposer-empty-wit0-burned (1-of-2
disposer) passes origin.schema.json and check_guardian_policy_consistency; (2) the prose-required
active_policy is a valid common ScriptPolicy and compiles, yet the guardian record carrying it,
re-signed by the trusted issuer, is refused WIRE_MEMBER by the wire pipeline; (3) the vector's
schema-valid record leaves slot 1 `contested_burned`.
Controls: the same template record with a single-key disposer passes the wire pipeline, and pinned
vector d7-6a-branch-key-spec-native-p2wsh-2of3-admit (single-key disposer, multisig arbiter)
reaches slot 1 `active`.

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:73 (disposer: single key OR m-of-n), :96 (active_policy
  MUST compile to either_of_2(guardian_seal_pk, disposer_pk)), :27/:276 (institutions SHOULD use m-of-n)
  schemas/guardian.schema.json:124-138, :170-184 (active_policy keys a/b = CompressedPubkey66)
  schemas/origin.schema.json:62-65 (disposer_pk = BranchKeySpec m-of-n allowed)
Code anchors
  tools/seallink_verifier.py:10254-10266  (0x12: disposer must equal keys.a or keys.b, else contested_burned)
  tools/seallink_verifier.py:10347-10365  (0x0d: active_policy must compile to either_of_2(guardian, disposer))

Proposed minimal fix
  Either let guardian.schema.json active_policy.keys accept `BranchKeySpec` on the disposer side
  (keep the guardian side CompressedPubkey66), or forbid m-of-n `disposer_pk` in
  origin.schema.json / roster schema and in SPEC-04:73/:276.  Add a vector for whichever is chosen.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-15"
MS_CASE = "d19-mc3-0x0e-multisig-disposer-empty-wit0-burned"
SK_CASE = "d7-6a-branch-key-spec-native-p2wsh-2of3-admit"
GREC_REF = "schemas/guardian.schema.json#/$defs/GuardianRecord"


def raw_wire(obj: dict) -> tuple:
    return bss.execute_security_case({"runner": "raw_wire", "module": "core",
                                      "inputs": {"object": obj, "expected_type": "seallink-guardian/1"}})


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    cases = {c["id"]: c for c in doc["cases"] if c["id"] in (MS_CASE, SK_CASE)}
    ms, sk = cases[MS_CASE], cases[SK_CASE]
    ok = True

    # (1) Multisig-disposer origin is accepted.
    ms_origin = ms["inputs"]["origin_bundle"]["origin"]
    gp = ms_origin["payload"]["guardian_policy"]
    disp = gp["disposer_pk"]
    origin_schema = sv.validate_against_schema("schemas/origin.schema.json", ms_origin)
    consist = sl.check_guardian_policy_consistency(gp)
    print(f"[1] origin.disposer_pk = {json.dumps(disp)[:60]}...  origin schema -> {origin_schema}  consistency -> {consist}")
    ok &= isinstance(disp, dict) and origin_schema is None and consist == (True, "OK")

    # (2) Build the prose-required active_policy and a guardian record carrying it.
    issuer_sk = sl.deterministic_privkey("matrix:o-reg-cred")
    template = copy.deepcopy(sk["inputs"]["origin_bundle"]["guardian_records"][0]["payload"])
    assert template["activation_mode"] == "initial"
    assert template["issuer"]["role_policy"]["pks"] == [sl.xonly_pubkey(issuer_sk)]
    g_seal = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-pc15:guardian-seal"))
    prose_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(g_seal, disp)}
    pol_schema = sv.validate_against_schema("schemas/common.schema.json#/$defs/ScriptPolicy", prose_pol)
    compiled = sl.compile_script_policy(prose_pol)[0].hex()
    p_prose = copy.deepcopy(template)
    p_prose["origin_id"] = sl.object_id(ms_origin["payload"])
    p_prose["active_policy"] = prose_pol
    rec_prose = sl.sign_envelope(p_prose, [issuer_sk])
    s_prose = sv.validate_against_schema(GREC_REF, rec_prose)
    w_prose = raw_wire(rec_prose)
    print(f"[2] prose active_policy = either_of_2(guardian_seal_pk, m-of-n disposer): ScriptPolicy schema -> {pol_schema}, compiles to {compiled[:16]}...")
    print(f"    guardian record carrying it: guardian.schema -> {s_prose}; wire pipeline -> {w_prose}")
    ok &= pol_schema is None and s_prose == "WIRE_MEMBER" and w_prose == ("REFUSE", "WIRE_MEMBER")

    # Control for (2): same template with a single-key disposer (the original d7-6a record) passes the pipeline.
    rec_single = sk["inputs"]["origin_bundle"]["guardian_records"][0]
    w_single = raw_wire(copy.deepcopy(rec_single))
    print(f"    control: single-key disposer record -> guardian.schema {sv.validate_against_schema(GREC_REF, rec_single)}; wire pipeline -> {w_single}")
    ok &= w_single == ("ADMIT", None)

    # (3) Schema-valid single-key record under the multisig disposer: slot burned (pinned vector).
    c_ms = copy.deepcopy(ms)
    c_ms["inputs"]["expect_slot_states"] = {"1": "contested_burned"}
    r_ms = bss.execute_security_case(c_ms)
    print(f"[3] multisig disposer + schema-valid record: slot 1 contested_burned -> {r_ms}")
    ok &= r_ms == ("ADMIT_WARD", None)

    # Control for (3): single-key disposer origin -> slot active.
    c_sk = copy.deepcopy(sk)
    c_sk["inputs"]["expect_slot_states"] = {"1": "active"}
    r_sk = bss.execute_security_case(c_sk)
    print(f"    control: single-key disposer -> slot 1 active -> {r_sk}")
    ok &= r_sk == ("ADMIT_WARD", None)

    if ok:
        print("With an m-of-n disposer every prose-conformant guardian record is WIRE_MEMBER and every schema-valid one burns the slot.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
