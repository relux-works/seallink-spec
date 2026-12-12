"""S4-C3 -- Step-8 cross-field rules stated only in SPEC-05 (not in SPEC-01 §7 Step 8 nor in the closed schemas).

ID(s):     S4-C3 (S4 section contradiction list C3; its bullet 1 is PC-01, see PC_01_contract_formation_height.py)
Class:     II  (clean-room divergence between normative texts; the reference defends)
Severity:  LOW (refusal-code / admission determinism of malformed notary acts; no security bypass in
           the reference)

Claim.  SPEC-05:142-145 require, "at wire Step 8 (WIRE_MEMBER on mismatch)", that `target_sha256` equals
`details.contract_id` / `details.original_sha256` / `details.fact_sha256` / `details.child_grant_id` for
the contract-notarization, certified-copy, fact-attestation and child-within-parent act kinds, and
SPEC-05:146 requires a unique `claim_id` across artifact-notarization `claims[]` (WIRE_MEMBER).  The
closed Draft 2020-12 schema `credential.schema.json#/$defs/NotaryAct` cannot express either rule
(`uniqueItems` compares whole claim objects) and the SPEC-01 §7 Step-8 enumeration (SPEC-01:224-228) lists
only the contract-ruling binding.  A clean-room wire pipeline built from SPEC-01 + schemas accepts these
acts; the reference refuses them in its shared Step-8 hook.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:142-146; spec/SPEC-01-wire-and-crypto.md:222-228.
Code anchors:  tools/seallink_verifier.py:3188, :3204-3219 (_check_wire_semantics_step8_member: act-kind
               target bindings :3206-3212, duplicate claim_id :3213-3219).
Minimal fix:   Enumerate all SPEC-05 Step-8 invariants (D28-FORK-1 contract bound, the five act-kind
               target bindings, unique claim_id) in SPEC-01 §7 Step 8 so the list is exhaustive.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-C3"
SCHEMA = "schemas/credential.schema.json#/$defs/NotaryAct"
SK = sl.deterministic_privkey("audit-c3-notary")


def find_template(kind):
    def walk(o):
        if isinstance(o, dict):
            p = o.get("payload")
            if isinstance(p, dict) and p.get("type") == "seallink-notary/1" and p.get("act_kind") == kind and p.get("lifecycle") == "eternal":
                return o
            for v in o.values():
                r = walk(v)
                if r is not None:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = walk(v)
                if r is not None:
                    return r
        return None
    for f in sorted((ROOT / "vectors").glob("security-conformance-*.json")):
        r = walk(json.loads(f.read_text()))
        if r is not None:
            return copy.deepcopy(r["payload"])
    raise RuntimeError(kind)


def signed(payload):
    p = copy.deepcopy(payload)
    p["notary"] = {**p["notary"], "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(SK)]}}
    return sl.sign_envelope(p, [SK])


def main() -> int:
    spec01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text().splitlines()
    step8 = "\n".join(spec01[223:228])
    spec05 = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    for ln in (141, 142, 143, 144):
        assert "at wire Step 8 (`WIRE_MEMBER` on mismatch)" in spec05[ln], ln + 1
    assert "**unique** `claim_id`" in spec05[145]
    print("SPEC-01 Step-8 list names: contract-ruling binding:", "contract-ruling" in step8,
          "| certified-copy:", "certified-copy" in step8, "| fact-attestation:", "fact-attestation" in step8,
          "| child-within-parent:", "child-within-parent" in step8, "| contract-notarization:", "contract-notarization" in step8,
          "| claim_id:", "claim_id" in step8)
    ok = not any(k in step8 for k in ("certified-copy", "fact-attestation", "child-within-parent", "contract-notarization", "claim_id"))

    base = find_template("fact-attestation")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=base["genesis"], enforce_schemas=True, require_jsonschema=True)
    h = lambda s: sl.sha256(s.encode()).hex()  # noqa: E731
    kinds = {
        "contract-notarization": ({"kind": "contract-notarization", "contract_id": h("c")}, "contract_id"),
        "certified-copy": ({"kind": "certified-copy", "original_sha256": h("o"), "media_type": "application/pdf"}, "original_sha256"),
        "fact-attestation": ({"kind": "fact-attestation", "fact_schema": "example/v1", "fact_sha256": h("f")}, "fact_sha256"),
        "child-within-parent": ({"kind": "child-within-parent", "parent_grant_id": h("p"), "child_grant_id": h("ch"), "ordinal": 1}, "child_grant_id"),
    }
    for kind, (details, field) in kinds.items():
        bad = {**base, "act_kind": kind, "details": details, "target_sha256": h("unrelated-target")}
        good = {**bad, "target_sha256": details[field]}
        eb, eg = signed(bad), signed(good)
        sb = sv.validate_against_schema(SCHEMA, eb, require_jsonschema=True)
        sg = sv.validate_against_schema(SCHEMA, eg, require_jsonschema=True)
        wb, wg = v.verify_wire_bytes(sl.jcs_encode(eb)), v.verify_wire_bytes(sl.jcs_encode(eg))
        print(f"[{kind}] mismatched target: schema {'PASS' if sb is None else sb}, reference {wb if not wb[0] else 'ok'}; "
              f"control bound target: schema {'PASS' if sg is None else sg}, reference ok={wg[0]}")
        ok &= sb is None and wb == (False, "WIRE_MEMBER") and sg is None and wg[0] is True

    art = find_template("artifact-notarization")
    art = {**art, "lifecycle": "eternal"}
    art.pop("log_id", None)
    claims_dup = [{"claim_id": "build/reproducible", "verdict": "pass"}, {"claim_id": "build/reproducible", "verdict": "fail"}]
    claims_ok = [{"claim_id": "build/reproducible", "verdict": "pass"}, {"claim_id": "license/ok", "verdict": "fail"}]
    for label, claims, want_ok in (("duplicate claim_id", claims_dup, False), ("control unique claim_id", claims_ok, True)):
        env = signed({**art, "details": {**art["details"], "claims": claims}})
        se = sv.validate_against_schema(SCHEMA, env, require_jsonschema=True)
        we = v.verify_wire_bytes(sl.jcs_encode(env))
        print(f"[artifact-notarization {label}] schema {'PASS' if se is None else se}, reference {we if not we[0] else 'ok'}")
        ok &= se is None and (we[0] is True if want_ok else we == (False, "WIRE_MEMBER"))

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
