#!/usr/bin/env python3
"""S5-H19a -- "Phase 2 requires one dedicated capability": the reference enforces exactly one capability in the grant.

ID:        S5-H19a (S5-H19 sub-item a)
Class:     II (ambiguous normative cardinality, unpinned by vectors; the reference reading is fail-closed)
Severity:  LOW (cross-implementation verdict split ADMIT vs FEDERATION_POLICY_DENIED; no authority gained:
           the L2 approval still binds grant_id, recipient and fields)

Claim
-----
SPEC-07:77 (D28-FORK-9): "Phase 2 requires one dedicated capability whose registered profile sets
`discloses_data == true` and `external_mutation == false`."  The sentence can be read as "the grant must
carry exactly one capability" or as "the grant must carry a (at least one) capability that is a dedicated
disclosure capability".  SPEC-07:70 restricts `capabilities[]` (plural) to read-only/disclosure actions "in
BOTH phases", and SPEC-07:79 states metering accepts "all schema-valid grant widths (64 capabilities ...)".
The reference implements the strictest reading: `len(fed_caps) != 1 -> FEDERATION_POLICY_DENIED`
(tools/seallink_verifier.py:24792), even for two byte-identical capabilities, which Phase 1 explicitly accepts
and merges ("Combine repeated four-tuple keys by minimum ceiling", vector d26m-s10-fed-dup-equal-max-admit).
No `pii_disclosure` vector carries more than one capability, so a clean-room implementation that adopts the
"at least one" reading passes the whole suite yet ADMITs grants the reference refuses.

Spec anchors
------------
spec/SPEC-07-services-and-portability.md:77   ("Phase 2 requires one dedicated capability ...")
spec/SPEC-07-services-and-portability.md:70   (capabilities[] restricted to read-only/disclosure actions in BOTH phases)
spec/SPEC-07-services-and-portability.md:79   ("accepting all schema-valid grant widths (64 capabilities ...)")

Code anchors
------------
tools/seallink_verifier.py:24756-24761  (both phases: non-empty, external_mutation == false, text ban)
tools/seallink_verifier.py:24790-24793  (Phase 2: `len(fed_caps) != 1 or ... discloses_data is not True` -> FEDERATION_POLICY_DENIED)

Minimal fix
-----------
Editorial: "Phase 2 requires a grant with exactly one capability (`len(capabilities) == 1`) whose registered
profile ..." plus a refusal vector with two (including two identical) disclosure capabilities.

Method
------
Public APIs only.  Starts from vector `d26m-s7-fed-p2-valid-admit`, changes only `capabilities`, re-signs the
grant with the deterministic fixture issuer key, re-anchors the 0x01 commitment, and re-signs the L2
`approve-pii-disclosure` command (whose arguments bind grant_id) with the deterministic fixture device key
(keys re-derived with the public `seallink_ref.deterministic_privkey`), then calls
`Tier1Verifier.verify_federation_disclosure` with strict schemas.  Controls: the same pipeline with each
capability alone ADMITs; the defect inputs (two capabilities, incl. two identical ones) refuse with zero writes.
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

ID = "S5-H19a"
G = bss.GENESIS_MAIN
BASE_ID = "d26m-s7-fed-p2-valid-admit"
ISSUER_SK = sl.deterministic_privkey("matrix:alice-grant")        # fixture issuer link.grant key
DEVICE_SK = sl.deterministic_privkey("matrix:d26m-fedp2-dev-ok")   # fixture holder L2 device key
CASES = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))["cases"]


def run(base: dict, caps: list[dict]) -> dict:
    inp = copy.deepcopy(base["inputs"])
    gp = copy.deepcopy(inp["grant"]["payload"])
    gp["capabilities"] = copy.deepcopy(caps)
    env = sl.sign_envelope(gp, [ISSUER_SK])
    gid = sl.object_id(gp)
    itx = inp["peer_ctx"]["issuance_txid"]
    prep = {"genesis": G, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
    inp["chain"]["txs"][itx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    ap = copy.deepcopy(inp["peer_ctx"]["approval_command"]["payload"])
    ap["arguments"]["grant_id"] = gid
    inp["peer_ctx"]["approval_command"] = sl.sign_envelope(ap, [DEVICE_SK])
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True,
                         enabled_modules=["core", "federated-screening"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", G), enabled_modules=v.enabled_modules)
    res = v.verify_federation_disclosure(inp["policy"], inp["peer_ctx"], env, chain=sv.ChainView(inp["chain"]),
                                         presented_manifests=inp.get("manifests"), journal=j)
    return {"verdict": (res.verdict, res.refusal_code), "entries": [e["kind"] for e in j.entries]}


def main() -> int:
    base = next(c for c in CASES if c["id"] == BASE_ID)
    cap0 = copy.deepcopy(base["inputs"]["grant"]["payload"]["capabilities"][0])
    cap1 = copy.deepcopy(cap0)
    cap1["where"] = {"folder": {"in": ["Receipts"]}}
    cap1["quotas"][0]["resource"] = "mail/read2"
    control_a = run(base, [cap0])
    control_b = run(base, [cap1])
    defect_two = run(base, [cap0, cap1])
    defect_dup = run(base, [cap0, copy.deepcopy(cap0)])
    print("control cap0 only :", control_a)
    print("control cap1 only :", control_b)
    print("defect cap0+cap1  :", defect_two)
    print("defect cap0+cap0  :", defect_dup)
    pii_widths = sorted({len(c["inputs"]["grant"]["payload"]["capabilities"]) for c in CASES
                         if c["runner"] == "federation" and isinstance(c["inputs"].get("grant"), dict)
                         and isinstance(c["inputs"].get("peer_ctx"), dict) and c["inputs"]["peer_ctx"].get("phase") == "pii_disclosure"})
    print("capability counts used by pii_disclosure vectors:", pii_widths)
    spec07 = (ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8").splitlines()
    text_ok = ("Phase 2 requires one dedicated capability" in spec07[76] and "exactly one" not in spec07[76]
               and "in BOTH phases" in spec07[69] and "64 capabilities" in spec07[78])
    control_ok = all(c["verdict"] == ("ADMIT", None) and "reservation" in c["entries"] for c in (control_a, control_b))
    defect_ok = all(d["verdict"] == ("REFUSE", "FEDERATION_POLICY_DENIED") and d["entries"] == [] for d in (defect_two, defect_dup))
    unpinned = pii_widths == [1]
    print(f"text_ok={text_ok} control_asserted={control_ok} defect_asserted={defect_ok} unpinned_by_vectors={unpinned}")
    if text_ok and control_ok and defect_ok and unpinned:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
