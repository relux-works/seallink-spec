#!/usr/bin/env python3
"""
PoC WIRE-06: 35 published security-conformance cases feed a `chain` fixture that VIOLATES the normative ChainView
ABI schema, and their expected refusal codes are whatever the reference's dynamic-typing branches return.

Claim
-----
CONFORMANCE.md §1 (line 16) makes `conformance/schemas/chainview.schema.json` a required schema for the Tier-1
role; vectors/RUNNERS.md (line 6) names it as the "ChainView ABI Schema"; ADR-037 (decisions/ADR-037-...md,
Decision 1) claims "strictly typed per-runner schemas ... (58 closed runners, zero empty `{}` subschemas, zero
Python-only fixture shortcuts)".  But `schemas/runner-contract.schema.json` types every `inputs.chain` as a bare
`{"type": "object"}` (never `$ref` chainview.schema.json), and 35 published cases carry chain snapshots that the
ABI schema rejects: `inputs: "bad"` (string instead of array), `sequence: "notint"`, `witness: ["zz"]`,
`output_script_hex: 123`, `observation_bracket: "invalid"`, `opreturns: ["6a05..."]` (string instead of object),
missing required members, `network: "testnet"` ...  The expected outcomes span 12 different refusal codes
(e.g. a non-list `inputs` -> GUARDIAN_INACTIVE, a string `rebracket_tip` -> CHAIN_CLOCK_ERROR, an odd-length hex
witness item -> CHAIN_TX_CONSTRUCTION / SEAL_SPENT / GUARDIAN_INACTIVE depending on the entry point).

Neither RUNNERS.md nor the ABI schema ("omitted or malformed required fields fail closed") says which code a
type-malformed adapter record maps to; only the reference's `isinstance` order does.  A Go/Rust harness that
deserialises `chain` into the typed ABI cannot even construct these inputs, and one that special-cases them must
copy the reference - contradicting SL-ARCH-010 ("An implementation is NEVER the normative oracle",
spec/SPEC-00-architecture.md:113) while CONFORMANCE.md §4 (:64) requires 100% byte-identical results.

Scenario
--------
Validate every `chain` object of every published case against the ABI schema, list the violators with their
mandated codes, and execute a sample through the reference runner to show the vectors really depend on it.
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402


def main() -> int:
    resources, ids = [], {}
    for sp in sorted(glob.glob(str(ROOT / "schemas" / "*.schema.json"))) + [str(ROOT / "conformance" / "schemas" / "chainview.schema.json")]:
        d = json.loads(Path(sp).read_text(encoding="utf-8"))
        resources.append((d["$id"], Resource.from_contents(d, default_specification=DRAFT202012)))
        ids[os.path.basename(sp)] = d["$id"]
    reg = Registry().with_resources(resources)
    v_chain = Draft202012Validator({"$ref": ids["chainview.schema.json"]}, registry=reg)
    v_sec = Draft202012Validator({"$ref": ids["runner-contract.schema.json"] + "#/$defs/SecurityCase"}, registry=reg)

    rc = json.loads((ROOT / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
    bare = typed = 0
    for dn in ("SecurityCase", "MatrixCase"):
        for e in rc["$defs"][dn]["allOf"]:
            ch = e["then"]["properties"]["inputs"]["properties"].get("chain")
            if ch is not None:
                bare += ch == {"type": "object"}
                typed += ch != {"type": "object"}
    print(f"runner-contract: `inputs.chain` typed as bare {{\"type\":\"object\"}} in {bare} runner variants, typed/$ref'd in {typed}")

    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]

    def chains(inp):
        if isinstance(inp.get("chain"), dict):
            yield "chain", inp["chain"]
        for k in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, s in enumerate(inp.get(k) or []):
                if isinstance(s, dict) and isinstance(s.get("chain"), dict):
                    yield f"{k}[{i}].chain", s["chain"]

    total = 0
    bad = []
    for c in cases:
        for where, ch in chains(c["inputs"]):
            total += 1
            err = next(v_chain.iter_errors(ch), None)
            if err is not None:
                bad.append((c, where, "/".join(str(x) for x in list(err.absolute_path)[:5]), err.message[:70]))
    print(f"chain fixtures checked: {total}; violating conformance/schemas/chainview.schema.json: {len(bad)}")
    print(f"{'case id':58s} {'runner':16s} {'mandated code':24s} ABI violation")
    for c, where, path, msg in bad:
        print(f"{c['id'][:58]:58s} {c['runner']:16s} {str(c['expected_refusal']):24s} {path[-42:]}: {msg}")
    codes = collections.Counter(c["expected_refusal"] for c, *_ in bad)
    print("mandated refusal codes over ABI-invalid fixtures:", dict(codes))

    # the cases are nevertheless valid under the runner contract, and the reference reproduces the mandated code
    sample_ids = ["d17-mut-0x0e-csv-nonlist-inputs-refuse", "d17-mut-0x0e-csv-bad-sequence-str-refuse", "d17-mut-rebracket-non-dict-refuse",
                  "d17-mut-witness-w-odd-last-wit-refuse", "d19-mc2-su-der-odd-hex", "branch-name-non-str-script"]
    by_id = {c["id"]: c for c in cases}
    ok = True
    print("\nsample executed through tools/build_security_suite.execute_security_case:")
    for cid in sample_ids:
        c = by_id[cid]
        contract_ok = next(v_sec.iter_errors(c), None) is None
        got = bss.execute_security_case(c)
        print(f"  {cid:46s} runner-contract valid={contract_ok}  reference={got}  expected=({c['expected_verdict']}, {c['expected_refusal']})")
        ok &= contract_ok and got == (c["expected_verdict"], c["expected_refusal"])
    all_refuse = all(c["expected_verdict"] == "REFUSE" for c, *_ in bad)
    if ok and len(bad) >= 30 and len(codes) >= 8 and bare >= 30 and all_refuse:
        print(f"CONFIRMED: {len(bad)} published cases pass the runner contract with a ChainView that violates the ABI schema and mandate {len(codes)} distinct refusal codes that only the reference's dynamic-type handling defines")
        return 0
    print("NOT REPRODUCED: fixtures conform to the ABI schema")
    return 1


if __name__ == "__main__":
    sys.exit(main())
