#!/usr/bin/env python3
"""
PoC WIRE-08 / WIRE-09 (mechanical): small prose <-> registry <-> ADR <-> RUNNERS.md <-> vector drifts and one
normative construct (`claim_obj`) with no definition and no vector in the wire slice.

Checked mechanically (each printed with evidence):

 [A] `claim_obj` is undefined.  SL-WIRE-014 (spec/SPEC-01-wire-and-crypto.md:137-148) says privacy-sensitive
     credentials use `commit(salt, obj)` and "the verifier recomputes commit and requires exact byte equality";
     `Credential.claim_commitments` (schemas/credential.schema.json:68) and `Origin.claims.identity_commitments`
     (schemas/origin.schema.json:51, spec/SPEC-04-origin-and-guardianship.md:42) commit to
     `canonical_JCS(claim_obj)` - but no prose, schema or RUNNERS.md input defines the shape of `claim_obj`
     (does it contain the claim name? the value only? a wrapper?), the reference has no disclosure-verification
     path for it, and no vector carries a claim opening.  Two issuers cannot produce interoperable openings.
 [C] ADR-010 (decisions/ADR-010-...md, Decision 2) names the four 131072-byte ward-signable envelopes as
     "contract, grant, manifest, statement"; the registry and SPEC-01 §7 Step 7 (:207) say
     grant / assent / statement / termination (contract and manifest are 65536).
 [D] RUNNERS.md §5.1 (lines 217-226) describes sections of vectors/wire-jcs-and-hashes.json under names and
     places that do not exist in the file.
 [E] registry/refusal-codes.json `owning_spec` = SPEC-03 for NAME_EXPIRED and NAME_WRITER_UNVERIFIED, but
     SPEC-03 never mentions either code.
 [F] RUNNERS.md §2.2 documents ExecutorCfg members (`allow_window_only`, `operator_min_depth`, `service_type`,
     `registration`, `owner_policy`) that the reference verifier never reads and no published case sets.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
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
import seallink_ref as sl  # noqa: E402


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    ok = True
    sec = json.loads(read("vectors/security-conformance.json"))["cases"]

    # ------------------------------------------------------------------ [A] claim_obj undefined
    print("[A] claim_obj")
    normative = sorted(glob.glob(str(ROOT / "spec" / "*.md")) + glob.glob(str(ROOT / "profiles" / "*.md")) + [str(ROOT / "CONFORMANCE.md"), str(ROOT / "vectors" / "RUNNERS.md")])
    mentions = []
    for f in normative + sorted(glob.glob(str(ROOT / "schemas" / "*.json"))):
        for i, ln in enumerate(Path(f).read_text(encoding="utf-8").split("\n"), 1):
            if "claim_obj" in ln:
                mentions.append((os.path.relpath(f, ROOT), i))
    print("    every occurrence of `claim_obj` in spec/, profiles/, schemas/, RUNNERS.md, CONFORMANCE.md:", mentions)
    defining = [m for m in mentions if re.search(r"claim_obj`?\s*(=|:=|is |MUST|has |\{)", Path(ROOT / m[0]).read_text(encoding="utf-8").split("\n")[m[1] - 1].split("claim_obj", 1)[1][:40])]
    vsrc = read("tools/seallink_verifier.py")
    code_uses = [i for i, ln in enumerate(vsrc.split("\n"), 1) if "claim_commitments" in ln or "identity_commitments" in ln]
    print("    reference verifier lines touching claim_commitments / identity_commitments:", code_uses, "(both are only the opaque-map skip list)")
    n_cc = sum(json.dumps(c["inputs"]).count('"claim_commitments"') for c in sec)
    runners_md = read("vectors/RUNNERS.md")
    print(f"    `claim_commitments` occurrences in security-conformance inputs: {n_cc}; RUNNERS.md mentions a claim-opening input: {'claim' in runners_md.lower() and 'claim_salt' in runners_md}")
    ok &= len(mentions) == 3 and not defining and len(code_uses) == 2 and n_cc == 0

    # ------------------------------------------------------------------ [C] ADR-010 vs registry
    print("[C] ADR-010 ward-envelope list vs registry")
    adr = read("decisions/ADR-010-three-object-hashes-and-closed-json-schemas.md")
    m = re.search(r"`max_bytes` for the 4 ward-signable envelopes \(([^)]*)\) is calibrated to `131,072 B`", adr)
    adr_list = sorted(re.findall(r"`([a-z]+)`", m.group(1))) if m else []
    reg = {t["type"]: t["max_bytes"] for t in json.loads(read("registry/object-types.json"))["types"]}
    reg_list = sorted(t[len("seallink-"):-2] for t, v in reg.items() if v == 131072)
    print(f"    ADR-010: {adr_list}; registry types with max_bytes 131072: {reg_list}; contract={reg['seallink-contract/1']}, manifest={reg['seallink-manifest/1']}")
    ok &= adr_list == ["contract", "grant", "manifest", "statement"] and reg_list == ["assent", "grant", "statement", "termination"]

    # ------------------------------------------------------------------ [D] RUNNERS.md §5.1 vs file
    print("[D] RUNNERS.md §5.1 section names vs vectors/wire-jcs-and-hashes.json")
    w = json.loads(read("vectors/wire-jcs-and-hashes.json"))
    sec51 = runners_md[runners_md.index("### 5.1 `vectors/wire-jcs-and-hashes.json`"):runners_md.index("### 5.2 ")]
    prim = w["artifact_and_log_primitives"]
    claimed_prim = ["artifact_target_id", "log_id_golden", "log_entry_digest", "rfc9162_checkpoints_tree", "smt256_denials"]
    missing = [k for k in claimed_prim if f"`{k}`" in sec51 and k not in prim]
    print("    names listed under `artifact_and_log_primitives` in §5.1 that are not keys of that object:", missing, "| actual keys:", sorted(prim)[:20])
    x_claim = "plus the 5 canonical `x25519` low-order u-coordinates" in sec51 and "`ed25519_speccheck`" in sec51
    x_actual = [c.get("id") for c in w["ed25519_speccheck"]]
    print(f"    §5.1 places the x25519 low-order vectors in `ed25519_speccheck`: {x_claim}; actual ed25519_speccheck ids: {x_actual}; x25519 vectors live in artifact_and_log_primitives.x25519_low_order_rejects: {'x25519_low_order_rejects' in prim}")
    dsa = w["device_signature_algorithms"]
    neg_in_dsa = [k for k in dsa if "neg" in k or "refus" in k]
    print(f"    §5.1 says device_signature_algorithms holds 'positive & negative primitive vectors': keys = {sorted(dsa)}; negative entries there: {neg_in_dsa}")
    ok &= len(missing) >= 3 and x_claim and all("x25519" not in (i or "") for i in x_actual) and not neg_in_dsa

    # ------------------------------------------------------------------ [E] owning_spec drift
    print("[E] refusal-codes owning_spec vs prose")
    s3 = read("spec/SPEC-03-identity-and-custody.md")
    codes = {c["code"]: c["owning_spec"] for c in json.loads(read("registry/refusal-codes.json"))["codes"]}
    for code in ("NAME_EXPIRED", "NAME_WRITER_UNVERIFIED"):
        where = [os.path.basename(f) for f in sorted(glob.glob(str(ROOT / "spec" / "*.md"))) if code in Path(f).read_text(encoding="utf-8")]
        print(f"    {code}: owning_spec={codes[code]}; mentioned in SPEC-03: {code in s3}; mentioned in: {where}")
        ok &= codes[code] == "SPEC-03" and code not in s3

    # ------------------------------------------------------------------ [F] ExecutorCfg documented-but-unused keys
    print("[F] ExecutorCfg members documented in RUNNERS.md §2.2 but never read by the reference verifier")
    exe = runners_md[runners_md.index("**`ExecutorCfg` (`inputs.executor_cfg`):**"):runners_md.index("- **Journal write fault injection")]
    unused = []
    for k in ("allow_window_only", "operator_min_depth", "service_type", "registration", "owner_policy"):
        read_by_ref = bool(re.search(r'executor_cfg(?:\.get\(|\[)"%s"' % k, vsrc)) or bool(re.search(r'"%s" in executor_cfg' % k, vsrc))
        used_in_cases = sum(1 for c in sec if isinstance(c["inputs"].get("executor_cfg"), dict) and k in c["inputs"]["executor_cfg"])
        if f"`{k}`" in exe and not read_by_ref and used_in_cases == 0:
            unused.append(k)
    print("    ", unused)
    ok &= len(unused) == 5

    if ok:
        print("CONFIRMED: claim_obj (credential claim_commitments / origin identity_commitments opening) is undefined and has no verifier path or vector; ADR-010, RUNNERS.md §5.1/§2.2 and refusal-codes owning_spec drift from the registry/vectors/prose")
        return 0
    print("NOT REPRODUCED: one of the mechanical checks did not hold (see above)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
