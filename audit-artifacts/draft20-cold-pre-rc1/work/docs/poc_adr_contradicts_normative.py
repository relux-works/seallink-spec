#!/usr/bin/env python3
"""DOCS-01 PoC: five ADR "Decision" sentences (the record that freezes with v1.0) prescribe admit/refuse
behaviour or refusal codes that contradict the normative prose, the published vectors and the reference.

  A. ADR-023:32  0x0b with h_c outside [registration_height, confirmed_height] is "ignored"
                 vs SPEC-02:260 (CHAIN_FRAME_INVALID), PROFILE-artifact-v1:71 (TICKET_PROOF_INVALID), 5 vectors.
  B. ADR-021:36  a matured valid 0x0c promotes "with awaiting_activation = True"
                 vs SPEC-04:211/229/259 (awaiting_activation = false); reference sets False on the 0x0c branch
                 and admits the recovered binding live (SPEC-04:256: awaiting_activation==true => live REFUSE).
  C. ADR-015:30  unknown predicate operators fail closed with WIRE_CONSTRAINT
                 vs SPEC-01 §7 Step 8 (closed ConstraintPredicate oneOf => WIRE_MEMBER) + vector.
  D. ADR-009:32  "duplicate or Unicode-folded keys (WIRE_DUPLICATE)"
                 vs SPEC-01:19/21 (names compared after escape decoding; no Unicode normalization).
  E. ADR-007:31  "closed 7-scheme allowlist"
                 vs SPEC-01:238 + registry/locator-schemes.json (unknown non-forbidden schemes pass) + ADMIT vector.

Offline, read-only. Usage: python3 -B poc_adr_contradicts_normative.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import copy
import glob
import json
import re
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


ap = argparse.ArgumentParser()
ap.add_argument("--repo")
args = ap.parse_args()
REPO = Path(args.repo).resolve() if args.repo else find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))
import build_security_suite as sec  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def adr(num: int) -> Path:
    return Path(sorted(glob.glob(str(REPO / "decisions" / f"ADR-{num:03d}-*.md")))[0])


def cite(path: Path, needle: str, before: int = 80, after: int = 140) -> bool:
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        i = line.find(needle)
        if i >= 0:
            rel = path.relative_to(REPO)
            print(f"    {rel}:{n}: ...{line[max(0, i - before):i + len(needle) + after]}...")
            return True
    print(f"    [missing] {path.relative_to(REPO)}: {needle!r}")
    return False


cases = {c["id"]: c for c in json.loads((REPO / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]}


def run(cid: str):
    c = cases[cid]
    if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):
        c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
    return sec.execute_security_case(c, require_jsonschema=True), (cases[cid]["expected_verdict"], cases[cid].get("expected_refusal"))


S01 = REPO / "spec" / "SPEC-01-wire-and-crypto.md"
S02 = REPO / "spec" / "SPEC-02-ledger-and-names.md"
S04 = REPO / "spec" / "SPEC-04-origin-and-guardianship.md"
PART = REPO / "profiles" / "PROFILE-artifact-v1.md"
results = {}

print("== A. ADR-023: out-of-range 0x0b h_c 'ignored'?")
a_txt = cite(adr(23), "(ignoring out-of-range frames)")
a_spec = cite(S02, "**`reg_h <= h_c <= confirmed_height`** for `0x0b`", after=200) and cite(PART, "`0x0b` requires **`registration_height <= h_c <= block_height`**", after=60)
a_ok = True
for cid in ("d10-l8-name-history-0x0b-hc-gt-inclusion-height-frame-invalid",
            "d10-l1-slnk-sighash-all-0x0b-bad-hc-frame-invalid",
            "d19-mc2-policy-compromised-hc-gt-inc-refuse",
            "d12-mut-tier2-0x0b-hc-gt-uh-refuse",
            "d18-dec5-tier2-0x0b-below-registration-height-refuse"):
    got, exp = run(cid)
    print(f"    reference {cid}: {got} (vector expects {exp})")
    a_ok = a_ok and got == exp and got[0] == "REFUSE"
results["A"] = a_txt and a_spec and a_ok

print("== B. ADR-021: 0x0c promotion sets awaiting_activation = True?")
b_txt = cite(adr(21), "with `awaiting_activation = True` derived strictly on-chain", before=200, after=5)
b_spec = all(cite(S04, n, before=60, after=60) for n in (
    "active_reg = target_reg, awaiting_activation = false)` strictly from on-chain data alone",
    "`active_binding(H, target_reg, seq = k + 1, awaiting_activation = false)`",
    "While `awaiting_activation == true`, live admission refuses `ORIGIN_BINDING_INVALID`"))
src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
m = re.search(r'active_mode = "recovery"(.{0,900}?)awaiting_activation = (True|False)', src, re.S)
print(f"    reference 0x0c promotion branch assigns awaiting_activation = {m.group(2) if m else '?'}"
      f" (tools/seallink_verifier.py:{src[:m.end()].count(chr(10)) + 1 if m else '?'})")
got, exp = run("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit")
print(f"    reference live admission right after a valid 0x0c promotes B_2: {got} (vector expects {exp})")
results["B"] = b_txt and b_spec and bool(m) and m.group(2) == "False" and got == exp and got[0].startswith("ADMIT")

print("== C. ADR-015: unknown predicate operator -> WIRE_CONSTRAINT?")
c_txt = cite(adr(15), "Unknown operators fail closed (`WIRE_CONSTRAINT`)")
c_spec = cite(S01, "maps **unconditionally to `WIRE_MEMBER`**", before=200, after=20)
vec = json.loads((REPO / "vectors" / "wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
grant = copy.deepcopy(vec["three_hashes_and_signatureset"]["envelope_2of3_subset_ab"]["object"])
base = sv.Tier1Verifier().verify_wire_bytes(sl.jcs_encode(grant))
grant["payload"]["capabilities"][0]["where"]["folder"] = {"regex": "Invoices"}
mutated = sv.Tier1Verifier().verify_wire_bytes(sl.jcs_encode(grant))
print(f"    reference verify_wire_bytes(unmodified signed grant) ok={base[0]}; with where.folder={{'regex': ...}} -> {mutated}")
got, exp = run("branch-wire-delegate-template-bad-pred")
print(f"    reference branch-wire-delegate-template-bad-pred (unknown_op): {got} (vector expects {exp})")
results["C"] = c_txt and c_spec and base[0] is True and mutated == (False, "WIRE_MEMBER") and got == exp == ("REFUSE", "WIRE_MEMBER")

print("== D. ADR-009: Unicode-folded keys -> WIRE_DUPLICATE?")
d_txt = cite(adr(9), "duplicate or Unicode-folded keys (`WIRE_DUPLICATE`)")
d_spec = cite(S01, "(compared after escape decoding)", before=120, after=10) and cite(S01, "No Unicode normalization is performed; string equality is exact code-point equality.", before=10, after=10)
nfc, nfd = "café", "café"
ordered = sorted([(nfc, 1), (nfd, 2)], key=lambda t: t[0].encode("utf-16-be"))
raw = ("{" + ",".join(f'"{k}":{v}' for k, v in ordered) + "}").encode("utf-8")
ok, res = sl.jcs_validate(raw)
print(f"    reference jcs_validate({raw!r}) -> {'VALID, keys ' + str(sorted(res.keys())) if ok else res}")
results["D"] = d_txt and d_spec and ok is True

print("== E. ADR-007: 'closed 7-scheme allowlist'?")
e_txt = cite(adr(7), "Enforces a closed 7-scheme allowlist")
e_spec = cite(S01, "unrecognized non-forbidden future schemes MUST match strict RFC 3986", before=10, after=120)
fut = sl.validate_locator_uri("ar://txid-example-future-scheme")
got, exp = run("d14-h06-locator-uri-unknown-future-scheme-admit")
print(f"    reference validate_locator_uri('ar://...') -> {fut}; vector d14-h06-locator-uri-unknown-future-scheme-admit: {got} (expects {exp})")
results["E"] = e_txt and e_spec and fut is True and got == exp == ("ADMIT", None)

print("\nper-item:", results)
if all(results.values()):
    print("CONFIRMED: ADR-023, ADR-021, ADR-015, ADR-009 and ADR-007 each state admit/refuse behaviour (ignore bad h_c; "
          "awaiting_activation=True after 0x0c; WIRE_CONSTRAINT; WIRE_DUPLICATE for Unicode-folded keys; closed scheme "
          "allowlist) that SPEC-01/02/04, PROFILE-artifact-v1, the published vectors and the reference contradict")
    sys.exit(0)
print(f"NOT REPRODUCED: items not reproduced: {[k for k, v in results.items() if not v]}")
sys.exit(1)
