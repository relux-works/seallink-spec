#!/usr/bin/env python3
"""Regression of R23-6 items in the wire/crypto area: H-6 (sig-entry pk typing), L-16 (D23-FIX-07e traceability),
L-18 (AvatarRef.bytes vs SL-WIRE-008, SL-WIRE-011 0x01/0x02 assent anchoring, Step 2a/2b precedence), H-7 (policy-apply order)."""
from __future__ import annotations
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hharness as H
ROOT = H.ROOT
s01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()
out = []
def rec(item, status, evidence):
    out.append((item, status, evidence)); print(f"{item}: {status} -- {evidence}")
# H-6
c = H.load_cases(["d19-mc1-wire-sigset-offcurve-sig-entry-pk", "d23-fix14-m21-policy-apply-wrong-statement-kind-refuse"])
row = c["d19-mc1-wire-sigset-offcurve-sig-entry-pk"]
t = "every `DeviceSignatureEntry.pk` in `DeviceSignatureSet` (typed by `signatures.policy.alg`" in s01[242]
sch = json.loads((ROOT / "schemas/common.schema.json").read_text())["$defs"]["DeviceSignatureEntry"]
rec("H-6 sig-entry pk typing", "FIXED" if t and H.run(row) == ("REFUSE", "WIRE_KEY") == H.expected(row) else "OPEN",
    f"SPEC-01:243 types DeviceSignatureEntry.pk by policy.alg={t}; schema description={'policy.alg' in sch.get('description','')}; row -> {H.run(row)}")
# L-16: D23-FIX-07e traceability (vectors citing SPEC-01 §6.4 / tagged SL-WIRE-007)
data = json.loads((ROOT / "vectors/security-conformance.json").read_text())
f07e = [x for x in data["cases"] if "d23-fix07e" in x["id"]]
bad_cite = [x["id"] for x in f07e if "§6.4" in (x.get("note") or "")]
tags = {x["id"]: x.get("rules") for x in f07e}
rec("L-16 (07e traceability)", "FIXED" if not bad_cite and all(r != ["SL-WIRE-007"] for r in tags.values()) else "NOT FIXED",
    f"{len(f07e)} d23-fix07e vectors; citing '§6.4': {bad_cite}; rules tags: {tags}")
offc = [x for x in data["cases"] if x["id"] == "d19-mc1-wire-sigset-offcurve-sig-entry-pk"][0]
rec("L-16 (offcurve row tag)", "FIXED" if offc.get("rules") != ["SL-WIRE-005"] else "NOT FIXED", f"rules={offc.get('rules')}")
# L-18
card = json.loads((ROOT / "schemas/card.schema.json").read_text())["$defs"]["AvatarRef"]["properties"]["bytes"]
w7 = "small bounded media sizes (`AvatarRef.bytes <= 10485760`)" in s01[33]
w8 = "small bounded `AvatarRef.bytes <= 10 MiB` uses `uint53` under `SL-WIRE-007`" in s01[34]
w11 = "`0x01`/`0x02` for `seallink-assent/1` per `SPEC-05 §2`" in s01[46]
opr = json.loads((ROOT / "registry/opreturn-actions.json").read_text())
c01 = [a["commitment"] for a in opr["actions"] if a.get("byte", a.get("action")) in ("0x01",)] if isinstance(opr.get("actions"), list) else []
s2a = "Byte-level pre-scan:" in s01[202] and "trailing ASCII whitespace" in s01[202]
s2b = "(even if the remainder of the buffer has duplicate keys, truncated syntax, or trailing bytes)" in s01[203]
wj = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text())
vec = [x for x in wj["jcs_negative"] if x["id"] == "neg-trailing-depth-17-wire-size"]
rec("L-18 AvatarRef.bytes", "FIXED" if w7 and w8 and card.get("type") == "integer" else "OPEN", f"SL-WIRE-007 carve-out={w7}, SL-WIRE-008 carve-out={w8}, schema type={card.get('type')}")
rec("L-18 SL-WIRE-011 assent anchoring", "FIXED" if w11 else "OPEN", f"SPEC-01:47 lists 0x01/0x02 assent={w11}; opreturn 0x01 commitment={c01}")
rec("L-18 Step 2a/2b precedence", "FIXED" if s2a and s2b and vec and vec[0]["expected_refusal"] == "WIRE_SIZE" else "OPEN", f"2a byte-level list={s2a}; 2b 'even if trailing bytes'={s2b}; vector neg-trailing-depth-17-wire-size={vec[0]['expected_refusal'] if vec else None}")
# H-7 (policy-apply order) single-row check (two-fault probe in scratch/probe_policy_apply.py)
pa = c["d23-fix14-m21-policy-apply-wrong-statement-kind-refuse"]
s03 = (ROOT / "spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8").splitlines()
t7 = "discriminated strictly BEFORE reading kind-specific `subject.host_id`" in s03[192]
rec("H-7 policy-apply order", "FIXED" if t7 and H.run(pa) == H.expected(pa) else "OPEN", f"SPEC-03:193 order (1) issuer (2) kind (3) host (4) ids stated={t7}; row -> {H.run(pa)}")
