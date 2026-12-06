#!/usr/bin/env python3
"""PoC (slice H, LOW; draft.22 L-12 carried over, re-run on draft.23 945e99c): SPEC-01 descriptive lists out of sync
with the schemas/registries they summarise (anchors: SPEC-01:35 SL-WIRE-008, :47 SL-WIRE-011; card.schema.json:68).

 a. SL-WIRE-008 (spec/SPEC-01-wire-and-crypto.md:35): uint64_str is "Used for monetary amounts, costs, token counts,
    byte sizes, quota ceilings, and range bounds" and SL-WIRE-009 says a uint53 where uint64_str is required MUST
    refuse WIRE_MEMBER. card.schema.json#/$defs/AvatarRef.bytes is a JSON integer (uint53) -- a byte size encoded
    as uint53 -- while every other byte size (MailReadResult.size_bytes, MailSendArgs.size_bytes,
    MigrationInventory.items[].size_bytes, AgentToolArgs.max_output_bytes, ...) is Uint64Str. A sender following the
    prose ("bytes":"1234") is refused WIRE_MEMBER;
 b. SL-WIRE-011 (SPEC-01:47) lists content_addr anchoring actions as (0x04, 0x09, 0x0d, 0x0f, 0x11, 0x12, 0x14);
    0x01/0x02 also commit content_addr(seallink-assent/1) (SPEC-05:59, registry/opreturn-actions.json descriptions),
    and the machine-readable `commitment` field of 0x01/0x02 omits that alternative.
RESULT: CONFIRMED iff both drifts are observed.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import read_text, load_json, validator, schema_docs, write_json, LOGDIR, result

s01 = read_text("spec/SPEC-01-wire-and-crypto.md")
assert "byte sizes, quota ceilings, and range bounds" in s01
av = {"sha256": "ab" * 32, "mime": "image/png", "locators": ["https://avatars.example.org/a.png"]}
v = validator("schemas/card.schema.json#/$defs/AvatarRef")
as_str = v.is_valid(dict(av, bytes="1234"))
as_int = v.is_valid(dict(av, bytes=1234))
other = []
for rel, d in schema_docs().items():
    def walk(n, path):
        if isinstance(n, dict):
            for k, val in (n.get("properties") or {}).items():
                if isinstance(val, dict) and re.search(r"bytes$", k):
                    other.append((rel.split("/")[-1], "/".join(path + [k]), val.get("$ref", val.get("type"))))
            for k, val in n.items():
                walk(val, path + [str(k)])
        elif isinstance(n, list):
            for i, val in enumerate(n):
                walk(val, path + [str(i)])
    if not rel.endswith("runner-contract.schema.json"):
        walk(d, [])
print(f"a. AvatarRef.bytes as uint64_str '1234' valid={as_str}; as uint53 1234 valid={as_int}")
for o in other:
    print(f"   byte-size field {o[0]}:{o[1][-60:]} -> {o[2]}")
a_ok = (not as_str) and as_int and any("Uint64Str" in str(o[2]) for o in other)

m = re.search(r"signed-form anchoring \(([^)]*)\)", s01)
listed = re.findall(r"`(0x[0-9a-f]{2})`", m.group(1))
ops = {a["code"]: a for a in load_json("registry/opreturn-actions.json")["actions"]}
assent = [c for c, a in ops.items() if "content_addr(seallink-assent/1)" in a["description"]]
s05 = read_text("spec/SPEC-05-contracts-and-credentials.md")
s05_ok = "`content_addr(assent/1)`" in s05
print(f"b. SL-WIRE-011 content_addr anchors {listed}; registry descriptions also commit content_addr(assent) on {assent}; "
      f"SPEC-05 states 0x01/0x02 commit content_addr(assent/1): {s05_ok}; machine `commitment` fields: "
      f"{ {c: ops[c]['commitment'] for c in assent} }")
b_ok = bool(assent) and not set(assent) & set(listed) and s05_ok and all("assent" not in ops[c]["commitment"] for c in assent)
write_json(os.path.join(LOGDIR, "poc_wire_prose_registry_drift.json"), {"a": a_ok, "b": b_ok, "byte_size_fields": other})
result(a_ok and b_ok, "AvatarRef.bytes uint53 vs SL-WIRE-008 byte sizes; SL-WIRE-011 anchor list omits 0x01/0x02 assent")
