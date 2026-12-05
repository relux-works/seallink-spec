#!/usr/bin/env python3
"""Verified-clean check (slice B): SPEC-01:126 / SPEC-04:71 / SPEC-05:41 '131072 B so up to 8 x 32-of-32
guardian_approvals[] fits cleanly ... with ~55 KiB payload headroom'. Builds schema-valid GuardianApprovals with 8 slots,
255-char guardian names, max revision digits, 32-of-32 SignatureSets; measures Restricted-JCS bytes."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import schema_errors, size, signature_set, name_str, OBJECT_TYPES
ga = [{"slot": i + 1, "revision": 9007199254740991, "guardian_name": name_str(255, "g%d" % i),
       "signatures": signature_set("guardian%d" % i, 32)} for i in range(8)]
errs = schema_errors(ga, target="schemas/common.schema.json#/$defs/GuardianApprovals")
n = size({"guardian_approvals": ga}) - 2
caps = {t: OBJECT_TYPES[t]["max_bytes"] for t in ("seallink-grant/1", "seallink-assent/1", "seallink-statement/1", "seallink-termination/1")}
print(f"8x32-of-32 guardian_approvals member = {n} B (schema_valid={not errs}); caps={caps}")
for t, c in caps.items():
    print(f"  {t}: payload headroom = {c - n - 14} B = {(c - n - 14) / 1024:.1f} KiB")
ok = not errs and all(c - n > 50 * 1024 for c in caps.values())
print("RESULT: " + ("NOT-CONFIRMED -- 8x32-of-32 approvals fit with >= 50 KiB payload headroom" if ok else "CONFIRMED -- headroom claim fails"))
raise SystemExit(1 if ok else 0)
