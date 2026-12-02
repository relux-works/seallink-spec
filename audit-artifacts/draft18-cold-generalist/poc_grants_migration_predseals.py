#!/usr/bin/env python3
"""PoC: SPEC-07 §2.2 proof (a) "every seal in predecessor_grant_seals[] is verified confirmed spent"
is source-chosen and unbound to the holder: predecessor_grant_seals exists ONLY inside the
source-signed migration-fence statement; it is absent from seallink-migration/1 (the object the
holder assents to) and from migration-accept. A source that lists [] (or unrelated spent outpoints)
gets `activate` ADMITted while the holder's real predecessor grants stay live.
"""
import argparse
import copy
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402,F401
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
inv_schema = json.load(open(a.repo + "/schemas/invocation.schema.json"))
mig_fields = set(inv_schema["$defs"]["MigrationManifest"]["properties"]["payload"]["properties"])
print("seallink-migration/1 payload carries predecessor_grant_seals:", "predecessor_grant_seals" in mig_fields)

hits = []
for cid, c in cases.items():
    if c["runner"] != "migration" or c["expected_verdict"] != "ADMIT" or c["inputs"].get("mode", "activate") != "activate":
        continue
    fs = c["inputs"]["export_bundle"].get("fencing_statement")
    pgs = fs["payload"]["subject"].get("predecessor_grant_seals") if fs else None
    r = bss.execute_security_case(copy.deepcopy(c))
    print(f"{cid:58s} predecessor_grant_seals={pgs!r:4} -> {r}")
    if pgs == [] and r == ("ADMIT", None):
        hits.append(cid)

if hits and "predecessor_grant_seals" not in mig_fields:
    print("RESULT: CONFIRMED activate ADMITs with source-chosen empty predecessor_grant_seals (holder assent never covers the list): %d vectors" % len(hits))
else:
    print("RESULT: NOT CONFIRMED")
