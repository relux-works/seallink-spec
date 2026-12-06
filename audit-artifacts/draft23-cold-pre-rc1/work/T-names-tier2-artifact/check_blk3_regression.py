#!/usr/bin/env python3
"""Regression check for draft.22 BLK-3 (`tip_value_validated` reset on ownership transfer).
Row: d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit.
 1. PROFILE:68/:71 still mandate the reset (verbatim fragments).
 2. Text-derived clean-room verifier (t2verify) on the draft.23 row -> verdict + computed next_cursor.
 3. draft.22 version of the row (git show 20750ef:vectors/security-conformance.json, read-only) -> its
    next_cursor.tip_value_validated, and the text-derived verdict on it.
 4. Canonical draft.23 NDJSON row.
Prints RESULT: CONFIRMED when BLK-3 is fixed in the text direction (draft.23 vector carries
tip_value_validated=false, text-derived ADMIT, draft.22 value refused TICKET_PROOF_INVALID)."""
import json, gzip, os, sys, subprocess, copy
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2verify as T
CID = "d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit"
prof = open("profiles/PROFILE-artifact-v1.md").read().split("\n")
a68 = "resets `tip_value_validated = false` whenever a non-owner-authored update renders the tip inert" in prof[67]
a71 = "setting `writer_verified = false` and `tip_value_validated = false` until a subsequent owner-authored `OP_NAME_UPDATE` restores" in prof[70]
print("PROFILE:68 reset rule present:", a68, "| PROFILE:71 transfer reset present:", a71)
c23 = [c for c in json.load(gzip.open(os.path.join(W, "tier2_cases.json.gz"), "rt")) if c["id"] == CID][0]
v, code, res = T.verify(c23["inputs"], c23["module"])
print("draft.23 row: page.next_cursor.tip_value_validated =", c23["inputs"]["page"]["next_cursor"]["tip_value_validated"],
      "| text-derived:", v, code, "computed tvv =", res["computed_next_cursor"]["tip_value_validated"],
      "trace owner_authored =", [t["owner_authored"] for t in res["trace"]])
raw = subprocess.run(["git", "show", "20750ef:vectors/security-conformance.json"], capture_output=True, check=True).stdout
c22 = [c for c in json.loads(raw)["cases"] if c["id"] == CID][0]
nc22 = c22["inputs"]["page"]["next_cursor"]
print("draft.22 row: page.next_cursor.tip_value_validated =", nc22["tip_value_validated"], "| custody_broken present:",
      "custody_broken" in nc22, "| expected", c22["expected_verdict"], "(draft.22 cursor lacks the now-mandatory custody_broken)")
var = copy.deepcopy(c23); var["inputs"]["page"]["next_cursor"]["tip_value_validated"] = nc22["tip_value_validated"]
v22, code22, res22 = T.verify(var["inputs"], var["module"])
print("draft.23 row with the draft.22 tip_value_validated value:", v22, code22, res22.get("why"))
can = None
for line in gzip.open(os.path.join(W, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz"), "rt"):
    r = json.loads(line)
    if r["id"] == CID: can = r
print("canonical draft.23 NDJSON:", can)
ok = (a68 and a71 and (v, code) == ("ADMIT", None) and c23["inputs"]["page"]["next_cursor"]["tip_value_validated"] is False
      and c22["inputs"]["page"]["next_cursor"]["tip_value_validated"] is True and (v22, code22) == ("REFUSE", "TICKET_PROOF_INVALID")
      and can and can["verdict"] == "ADMIT" and can["ok"])
print("RESULT: %s %s" % ("CONFIRMED" if ok else "NOT-CONFIRMED",
      "BLK-3 fixed in the text direction: vector now carries tip_value_validated=false (draft.22: true), text-derived ADMIT; the draft.22 cursor is refused TICKET_PROOF_INVALID"
      if ok else "BLK-3 regression state differs"))
sys.exit(0 if ok else 1)
