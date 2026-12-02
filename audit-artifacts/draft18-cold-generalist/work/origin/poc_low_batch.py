#!/usr/bin/env python3
"""PoC batch for LOW findings (editorial / unpinned-but-vector-defined / metadata).

L1  Recovery Seal State Transition Table (SPEC-04 §6) has no row for a spend of the successor recovery seal while
    `pending_recovery(B_{k+1})` is open; behaviour exists only in vector d17-b03 (burn recovery, still promote B_{k+1}).
L2  `origin_bundle` field list in SPEC-04 §2.1(1) omits `name_binding_txid` and `guardian_assents`, both required by the reference
    (missing name_binding_txid -> ORIGIN_BINDING_INVALID; missing guardian assent -> slot never activates) and listed in RUNNERS.md §3.1.
L3  registry RECOVERY_FORBIDDEN is `retryable: false` although SPEC-04 uses it for the transient [h_rec, h_rec+delay) / 0x13 windows.
L4  `subject_initial_key` is REQUIRED in schemas/origin.schema.json and "identifies the subject" in prose, but no rule ever uses it.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_low_batch.py
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
runners = Path("vectors/RUNNERS.md").read_text(encoding="utf-8")
results = {}

# L1 ---------------------------------------------------------------------------------------------
sec = spec04.split("#### Recovery Seal State Transition Table", 1)[1].split("### 6.1", 1)[0]
rows = [ln for ln in sec.splitlines() if ln.startswith("| `")]
pending_rows = [r for r in rows if r.startswith("| `pending_recovery")]
pending_spend_rows = [r for r in pending_rows if "spend" in r.lower() and "recovery_seal" in r]
vec = json.loads(Path("vectors/security-conformance.json").read_text())
c = next(x for x in vec["cases"] if x["id"] == "d17-b03-concurrent-0x0c-while-pending-burns-recovery")
inp = copy.deepcopy(c["inputs"])
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                     trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
print(f"[L1] table rows starting in pending_recovery: {len(pending_rows)}; of which cover a recovery_seal spend: {len(pending_spend_rows)}")
print(f"[L1] vector {c['id']} -> expected {c['expected_verdict']}; reference: err={err} recovery_burned={st.get('recovery_burned')} "
      f"active={st['binding']['name']} events={[e.get('outcome') for e in st.get('recovery_events', [])]}")
results["L1"] = (len(pending_spend_rows) == 0 and err is None and st.get("recovery_burned") is True and st["binding"]["name"] == "id/d17-b03-b2")

# L2 ---------------------------------------------------------------------------------------------
m = re.search(r"carrying `\{([^}]*)\}`", spec04)
prose_fields = [f.strip().rstrip("?") for f in m.group(1).split(",")]
print("[L2] SPEC-04 §2.1(1) origin_bundle fields:", prose_fields)
print("[L2] RUNNERS.md lists name_binding_txid / guardian_assents:", "`name_binding_txid`" in runners, "/", "`guardian_assents[]`" in runners)
of = rm._base_origin_fixture()
b = {"chain": of["chain"], "origin_bundle": copy.deepcopy(of["origin_bundle"]), "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}
b["origin_bundle"].pop("name_binding_txid")
r_nb = bss.execute_security_case({"runner": "origin_status", "inputs": copy.deepcopy(b)})
b2 = {"chain": of["chain"], "origin_bundle": copy.deepcopy(of["origin_bundle"]), "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"],
      "expect_slot_states": {"1": "active"}}
b2["origin_bundle"].pop("guardian_assents")
r_ga = bss.execute_security_case({"runner": "origin_status", "inputs": copy.deepcopy(b2)})
print(f"[L2] reference without name_binding_txid -> {r_nb}; without guardian_assents (expect slot 1 active) -> {r_ga}")
results["L2"] = ("name_binding_txid" not in prose_fields and "guardian_assents" not in prose_fields
                 and r_nb == ("REFUSE", "ORIGIN_BINDING_INVALID") and r_ga[0] == "REFUSE" and "SLOT_STATE_MISMATCH:1" in str(r_ga[1]))

# L3 ---------------------------------------------------------------------------------------------
rc = {x["code"]: x for x in json.loads(Path("registry/refusal-codes.json").read_text())["codes"]}
rf = rc["RECOVERY_FORBIDDEN"]
transient_uses = ["During `[h_rec, h_rec + delay_blocks)`, the previous binding stops admitting and the new binding sits in `pending_delay` (`RECOVERY_FORBIDDEN`",
                  "During `[h_13, h_13 + D)`, both `B_1` and `b2_reg` **ALWAYS refuse `RECOVERY_FORBIDDEN`**"]
print(f"[L3] RECOVERY_FORBIDDEN retryable={rf['retryable']} description={rf['description']!r}; transient uses present in SPEC-04:",
      [u[:40] + "..." for u in transient_uses if u in spec04])
results["L3"] = rf["retryable"] is False and all(u in spec04 for u in transient_uses)

# L4 ---------------------------------------------------------------------------------------------
osch = json.loads(Path("schemas/origin.schema.json").read_text())
req = "subject_initial_key" in osch["properties"]["payload"]["required"]
uses = [ln.strip()[:120] for ln in Path("tools/seallink_verifier.py").read_text().splitlines()
        if "subject_initial_key" in ln and not ln.strip().startswith('"subject_initial_key"')]
spec_mentions = sum(Path(p).read_text().count("subject_initial_key") for p in Path("spec").glob("*.md"))
print(f"[L4] subject_initial_key required by schema: {req}; spec mentions: {spec_mentions}; non-fixture verifier uses: {uses}")
results["L4"] = req and spec_mentions == 1 and all("_XONLY_KEY_FIELDS" in u for u in uses)

print("[summary]", results)
if all(results.values()):
    print("CONFIRMED: L1 recovery-table gap (vector-only rule), L2 origin_bundle field list incomplete, L3 RECOVERY_FORBIDDEN mis-flagged "
          "non-retryable, L4 subject_initial_key required but semantically unused")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
