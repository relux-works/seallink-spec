#!/usr/bin/env python3
"""Port of draft.19 seed custody/poc_low_custody_doc_drift.py (CUSTODY-13 / L-11) to the draft.20 tree.
The draft.19 script crashed on draft.20 only because ADR-021 was renamed; this port locates files by glob and
text by content (not line numbers) and re-checks the five original items:
 L1 ADR-021 '>= 2 continuation outputs failing closed' vs reference (burn + admit)
 L2 ADR-021 file name says '80-byte'
 L3 origin_bundle key lists (SPEC-04 §2.1(1) vs RUNNERS §3.1 vs reference: name_binding_txid, guardian_assents, card,
    pending_recovery_binding)
 L4 origin_status vector ids that state the opposite of their expectation
 L5 harness max_history_steps default (build_security_suite.py) vs RUNNERS.md
Prints per-item STILL OPEN / FIXED and ends with a summary line. Read-only.
"""
from __future__ import annotations
import argparse, copy, glob, json, re, sys
from pathlib import Path

def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")

ap = argparse.ArgumentParser(); ap.add_argument("--repo"); a = ap.parse_args()
REPO = Path(a.repo).resolve() if a.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
adr_path = Path(sorted(glob.glob(str(REPO / "decisions" / "ADR-021-*.md")))[0])
adr = adr_path.read_text(encoding="utf-8")
spec04 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
runners = (REPO / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
status = {}

# L1
cid = "d17-mut-0x0c-unknown-two-cont-outputs-refuse"
if cid in cases:
    inp = cases[cid]["inputs"]
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    ref = ("ADMIT" if err is None else err, st.get("recovery_burned") if isinstance(st, dict) else None)
else:
    ref = ("<vector id gone>", None)
stale = "continuation outputs failing closed" in adr
burn_text = re.search(r"`>= 2` continuation outputs[^.]*burn only `recovery_seal`", adr) is not None
print(f"L1 ADR-021 still says 'failing closed': {stale}; ADR-021 now says '>= 2 continuation outputs ... burn only recovery_seal': {burn_text}; reference on {cid}: {ref}")
status["L1"] = "STILL OPEN" if stale else ("FIXED" if burn_text and ref == ("ADMIT", True) else "CHECK")

# L2
print(f"L2 ADR-021 file name: {adr_path.name}")
status["L2"] = "STILL OPEN" if "80-byte" in adr_path.name else "FIXED"

# L3
m = re.search(r"carrying `\{([^}]*)\}`", spec04)
keys = [k.strip().rstrip("?") for k in m.group(1).split(",")] if m else []
sec31 = runners[runners.find("### 3.1"):runners.find("### 3.2")]
src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
base_id = "d19-dec3c-trusted-origin-pin-valid-from-height-exact-admit"
got_base = got_missing = None
if base_id in cases:
    c2 = copy.deepcopy(cases[base_id]); c2["inputs"]["origin_bundle"].pop("name_binding_txid", None)
    got_base, got_missing = bss.execute_security_case(cases[base_id]), bss.execute_security_case(c2)
prb_code = 'pending_recovery_binding' in src
prb_doc = 'pending_recovery_binding' in runners or 'pending_recovery_binding' in spec04
print(f"L3 SPEC-04 origin_bundle key list: {keys}")
print(f"   name_binding_txid in SPEC-04 list: {'name_binding_txid' in keys}; guardian_assents: {'guardian_assents' in keys}; "
      f"RUNNERS §3.1 mentions card: {'card' in sec31}; name_binding_txid: {'name_binding_txid' in sec31}")
print(f"   bundle without name_binding_txid -> {got_missing} (with it: {got_base}); pending_recovery_binding read by code: {prb_code}, documented: {prb_doc}")
l3_open = (("name_binding_txid" not in keys) and got_missing == ("REFUSE", "ORIGIN_BINDING_INVALID")) or (prb_code and not prb_doc)
status["L3"] = "STILL OPEN" if l3_open else "FIXED"

# L4
odd = []
for cid2, cc in cases.items():
    if cc["runner"] != "origin_status":
        continue
    ev, er = cc["expected_verdict"], cc.get("expected_refusal")
    if (cid2.endswith("-burned") or "-burns" in cid2) and ev == "REFUSE":
        odd.append((cid2, ev, er))
    elif cid2.endswith("-admit") and ev == "REFUSE":
        odd.append((cid2, ev, er))
    elif cid2.endswith("-incomplete") and (ev != "REFUSE" or er != "ORIGIN_STATUS_INCOMPLETE"):
        odd.append((cid2, ev, er))
print(f"L4 origin_status vector ids contradicting their expectation: {len(odd)}")
for o in odd:
    print("     ", o)
status["L4"] = "STILL OPEN" if odd else "FIXED"

# L5
harness = (REPO / "tools" / "build_security_suite.py").read_text(encoding="utf-8")
hm = re.search(r'inp\.get\("max_history_steps",\s*(\d+)\)', harness)
rm = re.search(r"max_history_steps[^\n]{0,200}?`(\d{3,6})`", runners)
print(f"L5 harness default max_history_steps: {hm.group(1) if hm else None}; RUNNERS.md documents: {rm.group(1) if rm else None}; Tier1Verifier() default: {sv.Tier1Verifier().max_history_steps}")
status["L5"] = "STILL OPEN" if (hm and rm and hm.group(1) != rm.group(1)) else "FIXED"

print("\nper-item:", status)
still = [k for k, s in status.items() if s == "STILL OPEN"]
if still:
    print(f"CONFIRMED: draft.19 custody doc-drift items still open on this tree: {still} (fixed: {[k for k, s in status.items() if s == 'FIXED']})")
    sys.exit(0)
print(f"NOT REPRODUCED: all five draft.19 custody doc-drift items fixed on this tree ({status})")
sys.exit(1)
