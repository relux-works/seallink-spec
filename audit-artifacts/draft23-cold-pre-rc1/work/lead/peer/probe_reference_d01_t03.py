#!/usr/bin/env python3
"""Lead reference probes (draft.23) for slice findings D-01 (lineage sighash metadata vs witness) and T-01/T-03
(slice T synthetic Tier-2 pages). Drives tools/build_security_suite.execute_security_case exactly as speclint does.
Usage (repo root): python probe_reference_d01_t03.py .
"""
import copy, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ref_probe_lib as rp

print("== D-01: lineage prev_input.sighash_bytes vs materialized witness ==")
d01 = {}
for cid in ("d12-h1-non-sighash-all-0x13-inert-admit", "d19-mc3-v13-t-offer-non-owner-authored-rejected"):
    c = rp.cases()[cid]
    pub = rp.run(c)
    hits = []
    def flip(cc, hits=hits):
        for nm, lin in cc["inputs"]["chain"].get("names", {}).items():
            for u in lin.get("updates", []):
                pi = u.get("prev_input")
                if isinstance(pi, dict) and pi.get("sighash_bytes") not in (None, [1]) and pi.get("sighash_bytes") != []:
                    hits.append((nm, u.get("txid", "")[:8], pi.get("sighash_bytes")))
                    pi["sighash_bytes"] = [1]
    r_flip = rp.variant(cid, flip)
    d01[cid] = (pub, r_flip, hits)
    print(f"{cid}: expected {c['expected_verdict']} {c.get('expected_refusal')} | published -> {pub} | lineage sighash_bytes:=[1] on {hits} -> {r_flip}")

print("== T-01 / T-03: slice T synthetic Tier-2 pages through the reference ==")
syn = json.load(open(rp.ROOT / "audit-artifacts/draft23-cold-pre-rc1/work/T-names-tier2-artifact/synthetic_cases.json"))
t = {}
for c in syn:
    r = rp.bss.execute_security_case(copy.deepcopy(c), require_jsonschema=True)
    t[c["id"]] = r
    print(f"{c['id']}: note-expected {c.get('expected_verdict')} {c.get('expected_refusal')} | reference -> {r}")

d01_conf = all(v[0] != v[1] for v in d01.values())
t03_conf = t.get("slice-t-T03-segwit-firstupdate-0x15-honest", ("",))[0] == "REFUSE" and t.get("slice-t-T03-segwit-firstupdate-0x15-witness-stripped", ("",))[0] != "REFUSE"
print(f"D-01 reference outcome driven by lineage metadata (flip changes verdict): {d01_conf}")
print(f"T-03 reference admits the witness-stripped page while refusing the honest one: {t03_conf}")
print("RESULT:", "CONFIRMED" if (d01_conf or t03_conf) else "NOT-CONFIRMED", f"(D-01={d01_conf}, T-03={t03_conf})")
sys.exit(0 if (d01_conf or t03_conf) else 1)
