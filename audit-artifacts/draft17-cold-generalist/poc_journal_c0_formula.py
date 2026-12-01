#!/usr/bin/env python3
"""PoC: FencedJournal c(0) has three mutually incompatible normative definitions.

SPEC-06 §6 (normative prose, spec/SPEC-06-grants-and-delegation.md:199):
    c(0) = H_tag("seallink-journal/1", journal_id_32B || UTF8(network) || 0x00 || genesis_32B)
vectors/RUNNERS.md:70 and :210 (clean-room runner contract) + CHANGELOG draft.17:
    c(0) = SHA256("seallink/journal-init/v1" || journal_id_32B || network_utf8 || genesis_32B)
tools/seallink_ref.py:171 (reference code, which generated vectors/wire-jcs-and-hashes.json):
    c(0) = H_tag("seallink-journal/1", journal_id_32B || genesis_32B || UTF8(network))

Only the reference-code formula reproduces the published golden vector
`journal_commit_vectors.c0`. A clean-room port written "solely from spec/, schemas/,
registry/, and vectors/RUNNERS.md" (OPEN-QUESTIONS.md pre-rc1 gate) cannot match it.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_journal_c0_formula.py
"""
import hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def H_tag(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

v = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text())["journal_commit_vectors"]
jid, gen, net = bytes.fromhex(v["journal_id"]), bytes.fromhex(v["genesis"]), v["network"].encode()
want = v["c0"]

cands = {
    "SPEC-06 §6 prose   H_tag(jid||net||0x00||gen)": H_tag("seallink-journal/1", jid + net + b"\x00" + gen).hex(),
    "RUNNERS.md/CHANGELOG SHA256(pfx||jid||net||gen)": hashlib.sha256(b"seallink/journal-init/v1" + jid + net + gen).hexdigest(),
    "seallink_ref.py:171 H_tag(jid||gen||net)":        H_tag("seallink-journal/1", jid + gen + net).hex(),
}
print(f"published vector c0 = {want}")
ok = []
for name, val in cands.items():
    match = val == want
    ok.append(match)
    print(f"  [{'MATCH' if match else 'MISMATCH'}] {name}: {val}")
spec_matches = ok[0]
print()
if not spec_matches:
    print("CONFIRMED: normative SPEC-06 §6 formula does NOT reproduce the golden vector; "
          "RUNNERS.md formula also does NOT; only the undocumented code formula does.")
    sys.exit(1)
print("not reproduced")
