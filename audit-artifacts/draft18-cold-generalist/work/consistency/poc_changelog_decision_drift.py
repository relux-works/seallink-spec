#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): the draft.18 "ratified decisions" are described inconsistently.

(a) Hash-preimage drift. CHANGELOG.md:10 (top entry, D18-DEC-1) states the ratified FencedJournal formulas as
      c(0) = H_tag("seallink-journal-init/1", UTF8(jid) || 0x00 || UTF8(network) || 0x00 || raw32(genesis))
      c(k) = H_tag("seallink-journal/1", c(k-1) || uint64_be(k) || JCS(entry_k))
    and places them in "SPEC-01 §4.2, SPEC-06 §7". The normative text (spec/SPEC-06-grants-and-delegation.md:199-203,
    §6), vectors/RUNNERS.md:70/224, ADR-031 and vectors/wire-jcs-and-hashes.json `journal_commit_vectors` all use
      c(0) = H_tag("seallink-journal-init/1", JCS({"genesis","journal_id","network"}))
      c(n) = H_tag("seallink-journal-step/1", c(n-1)_32B || JCS(entry_n)).
    This PoC recomputes the golden vectors with stdlib hashlib under both definitions.
(b) Decision-ID drift. CHANGELOG.md:14 defines D18-DEC-5 = "Closed NameValue Schema" and CHANGELOG.md:16
    D18-DEC-7 = "0x14 verify_log_checkpoint predecessor re-authentication", but README.md:88, ADR-027 and the
    vector notes use D18-DEC-5 for the Tier-2 Page-1 pre-registration bridge, README.md:88 uses D18-DEC-7 for
    MTP(11) assent freshness, and ADR-021/ADR-025 split it into D18-DEC-7A / D18-DEC-7B.

Fix: replace the CHANGELOG D18-DEC-1 formulas with the SPEC-06 §6 text (and fix the section refs); publish one
authoritative D18-DEC-1..7 table (decisions/README.md) and align CHANGELOG/README/ADR/vector notes to it.
"""
import glob
import hashlib
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)


def h_tag(tag: str, msg: bytes) -> str:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).hexdigest()


def jcs(o) -> bytes:  # ASCII-only objects: RFC 8785 == sorted compact JSON
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def main() -> int:
    cl = open("CHANGELOG.md", encoding="utf-8").read().splitlines()
    dec1 = next(i for i, ln in enumerate(cl, 1) if "`D18-DEC-1` (Symmetric BIP-340 Tagged" in ln)
    print(f"CHANGELOG.md:{dec1}: {cl[dec1 - 1][cl[dec1 - 1].index('(`H_tag'):][:260]}")
    jv = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))["journal_commit_vectors"]
    spec_c0 = h_tag("seallink-journal-init/1", jcs({"genesis": jv["genesis"], "journal_id": jv["journal_id"],
                                                    "network": jv["network"]}))
    cl_c0 = h_tag("seallink-journal-init/1", jv["journal_id"].encode() + b"\x00" + jv["network"].encode()
                  + b"\x00" + bytes.fromhex(jv["genesis"]))
    print(f"golden c0={jv['c0']}\n  SPEC-06 §6 formula -> {spec_c0} match={spec_c0 == jv['c0']}\n"
          f"  CHANGELOG formula  -> {cl_c0} match={cl_c0 == jv['c0']}")
    spec_ok, cl_ok = [spec_c0 == jv["c0"]], [cl_c0 == jv["c0"]]
    prev = jv["c0"]
    for k, st in enumerate(jv["steps"], 1):
        a = h_tag("seallink-journal-step/1", bytes.fromhex(prev) + jcs(st["entry"]))
        b = h_tag("seallink-journal/1", bytes.fromhex(prev) + k.to_bytes(8, "big") + jcs(st["entry"]))
        print(f"  {st['id']}: golden={st['c_after'][:16]}.. spec={a == st['c_after']} changelog={b == st['c_after']}")
        spec_ok.append(a == st["c_after"])
        cl_ok.append(b == st["c_after"])
        prev = st["c_after"]
    s06 = open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
    print(f"SPEC-06 contains 'seallink-journal-step/1': {'seallink-journal-step/1' in s06}; "
          f"contains 'uint64_be(k)': {'uint64_be(k)' in s06}")

    # (b) decision IDs
    print("decision-ID usage:")
    defs = {}
    for f in ["CHANGELOG.md", "README.md"] + sorted(glob.glob("decisions/ADR-*.md")):
        lines = open(f, encoding="utf-8").read().splitlines()
        if f == "CHANGELOG.md":
            lines = lines[:22]
        for i, ln in enumerate(lines, 1):
            for m in re.finditer(r"D18-DEC-(5|7[AB]?)\b`?\)?", ln):
                ctx = ln[max(0, m.start() - 70):m.end() + 40].replace("\n", " ")
                defs.setdefault(m.group(1), []).append(f"{f}:{i}: ...{ctx}...")
    for k in sorted(defs):
        for s in defs[k][:4]:
            print(f"  D18-DEC-{k}: {s}")
    readme = open("README.md", encoding="utf-8").read()
    drift = ("Closed `NameValue` Schema" in cl[13] and "`D18-DEC-5`" in cl[13]
             and "registration_height` cursor `D18-DEC-5`" in readme
             and "MTP(11)` assent freshness `D18-DEC-7`" in readme
             and "Predecessor Re-Authentication" in cl[15])
    print(f"CHANGELOG.md:14 vs README.md:88 D18-DEC-5/D18-DEC-7 meanings differ: {drift}")
    if all(spec_ok) and not any(cl_ok) and drift:
        print("CONFIRMED: CHANGELOG D18-DEC-1 journal formula does not reproduce the normative golden vectors, and "
              "D18-DEC-5/-7 name different decisions in CHANGELOG vs README/ADRs")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
