#!/usr/bin/env python3
"""PoC (DOC-01): the ratified decision identifiers D18-DEC-5 and D18-DEC-7 denote different decisions in
CHANGELOG.md vs README.md / release notes vs ADRs, so traceability from vectors/ADRs to "ratified decisions"
is ambiguous. Run from repo root.
"""
import re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]

def ctx(path, dec):
    out = []
    for i, line in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines(), 1):
        for m in re.finditer(re.escape(dec), line):
            out.append((i, re.sub(r"\s+", " ", line[max(0, m.start() - 95):m.start()]).strip("`[ (\\")))
    return out

meaning = {}
for dec in ("D18-DEC-5", "D18-DEC-7"):
    ch = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"\*\*`" + dec + r"` \(([^)]*)\)", ch)
    meaning[(dec, "CHANGELOG.md")] = (ch[:m.start()].count("\n") + 1, m.group(1))
    for f in ("README.md", ".github/workflows/release.yml", "decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md",
              "decisions/ADR-025-script-derived-termination-and-ward-assent-anchoring.md",
              "decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md"):
        hits = [(ln, c) for ln, c in ctx(f, dec) if c and not c.endswith(("D18-DEC-1", "D18-DEC-1`–", "D18-DEC-1–"))]
        if hits:
            meaning[(dec, f)] = (hits[-1][0], " | ".join(c[-95:] for _, c in hits))
for (dec, f), (ln, txt) in sorted(meaning.items()):
    print(f"{dec}  {f}:{ln}\n      ... {txt}")

d5 = {f: t for (d, f), (_, t) in meaning.items() if d == "D18-DEC-5"}
d7 = {f: t for (d, f), (_, t) in meaning.items() if d == "D18-DEC-7"}
conflict5 = "NameValue" in d5.get("CHANGELOG.md", "") and "registration_height" in d5.get("README.md", "")
conflict7 = "verify_log_checkpoint" in d7.get("CHANGELOG.md", "") and "MTP(11)" in d7.get("README.md", "") and \
            any("active_guardians" in t or "0x0c" in t for f, t in d7.items() if "ADR-021" in f)
if conflict5 and conflict7:
    print("CONFIRMED: D18-DEC-5 means 'closed NameValue schema' (CHANGELOG) vs 'Tier-2 Page-1 bridge/registration_height' (README, release notes, ADR-027); "
          "D18-DEC-7 means '0x14 predecessor re-auth' (CHANGELOG) vs 'MTP(11) assent freshness' (README, release notes, ADR-025) vs '0x10/0x0c recovery' (ADR-021)")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
