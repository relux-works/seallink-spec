#!/usr/bin/env python3
"""PoC: the project's OWN pre-`v1.0.0-rc1` freeze gate is not met at the audited commit.

Evidence gathered mechanically from the tree (no network, read-only):
  1. OPEN-QUESTIONS.md ("Pre-v1.0.0-rc1 Blind Dual-Impl Gate") and decisions/ADR-037 §Decision 1 require,
     BEFORE freezing rc1, a blind clean-room Rust/Go verifier built only from spec/, schemas/, registry/ and
     vectors/RUNNERS.md that passes 100% of vectors/*.json plus the live nc28.0 traces.
  2. SPEC-00 §5.1 / CONFORMANCE.md §4 define the maturity ladder prose -> vectors -> dual-impl -> chain-tested.
     Every normative SPEC/PROFILE header still declares `prose` or `vectors` maturity (none `dual-impl`).
  3. git ls-files contains no non-Python verifier implementation and no dual-impl result artifact.
  4. OPEN-QUESTIONS.md §2 is titled "Provisional Numeric Constants (Subject to Empirical Calibration Before
     Freeze)" and still lists constants as provisional (only OQ-012 says `decided`).

Usage: python3 poc_rc1_gate_unmet.py --repo <checkout of 4522c4b>
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
    repo = Path(ap.parse_args().repo)
    oq = (repo / "OPEN-QUESTIONS.md").read_text(encoding="utf-8")
    adr = next((repo / "decisions").glob("ADR-037-*.md")).read_text(encoding="utf-8")
    gate = re.search(r"\*\*Pre-`v1\.0\.0-rc1` Blind Dual-Impl Gate:\*\*(.+)", oq)
    print("OPEN-QUESTIONS.md gate:", (gate.group(1).strip()[:260] + " ...") if gate else "NOT FOUND")
    adr_gate = re.search(r"Freezing `v1\.0\.0-rc1` explicitly requires ([^.]+)", adr)
    print("ADR-037 gate:", adr_gate.group(0)[:200] if adr_gate else "NOT FOUND")

    docs = sorted((repo / "spec").glob("SPEC-*.md")) + [repo / "profiles" / f"PROFILE-{p}-v1.md" for p in ("mail", "agent", "artifact")]
    levels = {}
    for d in docs:
        m = re.search(r"\*\*Evidence / Maturity:\*\* `([a-z-]+)`", d.read_text(encoding="utf-8"))
        levels[d.name] = m.group(1) if m else "?"
    print("declared maturity:", levels)
    dual = [k for k, v in levels.items() if v in ("dual-impl", "chain-tested")]

    files = subprocess.run(["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True).stdout.split()
    impl = [f for f in files if f.endswith((".rs", ".go", ".ts", "Cargo.toml", "go.mod"))]
    print("non-Python implementation files tracked at this commit:", impl or "none")

    sec2 = oq.split("## 2. Provisional Numeric Constants", 1)[1].split("## 3.", 1)[0] if "## 2. Provisional Numeric Constants" in oq else ""
    rows = [ln for ln in sec2.splitlines() if ln.startswith("| `OQ-")]
    provisional = [ln.split("|")[1].strip() + " " + ln.split("|")[3].strip() for ln in rows if "decided" not in ln]
    print("section-2 heading:", re.search(r"## 2\. Provisional Numeric Constants[^\n]*", oq).group(0) if sec2 else None)
    print("still-provisional constants:", provisional)
    open_items = re.findall(r"\| `(OQ-\d{3})` \| [^|]+ \| `open`", oq)
    print("open OQ items in §1:", open_items)

    unmet = (gate is not None) and not dual and not impl
    print("RESULT: " + ("CONFIRMED the self-declared pre-rc1 blind dual-impl gate is unmet at this commit "
                        f"(0/{len(levels)} docs beyond `vectors`, no clean-room implementation/result tracked; "
                        f"{len(provisional)} constants still provisional)" if unmet else "NOT CONFIRMED"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
