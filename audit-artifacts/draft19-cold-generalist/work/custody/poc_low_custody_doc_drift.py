#!/usr/bin/env python3
"""CUSTODY-11 (LOW) — editorial / documentation drift in the custody slice, checked mechanically.

 L1  ADR-021 line 35: an unknown-preimage 0x0c "with >= 2 continuation outputs failing closed"; normative prose
     (SPEC-04 lines 208, 226), reference and vectors: continuation count != 1 burns recovery and B_k keeps
     admitting (ADMIT + recovery_burned).
 L2  ADR-021 file name still says "80-byte" (title, registry and SPEC-02 say 82 bytes).
 L3  SPEC-04 §2.1(1) (line 35) enumerates the `origin_bundle` keys without `name_binding_txid` and
     `guardian_assents`; the reference refuses ORIGIN_BINDING_INVALID when `name_binding_txid` is missing.
     RUNNERS.md §3.1 lists both but omits `card`; the reference additionally consumes an undocumented
     `pending_recovery_binding` key.
 L4  Vector ids that state the opposite of their expected verdict (ids are stable, but mislead reviewers):
     `...-burned` / `...-burns...` ids expecting REFUSE ORIGIN_BINDING_INVALID, `...-admit` ids expecting REFUSE,
     `...-incomplete` ids expecting ADMIT or RECOVERY_FORBIDDEN.
 L5  The conformance harness instantiates the verifier with `max_history_steps = 4096` by default while
     RUNNERS.md line 40 documents 16384 (no published vector is long enough to notice).

Citations (tag v1.0.0-draft.19): decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md:35,
spec/SPEC-04-origin-and-guardianship.md:35,208,226, vectors/RUNNERS.md:40,88-97,
tools/seallink_verifier.py:5215-5223,5511-5512, tools/build_security_suite.py:76.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    adr_path = REPO / "decisions" / "ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md"
    adr = adr_path.read_text(encoding="utf-8").splitlines()
    spec04 = (REPO / "spec" / "SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8").splitlines()
    runners = (REPO / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()
    ok = True

    # L1
    c = cases["d17-mut-0x0c-unknown-two-cont-outputs-refuse"]
    inp = c["inputs"]
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    l1 = "`>= 2` continuation outputs failing closed" in adr[34] and err is None and st["recovery_burned"] is True
    print("L1 ADR-021:35 says '>= 2 continuation outputs failing closed'; reference on d17-mut-0x0c-unknown-two-cont-outputs-refuse:",
          "ADMIT" if err is None else err, "recovery_burned =", st["recovery_burned"] if st else None, "->", l1)
    ok = ok and l1

    # L2
    l2 = "80-byte" in adr_path.name and adr[0].startswith("# ADR-021: 82-Byte")
    print("L2 ADR file name:", adr_path.name, "| title:", adr[0][:60], "->", l2)
    ok = ok and l2

    # L3
    line35 = spec04[34]
    start = line35.index("carrying `{") + len("carrying `{")
    keys35 = [k.strip().rstrip("?") for k in line35[start:line35.index("}`", start)].split(",")]
    run_keys = " ".join(runners[87:97])
    base = cases["d19-dec3c-trusted-origin-pin-valid-from-height-exact-admit"]
    c2 = copy.deepcopy(base)
    c2["inputs"]["origin_bundle"].pop("name_binding_txid")
    got_base, got_missing = bss.execute_security_case(base), bss.execute_security_case(c2)
    src = (REPO / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
    l3 = (
        "name_binding_txid" not in keys35 and "guardian_assents" not in keys35 and "card" in keys35
        and "name_binding_txid" in run_keys and "guardian_assents" in run_keys and "`card`" not in run_keys
        and got_base[0].startswith("ADMIT") and got_missing == ("REFUSE", "ORIGIN_BINDING_INVALID")
        and 'origin_bundle.get("pending_recovery_binding")' in src and "pending_recovery_binding" not in " ".join(runners) and "pending_recovery_binding" not in " ".join(spec04)
    )
    print("L3 SPEC-04:35 bundle keys:", keys35)
    print("   bundle without name_binding_txid:", got_missing, "(with it:", got_base, ") | RUNNERS §3.1 lists name_binding_txid/guardian_assents but not card; `pending_recovery_binding` only in code ->", l3)
    ok = ok and l3

    # L4
    odd = []
    for cid, cc in cases.items():
        if cc["runner"] != "origin_status":
            continue
        ev, er = cc["expected_verdict"], cc["expected_refusal"]
        if (cid.endswith("-burned") or "-burns" in cid) and ev == "REFUSE":
            odd.append((cid, ev, er))
        elif cid.endswith("-admit") and ev == "REFUSE":
            odd.append((cid, ev, er))
        elif cid.endswith("-incomplete") and (ev != "REFUSE" or er != "ORIGIN_STATUS_INCOMPLETE"):
            odd.append((cid, ev, er))
    print("L4 origin_status vector ids contradicting their expectation:")
    for o in odd:
        print("     ", o)
    ok = ok and len(odd) >= 5

    # L5
    harness = (REPO / "tools" / "build_security_suite.py").read_text(encoding="utf-8").splitlines()[75]
    l5 = 'inp.get("max_history_steps", 4096)' in harness and "`16384`" in runners[39] and sv.Tier1Verifier().max_history_steps == 16384
    print("L5 build_security_suite.py:76:", harness.strip(), "| RUNNERS.md:40:", runners[39].strip()[:90], "| Tier1Verifier() default:", sv.Tier1Verifier().max_history_steps, "->", l5)
    ok = ok and l5

    print()
    if ok:
        print("CONFIRMED: five low-severity documentation/harness drifts in the custody slice (ADR-021 stale burn/fail-closed text and file name, origin_bundle key lists, misleading vector ids, harness history default 4096 vs documented 16384)")
        return 0
    print("NOT REPRODUCED: see flags above")
    return 1


if __name__ == "__main__":
    sys.exit(main())
