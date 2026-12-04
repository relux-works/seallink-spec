#!/usr/bin/env python3
"""PoC LEDGER-04: the consensus `max_name_history_entries = 16384` rule (D20-DEC-5) is not pinned by any vector.

Checks, against the published vectors and the reference:
  1. no vector in any suite expects the 16384 bound to refuse (Tier-1 `resolve_name` or Tier-2 `entries_seen`);
     the only bound vector (`bnd-name-history-exact-max-steps-admit`) is an ADMIT that lowers the bound through a
     `max_history_steps = 2` runner input although SPEC-02 §1.2 says the bound is "NOT an operator-configurable
     constructor knob";
  2. the reference does refuse an over-bound Tier-2 continuation (entries_seen 16384 + 1 update) -- behaviour exists
     but is unpinned;
  3. mutation: replacing the D20-DEC-5 non-retroactive count (`confirmed_height <= at_height` prefix) with a
     full-lineage count leaves every history-walking security vector green.
"""
from __future__ import annotations

import argparse
import copy
import inspect
import json
import sys
import textwrap
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("NOT REPRODUCED: repo root not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=None)
    args = ap.parse_args()
    repo = args.repo.resolve() if args.repo else find_repo(Path(__file__).resolve().parent)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_security_suite as bss  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    spec02 = (repo / "spec/SPEC-02-ledger-and-names.md").read_text().splitlines()
    for i, ln in enumerate(spec02, 1):
        k = ln.find("NOT an operator-configurable constructor knob")
        if k >= 0:
            print(f"spec/SPEC-02-ledger-and-names.md:{i}: ...{ln[k - 150:k + 260]}...")
    ok = True

    cases = []
    for p in sorted((repo / "vectors").glob("*.json")):
        try:
            d = json.load(open(p))
        except Exception:
            continue
        if isinstance(d, dict) and isinstance(d.get("cases"), list):
            cases += [(p.name, c) for c in d["cases"] if isinstance(c, dict)]
    print(f"(1) scanned {len(cases)} cases in vectors/*.json")
    knob = [(f, c["id"], c["inputs"].get("max_history_steps"), c["expected_verdict"]) for f, c in cases
            if isinstance(c.get("inputs"), dict) and "max_history_steps" in c["inputs"]]
    print(f"    cases setting max_history_steps: {knob}")
    t2_big = [c["id"] for f, c in cases if c.get("runner") == "tier2_name_history"
              and isinstance((c["inputs"].get("expected_cursor") or {}).get("entries_seen"), int)
              and c["inputs"]["expected_cursor"]["entries_seen"] >= 16000]
    t2_unavail = [c["id"] for f, c in cases if c.get("runner") == "tier2_name_history" and c.get("expected_refusal") == "NAME_HISTORY_UNAVAILABLE"]
    big_t1 = [c["id"] for f, c in cases if isinstance(c.get("inputs"), dict) and isinstance(c["inputs"].get("chain"), dict)
              and any(isinstance(l, dict) and len(l.get("updates", [])) > 16384 for l in (c["inputs"]["chain"].get("names") or {}).values())]
    print(f"    tier2 vectors with expected_cursor.entries_seen >= 16000: {t2_big}")
    print(f"    tier2 vectors expecting NAME_HISTORY_UNAVAILABLE: {t2_unavail}")
    print(f"    Tier-1 vectors whose ChainView lineage has > 16384 updates: {big_t1}")
    ok &= len(knob) == 1 and knob[0][3] == "ADMIT" and knob[0][2] == 2 and not t2_big and not t2_unavail and not big_t1

    # (2) behaviour exists in the reference: Tier-2 continuation at entries_seen = 16384
    suite = json.load(open(repo / "vectors/security-conformance.json"))
    cont = [c for c in suite["cases"] if c["runner"] == "tier2_name_history" and c["expected_verdict"] == "ADMIT"
            and isinstance(c["inputs"].get("expected_cursor"), dict) and c["inputs"]["page"]["updates"]]
    base = cont[0]
    c2 = copy.deepcopy(base)
    c2["inputs"]["expected_cursor"]["entries_seen"] = 16384
    got_base = bss.execute_security_case(copy.deepcopy(base))
    got_over = bss.execute_security_case(c2)
    print(f"(2) {base['id']}: as published -> {got_base}; with expected_cursor.entries_seen=16384 -> {got_over}")
    ok &= tuple(got_base) == ("ADMIT", None) and tuple(got_over) == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")

    # (3) mutation: count the full lineage instead of the confirmed_height <= at_height prefix
    src = textwrap.dedent(inspect.getsource(sv.Tier1Verifier.resolve_name))
    assert "prefix_len = target_idx + 1" in src
    mut_src = src.replace("prefix_len = target_idx + 1", "prefix_len = len(updates)")
    ns: dict = {}
    exec(compile(mut_src, "<resolve_name mutant>", "exec"), sv.__dict__, ns)
    orig = sv.Tier1Verifier.resolve_name
    hist_runners = {"name_resolve", "origin_status", "issuer_role", "historical_rereg", "continuity", "credential", "release"}
    sel = [c for c in suite["cases"] if c["runner"] in hist_runners]
    killed = []
    sv.Tier1Verifier.resolve_name = ns["resolve_name"]
    try:
        for c in sel:
            got = tuple(bss.execute_security_case(copy.deepcopy(c)))
            if got != (c["expected_verdict"], c["expected_refusal"]):
                killed.append(c["id"])
    finally:
        sv.Tier1Verifier.resolve_name = orig
    print(f"(3) mutant 'count full lineage instead of confirmed_height <= at_height prefix': {len(sel)} history-walking "
          f"vectors run, {len(killed)} fail -> {killed[:5]}")
    ok &= not killed
    if ok:
        print("CONFIRMED: no vector pins the 16384 history bound (neither tier) nor its non-retroactive at_height counting; "
              "the only bound vector is an ADMIT that relies on a max_history_steps knob the prose forbids")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
