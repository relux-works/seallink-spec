#!/usr/bin/env python3
"""
PoC ADM-05 (LOW) — the normative "Supported `where` Predicates" tables of PROFILE-mail-v1 §4.1 and
PROFILE-agent-v1 §4 disagree with `registry/actions.json` `allowed_where_predicates` (the registry
additionally allows `hash_eq` on several arguments), and the verifier follows the registry.

A profile-faithful issuer / second implementation refuses `WIRE_CONSTRAINT` where the reference
admits, so the two diverge on accept / refuse for the same grant (CONFORMANCE.md §4 dual-impl bar).
Credit: first reported by the independent audit on `origin/audit/draft16-spec3-auth` @ `c7d3cad`
(its AUTH-26); reproduced here after cross-checking the two reports.

Exit status: 0 iff at least one (action, argument) pair differs between a profile table and the
registry AND the verifier admits a grant using a predicate the profile table does not list.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402

PRED = {"eq", "in", "not_in", "prefix", "suffix", "range", "hash_eq"}


def profile_tables() -> dict[tuple[str, str], set[str]]:
    """(action, argument) -> predicate set, parsed from the 4-column profile tables."""
    out: dict[tuple[str, str], set[str]] = {}
    for doc in ("profiles/PROFILE-mail-v1.md", "profiles/PROFILE-agent-v1.md"):
        for line in (ROOT / doc).read_text(encoding="utf-8").splitlines():
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]  # `\|` is an escaped pipe
            if len(cells) != 4 or not cells[0].startswith("`"):
                continue
            actions = re.findall(r"`((?:mail|agent)/[a-z-]+)`", cells[0])
            arg = re.match(r"`([a-z_0-9]+)`", cells[1])
            preds = set(re.findall(r"`([a-z_]+)`", cells[3].split("*(")[0])) & PRED
            if actions and arg and preds:
                for a in actions:
                    out[(a, arg.group(1))] = preds
    return out


def main() -> int:
    reg = {
        (e["action"], arg): set(preds)
        for e in json.loads((ROOT / "registry/actions.json").read_text())["actions"]
        for arg, preds in e.get("allowed_where_predicates", {}).items()
    }
    prof = profile_tables()
    diffs = []
    for key in sorted(set(reg) | set(prof)):
        r, p = reg.get(key), prof.get(key)
        if r != p:
            diffs.append((key, p, r))
            print(f"  DIFF {key[0]:<24} {key[1]:<18} profile={sorted(p) if p else None}  registry={sorted(r) if r else None}")
    print(f"{len(diffs)} (action, argument) pairs differ between the profile tables and registry/actions.json")

    # The verifier follows the registry: a grant constraining mail/read.message_id with hash_eq
    # (profile table: `eq`, `in` only) is wire-valid and admitted.
    fx = rm._base_invocation_fixture()
    mid = fx["invocation"]["payload"]["arguments"]["message_id"]
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["where"]["message_id"] = {"hash_eq": sl.sha256(mid.encode()).hex()}
    rm._reanchor_grant(fx, gp)
    got = rm.execute_matrix_case({"runner": "invocation", "inputs": fx}) or "ADMIT"
    print(f"grant where.message_id = {{hash_eq: …}} (not in PROFILE-mail §4.1) -> {got}   (profile-faithful reading: WIRE_CONSTRAINT)")

    bad = copy.deepcopy(rm._base_invocation_fixture())
    gp2 = copy.deepcopy(bad["bundle"]["grants"][0]["payload"])
    gp2["capabilities"][0]["where"]["message_id"] = {"prefix": "msg-"}  # in neither table
    rm._reanchor_grant(bad, gp2)
    ctl = rm.execute_matrix_case({"runner": "invocation", "inputs": bad}) or "ADMIT"
    print(f"control: where.message_id = {{prefix: …}} (in neither list)          -> {ctl}")

    ok = bool(diffs) and got == "ADMIT" and ctl == "WIRE_CONSTRAINT"
    print()
    print("MISMATCH REPRODUCED: profile tables and registry disagree; verifier follows the registry" if ok else "NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
