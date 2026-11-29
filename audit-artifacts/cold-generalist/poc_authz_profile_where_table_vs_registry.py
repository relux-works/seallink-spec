#!/usr/bin/env python3
"""PoC (authz/profiles): PROFILE-*.md `where` tables and quota units disagree with the machine registries.

The profile prose tables ("Supported `where` Predicates") are diffed mechanically against
registry/actions.json `allowed_where_predicates`. For every operator present only in the registry a
grant using it is pushed through the reference wire pipeline: the reference (registry-driven) accepts
it, while an implementer coding the profile table refuses the same grant with WIRE_CONSTRAINT.
Second check: registry/constraints.json enumerates `units` per quota kind, but the verifier never
enforces them and the published session vectors use an unregistered unit ("reads").
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

OPS = {"eq", "in", "not_in", "prefix", "suffix", "range", "hash_eq"}
PROFILES = ["profiles/PROFILE-mail-v1.md", "profiles/PROFILE-agent-v1.md"]


def prose_tables() -> dict[tuple[str, str], tuple[set[str], str]]:
    out: dict[tuple[str, str], tuple[set[str], str]] = {}
    for rel in PROFILES:
        for lineno, line in enumerate((root / rel).read_text().splitlines(), start=1):
            cells = [c.strip() for c in line.split("|")]
            if len(cells) < 6 or not cells[1].startswith("`"):
                continue
            actions = re.findall(r"`([a-z]+/[a-z-]+)`", cells[1])
            arg = re.findall(r"`([a-z_0-9]+)`", cells[2])
            ops_cell = cells[4].split("*(")[0]  # drop trailing explanatory note
            ops = {o for o in re.findall(r"`([a-z_]+)`", ops_cell) if o in OPS}
            if not actions or not arg or not ops:
                continue
            for a in actions:
                out[(a, arg[0])] = (ops, f"{rel}:{lineno}")
    return out


def main() -> int:
    registry = {a["action"]: a for a in json.loads((root / "registry" / "actions.json").read_text())["actions"]}
    reg_lines = (root / "registry" / "actions.json").read_text().splitlines()
    prose = prose_tables()
    vec = json.loads((root / "vectors" / "trace-01-mail-offline-revoke.json").read_text())
    g0 = vec["grant"]["object"]["payload"]
    signer = sl.deterministic_privkey("t1-alice-grant")
    assert g0["issuer"]["role_policy"]["pks"] == [sl.xonly_pubkey(signer)], "fixture key labels changed"
    v = sv.Tier1Verifier()

    print("Rule: spec/SPEC-01-wire-and-crypto.md:161 (every where operator MUST be listed in the action's allowed_where_predicates, WIRE_CONSTRAINT otherwise)")
    print("Code: tools/seallink_verifier.py:1592-1601 (registry-driven)")
    print()
    diffs = 0
    accepted = 0
    for (action, arg), (p_ops, cite) in sorted(prose.items()):
        r_ops = set(registry.get(action, {}).get("allowed_where_predicates", {}).get(arg, []))
        if not r_ops and action not in registry:
            continue
        extra_registry = sorted(r_ops - p_ops)
        extra_prose = sorted(p_ops - r_ops)
        if not extra_registry and not extra_prose:
            continue
        diffs += 1
        reg_line = next((i for i, ln in enumerate(reg_lines, start=1) if f'"{arg}"' in ln and f'"action": "{action}"' in "\n".join(reg_lines[max(0, i - 40):i])), None)
        print(f"{action} / {arg}")
        print(f"    prose    {cite}: {sorted(p_ops)}")
        print(f"    registry registry/actions.json:{reg_line}: {sorted(r_ops)}")
        for op in extra_registry:
            operand = "ab" * 32 if op == "hash_eq" else "x"
            gp = copy.deepcopy(g0)
            gp.pop("executor_ref", None)
            gp["executor"] = {"key": vec["executor_config"]["key"], "name": vec["executor_config"]["name"]}
            gp["capabilities"] = [{"action": action, "target": "probe:target", "where": {arg: {op: operand}}}]
            ok_w, res = v._verify_object_wire(sl.sign_envelope(gp, [signer]), expected_type="seallink-grant/1")
            verdict = "ACCEPTED" if ok_w else f"REFUSED {res}"
            accepted += ok_w
            print(f"    grant using where.{arg}.{op}: expected by profile prose = REFUSE WIRE_CONSTRAINT | actual reference wire pipeline = {verdict}")

    # Quota units: registry enumerates them, nobody enforces them, official vectors use an unregistered one.
    kinds = {k["kind"]: k["units"] for k in json.loads((root / "registry" / "constraints.json").read_text())["standard_quota_kinds"]}
    sec = json.loads((root / "vectors" / "security-conformance.json").read_text())["cases"]
    case = next(c for c in sec if c["id"] == "d7-obj-session-open-full-lifecycle-admit")
    q = next(s for s in case["inputs"]["steps"] if s.get("label") == "open")["bundle"]["grants"][0]["payload"]["capabilities"][0]["quotas"][0]
    unit_unregistered = q["unit"] not in kinds.get(q["kind"], [])
    print()
    print(f"registry/constraints.json:74  {q['kind']} units = {kinds.get(q['kind'])}")
    print(f"published ADMIT vector {case['id']} uses quota unit = {q['unit']!r} (registered: {not unit_unregistered}; expected verdict {case['expected_verdict']})")

    ok = diffs >= 1 and accepted >= 1 and unit_unregistered
    print()
    print(f"prose/registry where-table differences: {diffs}; registry-only operators accepted by the reference: {accepted}")
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
