#!/usr/bin/env python3
"""Lens 1 — automated forgotten-check matrix over tools/seallink_verifier.py.

For every public Tier1Verifier entrypoint, compute the transitive closure of
`self.<method>(...)` calls and module-level helper calls, then report which
cross-cutting guards are reachable (T = transitive only, D = in the entrypoint
body itself, . = unreachable).  The matrix is a *triage* instrument: every
cell that looks asymmetric was then checked by hand and, where exploitable,
by a poc_*.py script.  usage: python3 symmetry_matrix.py <repo-root> [--md]
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else ".").resolve()
MD = "--md" in sys.argv
SRC = (ROOT / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
TREE = ast.parse(SRC)

ENTRYPOINTS = [
    "admit_and_reserve", "verify_session_open", "verify_bearer_session", "verify_federation_disclosure",
    "verify_auth_challenge", "verify_auth_upgrade", "verify_owner_command", "verify_statement",
    "verify_set_entry", "verify_cert_entry_proof", "verify_member_entry_proof", "verify_migration",
    "verify_assent", "verify_termination", "verify_credential", "verify_notary_act", "verify_release",
    "verify_artifact_ticket", "verify_verdict", "verify_log_checkpoint", "verify_log_fraud",
    "verify_tier2_name_history_page", "verify_ward_approvals", "commit_result", "verify_invocation",
]

# guard label -> predicate over the set of string constants / identifiers seen in a function body
GUARDS = {
    "CHAIN_MISMATCH": lambda s: "CHAIN_MISMATCH" in s,
    "binding_profile": lambda s: "binding_profile" in s,
    "journal/chain_scope": lambda s: bool({"_check_journal", "chain_scope", "bind_chain", "check_continuity"} & s),
    "operator_min_depth": lambda s: "operator_min_depth" in s,
    "observation bracket": lambda s: "check_chain_observation" in s,
    "rebracket_tip": lambda s: bool({"rebracket_tip", "check_rebracket"} & s),
    "not_after_unix": lambda s: "not_after_unix" in s,
    "expected_rp_id": lambda s: "expected_rp_id" in s,
    "allowed_fido2_origins": lambda s: "allowed_fido2_origins" in s,
    "fido2 9a gate": lambda s: "_uses_webauthn_fido2" in s,
    "origin/status": lambda s: "verify_origin_and_status" in s,
    "SUBJECT_ENDED": lambda s: "SUBJECT_ENDED" in s,
    "forbid_ward": lambda s: "forbid_ward" in s,
    "0x0b cutoff": lambda s: bool({"_policy_compromised_cutoff", "_is_policy_compromised_at"} & s),
    "critical_fwd_only": lambda s: "critical_forward_only" in s,
    "SL-IDEN-003 disjoint": lambda s: "_check_name_value_disjointness" in s,
    "dormant {p:H}": lambda s: "_collect_dormant_role_pin_hashes" in s,
    "expected_log_id": lambda s: "expected_log_id" in s,
    "wire Step 8/9": lambda s: bool({"verify_wire_bytes", "_verify_object_wire"} & s),
    "curve keys": lambda s: "_collect_curve_key_errors" in s,
}


def _collect(fn: ast.AST) -> tuple[set[str], set[str], set[str]]:
    """Return (tokens, self_calls, module_calls) for a function body."""
    toks: set[str] = set()
    selfc: set[str] = set()
    modc: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            toks.add(node.value)
        elif isinstance(node, ast.Name):
            toks.add(node.id)
        elif isinstance(node, ast.Attribute):
            toks.add(node.attr)
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                selfc.add(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            modc.add(node.func.id)
    return toks, selfc, modc


module_funcs = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
methods: dict[str, ast.FunctionDef] = {}
for n in TREE.body:
    if isinstance(n, ast.ClassDef) and n.name == "Tier1Verifier":
        methods = {m.name: m for m in n.body if isinstance(m, ast.FunctionDef)}

info = {}
for name, fn in {**{f"mod:{k}": v for k, v in module_funcs.items()}, **methods}.items():
    info[name] = _collect(fn)


def closure(start: str) -> set[str]:
    seen, stack = set(), [start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in info:
            continue
        seen.add(cur)
        _, selfc, modc = info[cur]
        stack.extend(c for c in selfc if c in methods)
        stack.extend(f"mod:{c}" for c in modc if c in module_funcs)
    return seen


rows = []
for ep in ENTRYPOINTS:
    if ep not in methods:
        rows.append((ep, ["?"] * len(GUARDS)))
        continue
    direct = info[ep][0]
    reach = set().union(*(info[f][0] for f in closure(ep)))
    cells = []
    for g, pred in GUARDS.items():
        cells.append("D" if pred(direct) else ("T" if pred(reach) else "."))
    rows.append((ep, cells))

hdr = list(GUARDS)
if MD:
    print("| entrypoint | " + " | ".join(hdr) + " |")
    print("|---|" + "|".join(["---"] * len(hdr)) + "|")
    for ep, cells in rows:
        print(f"| `{ep}` | " + " | ".join(cells) + " |")
else:
    w = max(len(r[0]) for r in rows)
    for i, h in enumerate(hdr):
        print(f"{'':>{w}}  {'|' * i}{h}")
    for ep, cells in rows:
        print(f"{ep:>{w}}  " + "".join(cells))
