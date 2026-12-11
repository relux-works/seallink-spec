#!/usr/bin/env python3
"""PoC B-03: precedence between registry/actions.json `arg_types` and a local ActionProfileOverride
`arg_types` for a REGISTERED action is not defined normatively, and the reference silently picks
"registry wins" (and ignores the whole override for registered actions), while RUNNERS.md §2.2 reads
"omitted profile fields inherit defaults from registry/actions.json if registered" (=> present fields win).

Shows the reference outcome and the outcome of a RUNNERS.md-literal ("present override field wins")
implementation on the same capability pair.  RESULT: CONFIRMED when they differ.
"""
from __future__ import annotations

import os
import re
import sys

sys.dont_write_bytecode = True
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

T = sv.Tier1Verifier
child = {"action": "mail/list", "quotas": [], "target": "mailbox:id/alice:work", "where": {"folder": {"eq": "Invoices"}}}
parent = {"action": "mail/list", "quotas": [], "target": "mailbox:id/alice:work", "where": {"folder": {"prefix": "Inv"}}}
REG_AT = sv.ACTION_PROFILES["mail/list"]["arg_types"]


def runners_literal(local_profiles):
    """Override field present -> it wins; omitted -> inherit registry (RUNNERS.md §2.2)."""
    prof = local_profiles.get("mail/list", {})
    at = prof["arg_types"] if "arg_types" in prof else REG_AT
    return sl.capability_narrows(child, parent, arg_types=at)


diff = []
for label, lp in [
    ("no override", {}),
    ("override arg_types {'folder':'uint53'}", {"mail/list": {"arg_types": {"folder": "uint53"}}}),
    ("override arg_types {} (explicitly empty)", {"mail/list": {"arg_types": {}}}),
]:
    ref = T._capability_narrows(child, parent, local_action_profiles=lp)
    lit = runners_literal(lp)
    print(f"{label:45s} reference={ref!s:5s} RUNNERS.md-literal={lit!s:5s}{'   <-- DIVERGE' if ref != lit else ''}")
    if ref != lit:
        diff.append(label)

src = open(os.path.join(WT, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
print("evidence seallink_verifier.py:18981:", src[18980].strip())
print("evidence seallink_verifier.py:19640:", src[19639].strip())
spec = open(os.path.join(WT, "spec/SPEC-01-wire-and-crypto.md"), encoding="utf-8").read()
m = re.search(r"\(in `registry/actions.json` `arg_types` or local action profile `arg_types`[^)]*\)", spec)
print("SPEC-01 §6.2 text:", m.group(0)[:120] if m else None)
run = open(os.path.join(WT, "vectors/RUNNERS.md"), encoding="utf-8").read()
print("RUNNERS.md §2.2 text present:", "omitted profile fields inherit defaults from `registry/actions.json` if registered" in run)
print("RESULT: CONFIRMED" if diff else "RESULT: REFUTED")
