#!/usr/bin/env python3
"""Verified-clean probe: edge cases requested by the slice brief, evaluated by the reference
(seallink_ref.match_predicate / narrows_predicate) AND by the blind prose-only algebra; prints any
disagreement and the soundness check  narrows(c,p) => for every probe value v: match(c,v) -> match(p,v)
(restricted to values whose JSON type equals the declared arg_type, i.e. the D27 type invariant).
RESULT: CONFIRMED when ref == blind on every probe and no soundness violation exists under the invariant.
"""
from __future__ import annotations

import importlib.util
import itertools
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
import seallink_ref as sl  # noqa: E402

spec = importlib.util.spec_from_file_location("blind", os.path.join(HERE, "blind_prose_algebra.py"))
blind = importlib.util.module_from_spec(spec)
_o = sys.stdout
sys.stdout = open(os.devnull, "w")
spec.loader.exec_module(blind)
sys.stdout = _o

NFC, NFD = "été", "été"
preds = [
    {"prefix": "Inv"}, {"prefix": "inv"}, {"prefix": ""}, {"prefix": "x" * 513}, {"prefix": NFC[:1]}, {"prefix": NFD[:2]},
    {"suffix": ".relux.works"}, {"suffix": "0"}, {"prefix": "1"}, {"prefix": "\U0001F600"},
    {"eq": "Invoices"}, {"eq": "10"}, {"eq": "010"}, {"eq": True}, {"eq": 10},
    {"in": ["10", "11"]}, {"in": ["Invoices", "Inbox"]}, {"in": ["Inbox", "Invoices"]}, {"in": ["10", 11]}, {"in": []},
    {"not_in": ["10"]}, {"not_in": ["Private"]},
    {"range": ["0", "100"]}, {"range": ["10", "19"]}, {"range": ["5", "1"]}, {"range": ["00", "10"]},
    {"hash_eq": "0" * 64}, {"lte": "5"}, {"gte": 5},
]
values = ["Invoices", "invoices", "Inv", "", NFC, NFD, "10", "010", "11", "19", "mail.relux.works", "x.relux.works",
          "\U0001F600abc", 10, 11, 0, 19, 100, True, None, 2**53, "Private"]
dis = []
for p in preds:
    for v in values:
        r, b = sl.match_predicate(p, v), blind.match(p, v)
        if r != b:
            dis.append(("match", p, v, r, b))
for c, p in itertools.product(preds, preds):
    for at in ("string", "uint53", None):
        r, b = sl.narrows_predicate(c, p, arg_type=at), blind.narrows(c, p, at)
        if r != b:
            dis.append(("narrows", c, p, at, r, b))


def typed(v, at):
    if at == "string":
        return isinstance(v, str)
    if at == "uint53":
        return isinstance(v, int) and not isinstance(v, bool)
    return False


unsound = []
for c, p in itertools.product(preds, preds):
    for at in ("string", "uint53"):
        if sl.narrows_predicate(c, p, arg_type=at):
            for v in values:
                if typed(v, at) and sl.match_predicate(c, v) and not sl.match_predicate(p, v):
                    unsound.append((c, p, at, v))
# the same soundness check WITHOUT the type invariant (value type may differ from declared type) = B-02 surface
unsound_untyped = []
for c, p in itertools.product(preds, preds):
    if sl.narrows_predicate(c, p, arg_type="string"):
        for v in values:
            if sl.match_predicate(c, v) and not sl.match_predicate(p, v):
                unsound_untyped.append((c, p, v))
print(f"probes: {len(preds)} predicates x {len(values)} values; narrowing pairs x 3 arg types = {len(preds) ** 2 * 3}")
print("ref vs blind disagreements:", len(dis))
for d in dis[:10]:
    print("  DIS", d)
print("soundness violations under the type invariant:", len(unsound), unsound[:5])
print("violations when a 'string'-declared arg carries a JSON integer (B-02 surface):", len(unsound_untyped), unsound_untyped[:4])
print("RESULT: CONFIRMED" if (not dis and not unsound) else "RESULT: REFUTED")
