#!/usr/bin/env python3
"""Regression of draft.23 slice-D D-06/L-12 (step timelines rewrite history) and D-07/L-13 (materialization/MTP claim scope):
fixed-by-documentation iff RUNNERS.md states steps are independent snapshots and narrows the coherence claim to within-snapshot
structural invariants with permitted negative omissions."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
def main():
    t = open("vectors/RUNNERS.md", encoding="utf-8").read()
    l12 = "Each step's `chain` is evaluated as an independent fault-injection chain-observation snapshot" in t
    l13 = "(within each snapshot; negative fixtures not exercising full history materialization may omit unrelated `txs[]` entries)" in t and "structural UTXO/script/ordering/active-block coherence" in t
    print("L-12 step-snapshot note present (RUNNERS.md:%s):" % line_of("vectors/RUNNERS.md", "independent fault-injection chain-observation snapshot"), l12)
    print("L-13 within-snapshot / omission scope present (RUNNERS.md:%s):" % line_of("vectors/RUNNERS.md", "within each snapshot; negative fixtures"), l13)
    finish(not (l12 and l13), "L-12/L-13 addressed by scope notes in RUNNERS.md:191/:134 (residual positive materialization gaps reported as D-07)")
guard(main)
