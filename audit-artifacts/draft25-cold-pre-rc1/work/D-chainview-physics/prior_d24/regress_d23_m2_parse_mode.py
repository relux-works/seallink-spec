#!/usr/bin/env python3
"""Regression of draft.23 slice-D D-04 / REPORT M-2: namecoin_prefix_scripts negative[] parse mode unstated while
negative#nc-noncanonical-drop-drop (REFUSE) is byte-identical to consensus_raw_positive#cnamescript-noncanonical-drop-seq (PASS)."""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
def main():
    d = json.load(open("vectors/ledger-scripts-and-opreturn.json"))["namecoin_prefix_scripts"]
    neg = {x["id"]: x for x in d["negative"]}; raw = {x["id"]: x for x in d["consensus_raw_positive"]}
    same = neg["nc-noncanonical-drop-drop"]["script_hex"] == raw["cnamescript-noncanonical-drop-seq"]["script_hex"]
    txt = open("vectors/RUNNERS.md", encoding="utf-8").read()
    stated = "`negative[]` (`id = \"namecoin_prefix_scripts.negative#<item.id>\"`, `REFUSE / <expected_refusal>`, **SealLink-authoring parse mode**" in txt
    print("byte-identical REFUSE/PASS pair still present:", same, "| RUNNERS.md §5.2 states authoring parse mode for negative[]:", stated, "line", line_of("vectors/RUNNERS.md", "**SealLink-authoring parse mode** `SPEC-02 §3.2`), and `consensus_raw_positive[]`"))
    finish(not stated, "M-2 fixed: RUNNERS.md §5.2 now assigns SealLink-authoring mode to positive[]/negative[] and consensus raw mode to consensus_raw_positive[], so the byte-identical pair is derivable")
guard(main)
