#!/usr/bin/env python3
"""Regression of draft.23 slice-D D-05 / REPORT L-11: the 5 defective negatives must now carry allow_malformed_chain."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
def main():
    ids = ["d19-mc2-name-orphan-update-block", "d19-mc3-v13-tx13-height-mismatch-rejected", "d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse",
           "d21-fix28-orig-b1-missing-block-hash-refuse", "d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse"]
    cs = by_id(security_cases(), *ids)
    for c in cs: print(c["id"], "allow_malformed_chain =", c.get("allow_malformed_chain"))
    finish(not all(c.get("allow_malformed_chain") is True for c in cs), "L-11 fixed: all 5 defective negatives are now explicitly flagged")
guard(main)
