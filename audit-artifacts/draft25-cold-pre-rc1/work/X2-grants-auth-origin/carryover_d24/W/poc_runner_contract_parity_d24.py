#!/usr/bin/env python3
"""PoC W-06: draft.24 RUNNERS <-> runner-contract / normative schema parity residuals.
 (a) RUNNERS.md §2.2 (LogHeadSeed) documents optional `ancestor_log_ids[]` (new in draft.24) that the closed
     runner-contract LogHeadSeed rejects; RUNNERS.md §3.3 says the persisted `log-head` carries `ancestor_log_ids` and
     uses an "O(1)" persisted terminal handover, but the closed JournalEntry(kind=log-head) body and SPEC-05:189 have no
     such member and SPEC-05:186 prescribes a recursive persisted-ancestor walk.
 (b) RUNNERS.md §2.2 MigrationAppliedSeed omits the two members draft.24 added to the closed schema.
 (c) draft.23 L-4 residue: same-named runner inputs that still carry divergent schemas, and open harness objects.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import copy
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402


def find_first(v, pred):
    if isinstance(v, dict):
        if pred(v):
            return v
        for x in v.values():
            r = find_first(x, pred)
            if r is not None:
                return r
    elif isinstance(v, list):
        for x in v:
            r = find_first(x, pred)
            if r is not None:
                return r
    return None


def main():
    lines = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    l105 = next(i for i, l in enumerate(lines, 1) if "`log_heads`: map keyed by" in l)
    l107 = next(i for i, l in enumerate(lines, 1) if "`migrations_applied`:" in l)
    l180 = next(i for i, l in enumerate(lines, 1) if l.startswith("| **`verify_log_checkpoint`"))
    doc_anc = "`ancestor_log_ids[]`" in lines[l105 - 1]
    doc_persist = "`ancestor_log_ids`, `log_root_height`)" in lines[l180 - 1] and "$O(1)$ with `ancestor_log_ids`" in lines[l180 - 1]
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    lhs = rc["$defs"]["LogHeadSeed"]
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    seed = None
    for c in sec["cases"]:
        j_ = c["inputs"].get("journal")
        lh = ((j_ if isinstance(j_, dict) else {}).get("log_heads") or {})  # X2 d25 adapter: some d25 inputs carry non-dict journal
        if isinstance(lh, dict) and lh and all(isinstance(v_, dict) for v_ in lh.values()):  # X2: skip shard-order-first fault seeds ("not-a-dict")
            seed = copy.deepcopy(next(iter(lh.values())))
            break
    v_seed = W.validator_for("schemas/runner-contract.schema.json#/$defs/LogHeadSeed")
    base_ok = v_seed.is_valid(seed)
    seed2 = copy.deepcopy(seed)
    seed2["ancestor_log_ids"] = [seed2.get("root_log_id") or "00" * 32]
    anc_ok = v_seed.is_valid(seed2)
    print("RUNNERS.md:%d documents LogHeadSeed ancestor_log_ids: %s; closed schema properties include it: %s; "
          "vector seed valid=%s, +ancestor_log_ids valid=%s" % (l105, doc_anc, "ancestor_log_ids" in lhs["properties"], base_ok, anc_ok))
    je = find_first(sec["cases"], lambda d: d.get("type") == "seallink-journal-entry/1" and d.get("kind") == "log-head")
    del sec
    v_je = W.validator_for("schemas/invocation.schema.json#/$defs/JournalEntry")
    je_ok = je is not None and v_je.is_valid(je)
    je_anc_ok = None
    if je is not None:
        je2 = copy.deepcopy(je)
        je2["body"]["ancestor_log_ids"] = [je2["body"].get("root_log_id") or "00" * 32]
        je_anc_ok = v_je.is_valid(je2)
    spec5 = open("spec/SPEC-05-contracts-and-credentials.md", encoding="utf-8").read().split("\n")
    s186 = next(i for i, l in enumerate(spec5, 1) if "walking `journal.log_heads` recursively via `predecessor_log_id`" in l)
    s189 = next(i for i, l in enumerate(spec5, 1) if "Verifiers persist confirmed heads in `FencedJournal` as `JournalEntry(kind = \"log-head\")`" in l)
    print("RUNNERS.md:%d says persisted log-head carries ancestor_log_ids + O(1) handover: %s; JournalEntry(log-head) vector "
          "instance valid=%s, +body.ancestor_log_ids valid=%s; SPEC-05:%d recursive warm walk; SPEC-05:%d persisted field list "
          "mentions ancestor_log_ids: %s" % (l180, doc_persist, je_ok, je_anc_ok, s186, s189, "ancestor_log_ids" in spec5[s189 - 1]))
    mas = rc["$defs"]["MigrationAppliedSeed"]["properties"]
    prose107 = lines[l107 - 1]
    missing_prose = [k for k in mas if "`%s`" % k not in prose107]
    print("RUNNERS.md:%d MigrationAppliedSeed prose omits schema members: %s" % (l107, missing_prose))
    ob = rc["$defs"]["OriginBundle"]["properties"]["initial_guardian_disclosures"]
    l150 = next(i for i, l in enumerate(lines, 1) if l.startswith("- `initial_guardian_disclosures`"))
    print("RUNNERS.md:%d specifies initial_guardian_disclosures members {salt_hex, name_pin?, commitment_hex?}; schema: %s"
          % (l150, json.dumps(ob)))
    confirmed = (doc_anc and "ancestor_log_ids" not in lhs["properties"] and base_ok and not anc_ok and doc_persist
                 and je_ok and je_anc_ok is False and "ancestor_log_ids" not in spec5[s189 - 1]
                 and set(missing_prose) == {"holder_registration", "source_registration"})
    if confirmed:
        print("RESULT: CONFIRMED RUNNERS.md:%d/:%d document ancestor_log_ids on LogHeadSeed / persisted log-head that the closed "
              "schemas reject (SPEC-05:%d has no such member); RUNNERS.md:%d omits 2 MigrationAppliedSeed members" % (l105, l180, s189, l107))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
