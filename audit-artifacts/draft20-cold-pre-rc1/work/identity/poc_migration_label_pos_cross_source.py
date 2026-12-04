#!/usr/bin/env python3
"""
IDENTITY-04 (draft.20, new in D20-DEC-9) — SPEC-07:43 keys the "strictly monotonic source_journal_pos" watermark by
(holder.name, service_type, label) only, so positions taken from DIFFERENT source executors' journals (independent
counters) are compared with each other:
  * an honest cooperative migration back into a previous destination (A->B, B->C, C->B) is refused
    SERVICE_MIGRATION_INVALID whenever C's journal position is <= the position A had when it handed over to B;
  * a stale, fully-signed abandoned migration from another source is still ADMITTED whenever its position happens to
    be higher (the D19 M-24 stale-activation case is only closed for same-source replays);
  * no published vector depends on the rule: with it disabled every migration vector still passes.
Journal state is injected through the documented JournalSeed `migrations_applied` records (RUNNERS.md §2.2).
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

S07 = open(os.path.join(REPO, "spec/SPEC-07-services-and-portability.md"), encoding="utf-8").read().splitlines()
needle = "AND for `(holder.name, service_type, label)` strictly monotonic `source_journal_pos` (refusing any earlier or stale `source_journal_pos <= prev_source_journal_pos` for that `(holder.name, service_type, label)` with `SERVICE_MIGRATION_INVALID`!)"
assert needle in S07[42], "SPEC-07:43 changed"
print(f"  SPEC-07:43: ...{needle}...")
assert "(recording `{migration_id, holder_name, service_type, label, source_journal_pos}`)" in S07[44]
print("  SPEC-07:45: ...(recording `{migration_id, holder_name, service_type, label, source_journal_pos}`)...")
sch = json.load(open(os.path.join(REPO, "schemas/invocation.schema.json")))
txt = json.dumps(sch)
i = txt.find('"kind": {"const": "migration-applied"}')
req = json.loads("[" + txt[txt.find('"required": [', i) + len('"required": ['):txt.find("]", txt.find('"required": [', i))] + "]")
print(f"  schemas/invocation.schema.json migration-applied body required = {req}")

cases = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
by = {c["id"]: c for c in cases}
b = by["d8-2a-migration-activate-full-proofs-admit"]
assert bss.execute_security_case(copy.deepcopy(b)) == ("ADMIT", None)
mp = b["inputs"]["migration"]["payload"]
print(f"\n  base vector: holder={mp['holder']['name']} {mp['service_type']}/{mp['label']} source={mp['source_executor']['name']} "
      f"(journal_pos {mp['journal_pos']}) -> dest={mp['dest_executor']['name']}: ADMIT")


def seeded(src_name, pos):
    c = copy.deepcopy(b)
    c["inputs"]["journal"]["migrations_applied"] = [{
        "migration_id": "77" * 32, "holder_name": mp["holder"]["name"], "service_type": mp["service_type"], "label": mp["label"],
        "source_journal_pos": pos, "source_name": src_name}]
    return bss.execute_security_case(c)


rows = [
    ("dest journal: earlier migration of this label from id/provider-c (C's pos 1000000)", seeded("id/provider-c", 1000000), "honest return; positions of C and A are unrelated"),
    ("dest journal: earlier migration of this label from id/provider-c (C's pos 5 == A's)", seeded("id/provider-c", mp["journal_pos"]), "honest return"),
    ("dest journal: earlier migration of this label from id/provider-c (C's pos 4)", seeded("id/provider-c", mp["journal_pos"] - 1), "admitted only by accident of numbering"),
    ("dest journal: earlier migration from SAME source A at pos 4", seeded(mp["source_executor"]["name"], mp["journal_pos"] - 1), "legit monotone"),
    ("dest journal: earlier migration from SAME source A at pos 5 (stale replay)", seeded(mp["source_executor"]["name"], mp["journal_pos"]), "stale"),
]
for lab, got, note in rows:
    print(f"  {lab:86s} -> {got[1] or got[0]:26s} ({note})")

# Vacuity: disable the rule and re-run every migration vector
_from = sv.FencedJournal.from_dict.__func__


class _NoPos(dict):
    def get(self, k, d=None):
        return d

    def __setitem__(self, k, v):
        pass


def _patched(cls, cfg, **kw):
    j = _from(cls, cfg, **kw)
    j.migration_label_pos = _NoPos()
    return j


sv.FencedJournal.from_dict = classmethod(_patched)
n = 0
bad = []
for c in cases:
    if c["runner"] == "migration" or (c["runner"] == "multi_step_journal" and any(s.get("kind") == "migration" for s in c["inputs"]["steps"])):
        n += 1
        got = bss.execute_security_case(copy.deepcopy(c))
        if got != (c["expected_verdict"], c.get("expected_refusal")):
            bad.append(c["id"])
sv.FencedJournal.from_dict = classmethod(lambda cls, cfg, **kw: _from(cls, cfg, **kw))
print(f"\n  with the per-label source_journal_pos rule DISABLED: {n} migration vectors run, {len(bad)} fail {bad[:5]}")

if rows[0][1] == ("REFUSE", "SERVICE_MIGRATION_INVALID") and rows[2][1] == ("ADMIT", None) and not bad:
    print("CONFIRMED: SPEC-07:43's per-(holder, service_type, label) watermark compares journal positions of different source executors: "
          "an honest return migration is refused SERVICE_MIGRATION_INVALID while a cross-source stale one can be admitted, and no vector depends on the rule")
    sys.exit(0)
print("NOT REPRODUCED: the per-label watermark is scoped per source or vectors pin it")
sys.exit(1)
