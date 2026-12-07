"""E-06 (lead request, cross-check of the parallel audit's M2): the normative corpus defines the migration
`source_journal_pos` high-water key with two different arities.

  6 components: SPEC-06:212, SPEC-07:43, runner-contract MigrationAppliedSeed description, migration-applied body schema,
                and the reference key (tools/seallink_verifier.py FencedJournal.migration_label_pos)
  4 components: RUNNERS:181 and RUNNERS:267 (normative runner contract), ADR-032:33 (informative);
                RUNNERS:107 lists the MigrationAppliedSeed optional fields WITHOUT holder_registration/source_registration.

Reference drive: ONE mutated field of a COPY of the positive case d21-fix28-migration-activate-full-admit = its JournalSeed
gains a `migrations_applied` watermark (different migration_id, same holder_name/service_type/label/source_name,
source_journal_pos 1000 > live 20):
  (a) re-registration: seed carries a DIFFERENT holder_registration (the pre-expiry registration of the same name):
      SPEC-06/07 6-component key -> no prior watermark -> ADMIT (reference ADMIT);
      RUNNERS:181/:267 4-component key -> 20 <= 1000 -> SERVICE_MIGRATION_INVALID;
  (b) control: seed with both registrations equal to the live migration's -> reference SERVICE_MIGRATION_INVALID;
  (c) seed shaped as RUNNERS:107 documents it (no registrations): the reference applies it to EVERY registration through an
      undocumented "legacy seed" wildcard fallback (tools/seallink_verifier.py:19926-19928) -> SERVICE_MIGRATION_INVALID;
      no normative text defines a registration-less key.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e24common import finish, read, run, run_case, security_cases  # noqa: E402

BASE = "d21-fix28-migration-activate-full-admit"


def arity(rel: str, ln: int) -> list[int]:
    line = read(rel).splitlines()[ln - 1]
    out = []
    for m in re.finditer(r"per-`\(([^)]*source_name[^)]*)\)`", line):
        out.append(len([p for p in m.group(1).split(",") if p.strip()]))
    return out


def main() -> None:
    anchors = [("spec/SPEC-06-grants-and-delegation.md", 212), ("spec/SPEC-07-services-and-portability.md", 43),
               ("vectors/RUNNERS.md", 181), ("vectors/RUNNERS.md", 267),
               ("decisions/ADR-032-four-proof-service-migration-and-receipt-key-parity.md", 33)]
    ar = {f"{r}:{n}": arity(r, n) for r, n in anchors}
    for k, v in ar.items():
        print(f"  {k}: watermark key arity {v}")
    seed_line = read("vectors/RUNNERS.md").splitlines()[106]
    seed_doc_has_regs = "holder_registration" in seed_line or "source_registration" in seed_line
    print(f"  vectors/RUNNERS.md:107 MigrationAppliedSeed optional fields mention registrations: {seed_doc_has_regs}")
    rc = json.loads(read("schemas/runner-contract.schema.json"))["$defs"]["MigrationAppliedSeed"]
    print(f"  runner-contract MigrationAppliedSeed properties: {sorted(rc['properties'])}")
    text_split = ar["spec/SPEC-06-grants-and-delegation.md:212"] == [6] and ar["spec/SPEC-07-services-and-portability.md:43"] == [6] \
        and ar["vectors/RUNNERS.md:181"] == [4] and ar["vectors/RUNNERS.md:267"] == [4] and not seed_doc_has_regs

    base = security_cases()[BASE]
    v_base = run_case(base)
    mp = base["inputs"]["migration"]["payload"]
    live_pos = base["inputs"]["export_bundle"]["source_journal_pos"]
    seed4 = {"migration_id": "11" * 32, "holder_name": mp["holder"]["name"], "service_type": mp["service_type"],
             "label": mp["label"], "source_name": mp["source_executor"]["name"], "source_journal_pos": 1000}
    seed6 = {**seed4, "holder_registration": mp["holder"]["registration"], "source_registration": mp["source_executor"]["registration"]}
    seed_rereg = {**seed6, "holder_registration": {"txid": "22" * 32, "vout": 0}}
    runs = {}
    for lbl, sd in (("a-rereg", seed_rereg), ("b-same-regs", seed6), ("c-runners107", seed4)):
        cc = copy.deepcopy(base)
        cc["inputs"]["journal"]["migrations_applied"] = [sd]
        runs[lbl] = run_case(cc)
    four_reading = "SERVICE_MIGRATION_INVALID" if live_pos < 1000 else "ADMIT"
    print(f"\n  base {BASE}: reference {v_base}; live source_journal_pos={live_pos}")
    print(f"  (a) seed for the same name under ANOTHER holder_registration (pos 1000): reference {runs['a-rereg']}; "
          f"SPEC 6-key -> ADMIT; RUNNERS:181/:267 4-key -> {four_reading}")
    print(f"  (b) seed with both live registrations (pos 1000)                       : reference {runs['b-same-regs']}")
    print(f"  (c) RUNNERS:107-shaped seed without registrations (pos 1000)            : reference {runs['c-runners107']} (undocumented wildcard fallback)")
    ok = (text_split and v_base == ("ADMIT", None) and runs["a-rereg"] == ("ADMIT", None)
          and runs["b-same-regs"] == ("REFUSE", "SERVICE_MIGRATION_INVALID") and four_reading == "SERVICE_MIGRATION_INVALID")
    finish(ok, "migration watermark key is 6-component in SPEC-06:212/SPEC-07:43/schema/reference but 4-component in RUNNERS:181/:267 "
               "(RUNNERS:107 seed fields omit registrations); re-registration copy: reference ADMIT, 4-component reading "
               "SERVICE_MIGRATION_INVALID; the reference also applies registration-less seeds as an unstated wildcard"
               if ok else "arity split not reproduced")


run(main)
