#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): runner inputs that are documented/schema-typed but ignored, and the reverse.

1. Documented post-condition assertions (RUNNERS.md:186 `log_checkpoint`: `expect_cumulative_entries_count`,
   `expect_peaks_len`; RUNNERS.md:189 `tier2_name_history`: `expect_bridged_pre_registration`) are typed in
   schemas/runner-contract.schema.json but never read by tools/build_security_suite.py and never used by a
   vector. A schema-valid case asserting a *wrong* value still passes in the reference harness, while a
   clean-room runner honouring the documented assertion fails it. These are exactly the draft.18
   D18-DEC-3 (checkpoints_peaks / cumulative count) and Page-1-bridge post-conditions.
2. Schema-accepted, undocumented, ignored: `verdict.journal`, `replay_journal_tamper.chain_scope`.
3. Read by the executor but forbidden by the closed contract (dead harness paths): `omit_chain_scope`
   (multi_step_journal, replay_journal_tamper) and `origin_bundles` (contract_assents). Consequence: SPEC-06
   §6 item 1 "omitting `chain_scope` fails closed `JOURNAL_LOST`" has no reachable vector.
4. Documented but rejected by the closed contract: `owner_command.expected_hosts` (RUNNERS.md:166).
5. RUNNERS.md:149 lists `trusted_origin_issuer_pins` as *required* for `init_verifier`; 3 of 4 cases omit it
   (schema: not required). JournalSeed `pos`, `commitment`, `statement_heads` are documented + typed but
   FencedJournal.from_dict never reads them (case branch-continuity-pos-gap sets pos=5).

Fix: read the assertion inputs in the executor (and add at least one vector each) or drop them from docs +
schema; drop/implement the ignored keys; allow `omit_chain_scope` (or `chain_scope: null`) and add a
JOURNAL_LOST vector; align RUNNERS.md required/optional columns with the schema.
"""
import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def branch_src(src, runner):
    i = src.index(f'if runner == "{runner}"')
    j = src.find("\n    if runner == ", i + 10)
    return src[i:j if j > 0 else len(src)]


def main() -> int:
    from _common import make_validator_registry, schemas
    from jsonschema import Draft202012Validator
    import build_security_suite as bss
    reg, _ = make_validator_registry()
    rc_id = schemas()["schemas/runner-contract.schema.json"]["$id"]
    vcase = Draft202012Validator({"$ref": rc_id + "#/$defs/SecurityCase"}, registry=reg)
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]
    props = {b["if"]["properties"]["runner"]["const"]: b["then"]["properties"]["inputs"]
             for b in rc["SecurityCase"]["allOf"]}
    src = open("tools/build_security_suite.py", encoding="utf-8").read()
    rows = {}
    for i, ln in enumerate(open("vectors/RUNNERS.md", encoding="utf-8"), 1):
        m = re.match(r"^\| `([a-z0-9_]+)` \|", ln)
        if m:
            rows[m.group(1)] = (i, ln)
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    used = lambda r, k: sum(1 for c in sec if c["runner"] == r and k in c["inputs"])  # noqa: E731
    ok = []

    # 1. dead documented assertions
    for runner, key, case_id, bad in (
            ("log_checkpoint", "expect_peaks_len", "d18-dec3-stateful-peaks-advance-admit", 52),
            ("log_checkpoint", "expect_cumulative_entries_count", "d18-dec3-stateful-peaks-advance-admit", 999999),
            ("tier2_name_history", "expect_bridged_pre_registration", "d18-dec5-tier2-page1-pre-registration-bridge-admit", False)):
        documented = f"`{key}`" in rows[runner][1]
        in_schema = key in props[runner]["properties"]
        read = f'"{key}"' in branch_src(src, runner)
        c = copy.deepcopy(next(x for x in sec if x["id"] == case_id))
        c["inputs"][key] = bad
        valid = not list(vcase.iter_errors(c))
        got = bss.execute_security_case(c)
        print(f"[1] {runner}.{key}: RUNNERS.md:{rows[runner][0]} documented={documented} schema={in_schema} "
              f"executor-reads={read} vectors-using={used(runner, key)}; {case_id} + {key}={bad!r} "
              f"(schema-valid={valid}) -> {got}")
        ok.append(documented and in_schema and not read and valid and got == ("ADMIT", None))

    # 2. schema-accepted, undocumented, ignored
    for runner, key in (("verdict", "journal"), ("replay_journal_tamper", "chain_scope")):
        documented = f"`{key}`" in rows[runner][1]
        print(f"[2] {runner}.{key}: schema={key in props[runner]['properties']} documented={documented} "
              f"executor-reads={chr(34) + key + chr(34) in branch_src(src, runner)}")
        ok.append(key in props[runner]["properties"] and not documented and f'"{key}"' not in branch_src(src, runner))

    # 3. read by executor, forbidden by contract
    for runner, key in (("multi_step_journal", "omit_chain_scope"), ("replay_journal_tamper", "omit_chain_scope"),
                        ("contract_assents", "origin_bundles")):
        print(f"[3] {runner}.{key}: executor-reads={chr(34) + key + chr(34) in branch_src(src, runner)} "
              f"schema-allows={key in props[runner]['properties']} (additionalProperties="
              f"{props[runner].get('additionalProperties')})")
        ok.append(f'"{key}"' in branch_src(src, runner) and key not in props[runner]["properties"])
    for i, ln in enumerate(open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8"), 1):
        if "omitting `chain_scope` fails closed `JOURNAL_LOST`" in ln:
            print(f"    spec/SPEC-06-grants-and-delegation.md:{i}: 'omitting `chain_scope` fails closed `JOURNAL_LOST`'")
    nulls = sum(1 for c in sec if '"chain_scope": null' in json.dumps(c["inputs"]))
    print(f"    vectors with chain_scope null / omit_chain_scope: {nulls}")

    # 4. documented but rejected
    oc = copy.deepcopy(next(x for x in sec if x["runner"] == "owner_command"))
    oc["inputs"]["expected_hosts"] = ["example.org"]
    errs = list(vcase.iter_errors(oc))
    print(f"[4] owner_command.expected_hosts documented at RUNNERS.md:{rows['owner_command'][0]}="
          f"{'`expected_hosts`' in rows['owner_command'][1]}; schema rejects it: {bool(errs)}")
    ok.append("`expected_hosts`" in rows["owner_command"][1] and bool(errs))

    # 5. required/optional + JournalSeed ignored keys
    iv = [c for c in sec if c["runner"] == "init_verifier"]
    req_cell = rows["init_verifier"][1].split("|")[3]
    print(f"[5] RUNNERS.md:{rows['init_verifier'][0]} init_verifier required column: {req_cell.strip()}; "
          f"cases omitting it: {sum('trusted_origin_issuer_pins' not in c['inputs'] for c in iv)}/{len(iv)}; "
          f"schema required: {props['init_verifier'].get('required')}")
    vsrc = open("tools/seallink_verifier.py", encoding="utf-8").read()
    fd = vsrc[vsrc.index("    def from_dict(cls, cfg"):vsrc.index("    def replay_persisted_entries(")]
    ign = [k for k in ("pos", "commitment", "statement_heads") if f'"{k}"' not in fd
           and k in rc["JournalSeed"]["properties"]]
    print(f"    JournalSeed keys typed in schema but never read by FencedJournal.from_dict: {ign}")
    ok.append("trusted_origin_issuer_pins" in req_cell and any("trusted_origin_issuer_pins" not in c["inputs"] for c in iv)
              and len(ign) == 3)

    if all(ok):
        print("CONFIRMED: runner contract, RUNNERS.md and the executor disagree on 11 input keys (3 documented "
              "assertions are dead, 2 accepted keys ignored, 3 executor keys unreachable, 1 documented key rejected)")
        return 0
    print(f"NOT REPRODUCED {ok}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
