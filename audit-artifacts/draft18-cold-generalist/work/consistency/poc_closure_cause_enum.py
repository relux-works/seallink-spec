#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): JournalEntry `closure.cause` admits a 9th, unregistered value.

Prose  spec/SPEC-06-grants-and-delegation.md:205 "Every `closure` entry carries a discriminated
       `ClosureSubject` covering ALL 8 `creates_closure = true` refusal codes (`GRANT_CLOSED`, ...,
       `LOG_COMPROMISED`)".
Registry registry/refusal-codes.json has exactly 8 codes with creates_closure=true; SINGLE_USE_CONSUMED is
       not a refusal code at all.
Schema schemas/invocation.schema.json:550 closure `cause` enum has 9 members incl. "SINGLE_USE_CONSUMED".
Other  SPEC-06:148 (Step 6a) keys INVOKE_REPLAY on a closure "closed specifically by `SINGLE_USE_CONSUMED`",
       while SPEC-06 §6 item 6 / ADR-031 Decision 1 say single-use consumption is carried by the unified
       `settlement` entry (`single_use_consumed`) and the dedicated single-use closure record was removed.
So a closed-schema-valid journal can contain a `closure` record whose cause the prose does not define;
two implementations replaying the same journal may accept/reject it or map it differently (GRANT_CLOSED
vs INVOKE_REPLAY).

Fix: either drop SINGLE_USE_CONSUMED from the closure `cause` enum (single-use stays on `settlement`) or
add it to SPEC-06 §6 as a defined non-refusal closure cause and update "ALL 8".
"""
import json
import os
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    from _common import make_validator_registry, schemas
    from jsonschema import Draft202012Validator
    inv = json.load(open("schemas/invocation.schema.json", encoding="utf-8"))
    cause = inv["$defs"]["JournalEntry"]["oneOf"][0]["properties"]["body"]["properties"]["cause"]["enum"]
    codes = {c["code"]: c for c in json.load(open("registry/refusal-codes.json", encoding="utf-8"))["codes"]}
    closing = sorted(c for c, v in codes.items() if v["creates_closure"])
    print(f"schema closure cause enum ({len(cause)}): {cause}")
    print(f"registry creates_closure=true ({len(closing)}): {closing}")
    extra = sorted(set(cause) - set(closing))
    print(f"enum members that are not closing refusal codes: {extra}; registered at all: "
          f"{[x in codes for x in extra]}")
    for i, ln in enumerate(open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8"), 1):
        if "ALL 8 `creates_closure = true` refusal codes" in ln:
            print(f"spec/SPEC-06-grants-and-delegation.md:{i}: '... covering ALL 8 `creates_closure = true` refusal codes ...'")
        if "SINGLE_USE_CONSUMED" in ln:
            k = ln.index("SINGLE_USE_CONSUMED")
            print(f"spec/SPEC-06-grants-and-delegation.md:{i}: ...{ln[max(0, k - 90):k + 60].strip()}...")
    reg, _ = make_validator_registry()
    v = Draft202012Validator({"$ref": schemas()["schemas/invocation.schema.json"]["$id"] + "#/$defs/JournalEntry"},
                             registry=reg)
    entry = {"type": "seallink-journal-entry/1", "journal_id": "11" * 32, "pos": 1, "prev_commitment": "22" * 32,
             "kind": "closure", "body": {"subject": {"subject_kind": "grant", "subject_id": "33" * 32},
                                         "cause": "SINGLE_USE_CONSUMED", "observed_at": 1795220000}}
    errs = list(v.iter_errors(entry))
    print(f"closure entry with cause SINGLE_USE_CONSUMED is schema-valid: {not errs}")
    if extra == ["SINGLE_USE_CONSUMED"] and "SINGLE_USE_CONSUMED" not in codes and len(closing) == 8 and not errs:
        print("CONFIRMED: closed JournalEntry schema accepts closure cause SINGLE_USE_CONSUMED, which is neither "
              "one of the 8 closing refusal codes SPEC-06 §6 enumerates nor a registered refusal code")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
