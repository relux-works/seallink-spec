"""S4-C9 -- runner-contract LogHeadSeed admits journal states that the normative journal schema forbids; one such
schema-valid seed crashes the reference with an unhandled KeyError.

ID(s):     S4-C9 (S4 section contradiction list C9)
Class:     II  (conformance-harness schema vs normative journal-entry schema), with a reference robustness
           defect on the harness path
Severity:  LOW (only reachable through runner seeds / operator-supplied journal state; a live FencedJournal
           cannot persist such a head because append() enforces the full log-head body)

Claim.  `schemas/runner-contract.schema.json#/$defs/LogHeadSeed` makes `denials_root`, `terminal` and the
issuer fields optional (and allows max_seq > 4096 / confirmed_height 0), whereas the normative journal
entry (`schemas/invocation.schema.json`, kind "log-head") requires them and FencedJournal.append enforces
them (tools/seallink_verifier.py:1272).  FencedJournal.from_dict loads `log_heads` seeds verbatim
(:1535-1539), and the warm handover path dereferences `ex_pred["denials_root"]` unguarded
(:12789 `tail_anchor_dr = ex_pred["denials_root"]`).  A seed that is valid under the harness schema
therefore makes `verify_log_checkpoint` raise KeyError through the official public case runner instead of
returning a refusal tuple (SL-ARCH-002 deterministic 3-tuple).  Control: the full seed admits, and the
same body is rejected by the normative FencedJournal.append.

Spec anchors:  schemas/runner-contract.schema.json ($defs/LogHeadSeed); schemas/invocation.schema.json
               (log-head body); vectors/RUNNERS.md:113; spec/SPEC-00-architecture.md (SL-ARCH-002).
Code anchors:  tools/seallink_verifier.py:1535-1539 (seed load), :1272 (append requirements), :12789.
Minimal fix:   Make LogHeadSeed require the same fields/bounds as the journal log-head body (or validate seeds
               through FencedJournal.append), and use ex_pred.get("denials_root") with a fail-closed refusal.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-C9"
CASE = "d18-dec3-65th-stateful-handover-o1-admit"


def seeded(case):
    case = copy.deepcopy(case)
    j = case["inputs"]["journal"]
    j["log_heads"] = {e["body"]["log_id"]: e["body"] for e in j.pop("initial_entries") if e["kind"] == "log-head"}
    return case


def main() -> int:
    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    base = seeded(next(c for c in doc["cases"] if c["id"] == CASE))
    pred = base["inputs"]["checkpoint"]["payload"]["predecessor_log_id"]
    full = base["inputs"]["journal"]["log_heads"][pred]
    partial = {k: v for k, v in full.items() if k != "denials_root"}
    seed_schema = "schemas/runner-contract.schema.json#/$defs/LogHeadSeed"
    s_full = sv.validate_against_schema(seed_schema, full, require_jsonschema=True)
    s_part = sv.validate_against_schema(seed_schema, partial, require_jsonschema=True)
    js = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/JournalSeed",
                                    {**base["inputs"]["journal"], "log_heads": {**base["inputs"]["journal"]["log_heads"], pred: partial}},
                                    require_jsonschema=True)
    print(f"LogHeadSeed schema: full seed {s_full or 'PASS'}, seed without denials_root {s_part or 'PASS'}, enclosing JournalSeed {js or 'PASS'}")
    j = sv.FencedJournal(sl.sha256(b"audit-c9").hex(), chain_scope=("main", base["inputs"]["chain"]["genesis"]))
    try:
        j.append("log-head", partial)
        normative = "accepted"
    except (ValueError, KeyError, RuntimeError) as exc:
        normative = f"rejected ({exc!r})"
    print(f"normative FencedJournal.append of the same body: {normative}")
    ok = s_full is None and s_part is None and js is None and normative.startswith("rejected")

    # (b) Control: the full seed is admitted through the public runner.
    got = bss.execute_security_case(copy.deepcopy(base))
    print(f"control: warm handover with full seed -> {got}")
    ok &= got == ("ADMIT", None)

    # (a) Defect: the harness-valid partial seed crashes the reference instead of refusing.
    bad = copy.deepcopy(base)
    bad["inputs"]["journal"]["log_heads"][pred] = partial
    try:
        res = bss.execute_security_case(bad)
        crashed = None
    except Exception as exc:  # noqa: BLE001 -- the point is that an exception escapes the public API
        res, crashed = None, exc
    print(f"defect: warm handover with schema-valid seed lacking denials_root -> {res if crashed is None else 'unhandled exception ' + repr(crashed)}")
    ok &= isinstance(crashed, KeyError)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
