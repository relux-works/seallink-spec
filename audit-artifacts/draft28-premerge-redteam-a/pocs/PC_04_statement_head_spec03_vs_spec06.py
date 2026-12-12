"""PC-04 (= S1 contradiction C-2; root cause of S1-H08) -- statement-head floors: SPEC-03:102 vs SPEC-06:218.

Class:    II (two normative texts contradict; the reference and the vector corpus follow SPEC-03)
Severity: MEDIUM (clean-room security divergence on anti-rollback; the SPEC-06 reading is the
          safer one, the SPEC-03 reading enables the S1-H08 replay)

Claim
-----
SPEC-03 §3.1 scopes the device watermark to the authenticated devices-set epoch ("A newer
authenticated set starts a fresh device watermark") and lets a role head supersede a device head
only with `role.seq >= device.seq` or a strictly later `not_before`.  SPEC-06 §6 summarises the
same journal rule as "`device` bounded below by `max(prev_device, prev_role)` and `role` bounded
below by `prev_role`" -- no set scoping, no time-based supersession.  For the inputs below the two
texts give opposite verdicts; the reference (FencedJournal.append and verify_statement share
`_statement_advance`) and the d28 vectors follow SPEC-03.

Spec anchors
------------
* spec/SPEC-03-identity-and-custody.md:102 (fresh device watermark per set; role supersession rule).
* spec/SPEC-06-grants-and-delegation.md:218 ("device bounded below by max(prev_device, prev_role)
  and role bounded below by prev_role").
* schemas/invocation.schema.json (statement-head description "seq >= max(prev_device_for_set, prev_role)") sides with SPEC-03.

Code anchors
------------
* tools/seallink_verifier.py:1084-1122 (`_role_recovers`, `_statement_advance`).
* Vectors: security-conformance-03 `d28-head-newer-set` (ADMIT), `d28-head-owner-equal-time`
  (REFUSE), `d28-head-earlier-set` (REFUSE although SPEC-06 admits identical (seq, statement_id)
  idempotently); controls `d28-head-before-owner`, `d28-head-owner-fresh` (both texts agree);
  security-conformance-01 `d28-statement-device-new-set` (ADMIT) / `d28-statement-device-same-set` (REFUSE).

Proposed minimal fix
--------------------
Make SPEC-06:218 a pure cross-reference to SPEC-03 §3.1 (or restate the set-scoped rule verbatim),
and adopt the S1-H08 fix (time floor across set epochs) in SPEC-03 so the surviving rule is safe.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402

ID = "PC-04"


def load(file: str, cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / file).read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def spec06_literal(saved: dict, incoming: dict) -> str:
    """SPEC-06:218 read literally: device >= max(prev_device, prev_role); role >= prev_role; equal seq needs equal id."""
    prev_device = saved["seq"] if saved["signer_class"] == "device" else 0
    prev_role = saved["seq"] if saved["signer_class"] == "role" else 0
    floor = max(prev_device, prev_role) if incoming["signer_class"] == "device" else prev_role
    if incoming["seq"] < floor:
        return "MANIFEST_ROLLBACK"
    same_class = saved["signer_class"] == incoming["signer_class"]
    if same_class and incoming["seq"] == saved["seq"] and incoming["statement_id"] != saved["statement_id"]:
        return "MANIFEST_ROLLBACK"
    return "ADMIT"


def main() -> int:
    ok = True
    rows = [
        ("security-conformance-03-grants-sessions-modules.json", "d28-head-newer-set", True),
        ("security-conformance-03-grants-sessions-modules.json", "d28-head-owner-equal-time", True),
        ("security-conformance-03-grants-sessions-modules.json", "d28-head-earlier-set", True),
        ("security-conformance-03-grants-sessions-modules.json", "d28-head-before-owner", False),
        ("security-conformance-03-grants-sessions-modules.json", "d28-head-owner-fresh", False),
    ]
    for file, cid, expect_divergence in rows:
        case = load(file, cid)
        verdict, code = bss.execute_security_case(case)
        ref = "ADMIT" if verdict == "ADMIT" else code
        saved = case["inputs"]["initial_entries"][0]["body"]
        incoming = case["inputs"]["append_body"]
        lit = spec06_literal(saved, incoming)
        tag = "[defect]" if expect_divergence else "[control]"
        print(f"{tag} {cid}: saved {saved['signer_class']} seq={saved['seq']} set={saved.get('devices_set_head_seq')} nb={saved.get('not_before')} | "
              f"incoming {incoming['signer_class']} seq={incoming['seq']} set={incoming.get('devices_set_head_seq')} nb={incoming.get('not_before')}")
        print(f"        reference/vector (SPEC-03:102) -> {ref}; SPEC-06:218 literal -> {lit}")
        ok &= ref == ("ADMIT" if case["expected_verdict"] == "ADMIT" else case["expected_refusal"])
        ok &= (ref != lit) if expect_divergence else (ref == lit)

    # End-to-end statement variant pinned by the corpus (device seq 5 under set 1, prior device head MAX under set 0).
    st = load("security-conformance-01-wire-identity-origin.json", "d28-statement-device-new-set")
    verdict, code = bss.execute_security_case(st)
    head = st["inputs"]["journal"]["statement_heads"][0]
    print(f"[defect] d28-statement-device-new-set: prior device head seq={head['seq']} set={head['devices_set_head_seq']}, "
          f"statement seq={st['inputs']['statement']['payload']['seq']} -> reference {verdict} {code}; SPEC-06:218 literal -> MANIFEST_ROLLBACK")
    ok &= verdict == "ADMIT"
    same = load("security-conformance-01-wire-identity-origin.json", "d28-statement-device-same-set")
    verdict2, code2 = bss.execute_security_case(same)
    print(f"[control] d28-statement-device-same-set -> reference {verdict2} {code2}; SPEC-06:218 literal -> MANIFEST_ROLLBACK")
    ok &= verdict2 == "REFUSE" and code2 == "MANIFEST_ROLLBACK"
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
