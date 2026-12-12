"""S1-H09 -- the attended-recovery epoch cutoff does not cover statements: superseded pre-loss statements replay after a lost store.

Class:    II (spec gap between SPEC-06 §6 item 5 and the SPEC-03 §3.1 statement anti-rollback /
          root-cancel "permanent" cancel marker; the reference implements the text as written)
Severity: LOW (requires a lost journal store and attended recovery; afterwards any still-valid
          statement issued before the boundary -- including superseded ones -- is admitted again, and
          root-cancel markers, which live only in the journal, are gone)

Claim
-----
After `JOURNAL_LOST`, SPEC-06 §6(5) re-establishes safety with a `recovery` entry and refuses every
fresh invocation / session-open / owner-command whose `iat < boundary_header_time` (`INVOKE_REPLAY`).
`seallink-statement/1` is not in that list and carries no other cutoff, so a statement issued before
the boundary and superseded before the loss (`MANIFEST_ROLLBACK` on the old journal) is admitted on
the recovered journal.  SPEC-03 §3.2/§3.1 also stores the root-cancel marker "that permanently blocks
activation" only as a journal `statement-head`.

Spec anchors
------------
* spec/SPEC-06-grants-and-delegation.md:223-224 (recovery entry; cutoff list: invocation,
  session-open, owner-command only).
* spec/SPEC-03-identity-and-custody.md:102 (statement anti-rollback), :212 (root-cancel marker is a
  `statement-head` that "permanently blocks activation").

Code anchors
------------
* tools/seallink_verifier.py:18853-19397 `verify_statement` (no `recovery_boundary_header_time`
  check; compare admit_and_reserve at 20167-20169 and the owner-command cutoff).

Proposed minimal fix
--------------------
Extend the recovery cutoff to statements: refuse `seallink-statement/1` with
`not_before < boundary_header_time` on a journal whose prior store was lost unless re-anchored by a
fresh CertEntryProof (certs set seq/pin) or a newer statement; keep root-cancel markers in the same
admin-owned durable record as the pending override.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H09"
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NAME = "id/s1h09"
S01 = "security-conformance-01-wire-identity-origin.json"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def key(label: str) -> dict:
    sk = sl.deterministic_privkey("poc-s1-h09:" + label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / S01).read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


OWNER, GRANT = key("owner"), key("grant")
OWNER_POL = {"kind": "key", "pk": OWNER["c"]}
REG = {"txid": h32("s1h09-registration"), "vout": 0}
PIN = {"name": NAME, "owner_policy": OWNER_POL, "registration": REG}


def main() -> int:
    ok = True
    chain = load("d28-statement-role-fresh")["inputs"]["chain"]
    man = {"network": "main", "owner": NAME, "seq": 1, "type": "seallink-manifest/1"}
    chain["names"][NAME] = sv.make_name_history(NAME, REG, OWNER_POL, {"link": {"grant": GRANT["x"]}, "m": {"h": sl.content_addr(man), "s": 1}},
                                                first_height=748000, update_height=749000)
    chain["manifests"][sl.content_addr(man)] = man
    rm.normalize_chain_fixture(chain)
    view = sv.ChainView(chain)

    oc_case = load("d19-mc2-oc-recovery-boundary-lt-refuse")
    recovery_journal_cfg = copy.deepcopy(oc_case["inputs"]["journal"])
    boundary = recovery_journal_cfg["initial_entries"][0]["body"]["boundary_header_time"]

    def statement(seq: int, body: str) -> dict:
        payload = {"body_sha256": h32(body), "genesis": GENESIS, "issuer": PIN, "network": "main",
                   "not_after": boundary + 86400, "not_before": boundary - 510, "seq": seq, "statement_kind": "profile-section",
                   "subject": {"section_kind": "org.example/bio", "visibility": "public"}, "type": "seallink-statement/1"}
        return sl.sign_envelope(payload, [GRANT["sk"]])

    s5, s7 = statement(5, "old bio"), statement(7, "new bio")
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    scope = (v.pinned_network, v.pinned_genesis)
    lost = sv.FencedJournal.from_dict({"journal_id": h32("s1h09-pre-loss")}, default_chain_scope=scope, enabled_modules=v.enabled_modules)
    a = v.verify_statement(s5, view, journal=lost)
    b = v.verify_statement(s7, view, journal=lost)
    c = v.verify_statement(s5, view, journal=lost)
    print(f"[setup] pre-loss journal: seq5 {a.verdict}, seq7 {b.verdict}; [control] replay seq5 -> {c.verdict} {c.refusal_code}")
    ok &= a.verdict == "ADMIT" and b.verdict == "ADMIT" and c.refusal_code == "MANIFEST_ROLLBACK"

    recovered = sv.FencedJournal.from_dict(recovery_journal_cfg, default_chain_scope=scope, enabled_modules=v.enabled_modules)
    print(f"[setup] recovered journal: continuity={recovered.check_continuity()}, boundary_header_time={recovered.recovery_boundary_header_time}, "
          f"cleared={recovered.recovery_boundary_cleared}")
    r = v.verify_statement(s5, view, journal=recovered)
    print(f"[defect] superseded pre-boundary statement (not_before={boundary - 510} < boundary={boundary}) after recovery -> {r.verdict} {r.refusal_code}")
    ok &= recovered.check_continuity() is None and r.verdict == "ADMIT"
    oc = bss.execute_security_case(oc_case)
    print(f"[control] owner-command with iat < boundary on the same kind of recovered journal (d19-mc2-oc-recovery-boundary-lt-refuse) -> {oc}")
    ok &= oc == ("REFUSE", "INVOKE_REPLAY")
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
