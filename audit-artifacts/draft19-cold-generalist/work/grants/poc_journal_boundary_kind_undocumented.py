#!/usr/bin/env python3
"""GRANTS-05 PoC: the attended-recovery state machine that the schema, the reference and four
published vectors implement is NOT the one SPEC-06 §6 describes.  `JournalEntry(kind = "boundary")`
exists only in schemas/invocation.schema.json + tools/seallink_verifier.py; no normative prose,
RUNNERS.md row, CONFORMANCE.md line or ADR explains when it is written, that it lifts JOURNAL_FENCED,
or that it (not the `recovery` entry) defines the permanent replay cut-offs.

Normative citations
-------------------
* spec/SPEC-06-grants-and-delegation.md:208  continuity step (3): "attended-recovery `boundary` wait (`header_time > fenced_at + 7200s`) satisfied if a `recovery` entry is active"
* spec/SPEC-06-grants-and-delegation.md:209  the `recovery` entry carries "REQUIRED `fenced_at`, `boundary_height`, and `boundary_header_time`
                                             (the confirmed ledger block satisfying `boundary_header_time > fenced_at + 7200s` ...)"
                                             -> only ONE entry kind, already carrying a satisfying block; nothing about prev/new_write_token
* spec/SPEC-06-grants-and-delegation.md:210-211  cut-offs are defined on `boundary_header_time` / `boundary_height` (fields of the recovery entry)
* schemas/invocation.schema.json             JournalEntry oneOf: kind "recovery" requires [fenced_at, prev_write_token, new_write_token,
                                             boundary_height, boundary_header_time]; separate kind "boundary" {block_height, block_hash, header_time}
* tools/seallink_verifier.py:1437-1448       recovery with boundary_header_time <= fenced_at + 7200 is ACCEPTED, its boundary_* values are DROPPED,
                                             journal stays fenced
* tools/seallink_verifier.py:1464-1470       a later `boundary` entry lifts the fence and sets cut-offs to max(..., its header_time / block_height)
* vectors/security-conformance.json          d19-mc1-cas-rec-boundary-7200-still-fenced, d19-mc1-cas-bnd-entry-7200-still-fenced,
                                             d19-mc1-cas-bnd-entry-7201-cleared-admit, d19-mc1-jcf-noew-recovery-fenced (rules tag: SL-GRNT-008 = receipts)

* spec/SPEC-06-grants-and-delegation.md:212  burn: "marking those invocations `uncertain`" - yet vector d19-mc1-inv-uncertain-settlement-not-cached-from-receipt-store
                                             demands REFUSE INVOKE_REPLAY (not UNCERTAIN) when such an invocation is re-presented

What a clean-room implementer cannot derive from prose (each shown below on the reference):
 1. a `recovery` entry whose own boundary does not satisfy the inequality must be journaled (not rejected);
 2. a `boundary` entry kind exists and un-fences;
 3. after 1+2 the INVOKE_REPLAY cut-off is the `boundary` entry's header_time, not `recovery.boundary_header_time`
    -> an invocation with recovery.boundary_header_time <= iat < boundary.header_time is ADMIT under a literal
       reading of :210 and REFUSE INVOKE_REPLAY on the reference.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32 = rm._h32


def prose_mentions() -> dict[str, int]:
    """Count places where normative/companion prose defines a journal entry of kind "boundary"."""
    pats = [r'kind\s*=\s*"boundary"', r'kind="boundary"', r'`boundary`\s+(journal\s+)?entr', r'JournalEntry\(kind\s*=\s*"boundary"', r'block_height.{0,40}block_hash.{0,40}header_time']
    files = [os.path.join("spec", x) for x in sorted(os.listdir(os.path.join(REPO, "spec")))]
    files += [os.path.join("profiles", x) for x in sorted(os.listdir(os.path.join(REPO, "profiles")))]
    files += [os.path.join("decisions", x) for x in sorted(os.listdir(os.path.join(REPO, "decisions")))]
    files += ["vectors/RUNNERS.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md", "registry/object-types.json"]
    hits: dict[str, int] = {}
    for rel in files:
        if not os.path.isfile(os.path.join(REPO, rel)):
            continue
        txt = open(os.path.join(REPO, rel), encoding="utf-8").read()
        n = sum(len(re.findall(p, txt)) for p in pats)
        if n:
            hits[rel] = n
    return hits


def main() -> int:
    hits = prose_mentions()
    print(f"prose/companion documents defining a journal entry kind 'boundary': {hits or 'NONE (0 files)'}")
    sch = json.load(open(os.path.join(REPO, "schemas", "invocation.schema.json")))
    kinds = {b["properties"]["kind"]["const"]: b["properties"]["body"].get("required") for b in sch["$defs"]["JournalEntry"]["oneOf"]}
    print(f"schema JournalEntry kinds: {sorted(kinds)}")
    print(f"schema recovery.required = {kinds['recovery']}   (prose :209 lists only fenced_at, boundary_height, boundary_header_time)")
    print(f"schema boundary.required = {kinds['boundary']}")

    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        cases = {c["id"]: c for c in json.load(fh)["cases"]}
    vec_ok = True
    for cid in ("d19-mc1-cas-rec-boundary-7200-still-fenced", "d19-mc1-cas-bnd-entry-7200-still-fenced", "d19-mc1-cas-bnd-entry-7201-cleared-admit"):
        c = cases[cid]
        got = bss.execute_security_case(copy.deepcopy(c))
        kinds_used = [e["kind"] for e in c["inputs"].get("initial_entries", [])]
        print(f"published vector {cid}: seeds {kinds_used}, expects {(c['expected_verdict'], c['expected_refusal'])}, reference -> {got}, rules={c['rules']}")
        vec_ok &= got == (c["expected_verdict"], c["expected_refusal"])

    # A burned reservation re-presented after recovery: prose :212 says such invocations are "mark[ed] `uncertain`"
    # (Step 5.6 answer for uncertain = UNCERTAIN), the published vector demands REFUSE INVOKE_REPLAY.
    cb = cases["d19-mc1-inv-uncertain-settlement-not-cached-from-receipt-store"]
    got_b = bss.execute_security_case(copy.deepcopy(cb))
    iat_b = cb["inputs"]["invocation"]["payload"]["iat"]
    bt_b = [e["body"]["boundary_header_time"] for e in cb["inputs"]["journal"]["initial_entries"] if e["kind"] == "recovery"][0]
    print(f"published vector {cb['id']}: iat={iat_b} >= boundary_header_time={bt_b} (cut-off not applicable), burned-uncertain invocation re-presented "
          f"-> expects {(cb['expected_verdict'], cb['expected_refusal'])}, reference -> {got_b}   (prose :212 + :146 read as UNCERTAIN)")
    vec_ok &= got_b == ("REFUSE", "INVOKE_REPLAY") and iat_b >= bt_b

    # Reference state machine on a concrete timeline
    f = rm._base_invocation_fixture()
    now = f["chain"]["now"]
    fenced_at = now - 7300
    rec_bt = fenced_at + 7200            # == now - 100 : does NOT satisfy "> fenced_at + 7200"
    bnd_bt = fenced_at + 7250            # == now - 50  : satisfies it
    j = sv.FencedJournal(_h32("poc5-j"), chain_scope=("main", G))
    j.append("recovery", {"boundary_header_time": rec_bt, "boundary_height": 750001, "fenced_at": fenced_at, "new_write_token": 2, "prev_write_token": 1})
    print(f"1. recovery(boundary_header_time = fenced_at + 7200) accepted at pos {j.pos}; check_continuity() = {j.check_continuity()}; "
          f"cut-offs = ({j.recovery_boundary_height}, {j.recovery_boundary_header_time})")
    st1 = (j.pos, j.check_continuity(), j.recovery_boundary_header_time)
    j.append("boundary", {"block_hash": _h32("poc5-blk"), "block_height": 750003, "header_time": bnd_bt})
    print(f"2. boundary(header_time = fenced_at + 7250) accepted at pos {j.pos}; check_continuity() = {j.check_continuity()}; "
          f"cut-offs = ({j.recovery_boundary_height}, {j.recovery_boundary_header_time})")
    st2 = (j.check_continuity(), j.recovery_boundary_height, j.recovery_boundary_header_time)

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    res = {}
    for label, iat in (("iat = recovery.boundary_header_time + 10 (< boundary.header_time)", rec_bt + 10), ("iat = boundary.header_time", bnd_bt)):
        p = dict(copy.deepcopy(f["invocation"]["payload"]), iat=iat, nonce=_h32("poc5-" + str(iat)))
        inv = sl.sign_envelope(p, [f["_keys"]["agent_req"]["sk"]])
        r = v.admit_and_reserve(inv, f["bundle"], sv.ChainView(f["chain"]), j, f["executor_cfg"], actual_message_meta=f["actual_message_meta"])
        res[label] = (r.verdict, r.refusal_code)
        print(f"3. invocation with {label}: {r.verdict} {r.refusal_code}")
    vals = list(res.values())
    ok = (
        not hits
        and "boundary" in kinds
        and vec_ok
        and st1 == (1, "JOURNAL_FENCED", None)
        and st2 == (None, 750003, bnd_bt)
        and vals[0] == ("REFUSE", "INVOKE_REPLAY")
        and vals[1][0] == "ADMIT"
    )
    if ok:
        print("CONFIRMED: journal kind 'boundary' and the two-step recovery/boundary cut-off semantics are mandated by schema+vectors+reference but defined nowhere in prose")
        return 0
    print("NOT REPRODUCED: " + repr((hits, vec_ok, st1, st2, vals)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
