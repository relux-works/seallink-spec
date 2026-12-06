#!/usr/bin/env python3
"""PoC B-01 (draft.23): explicit `chain_scope: null` on `journal_cas_fence` is not derivable.

draft.23 resolved prior BLK-4 by (a) stating in RUNNERS §2.2 that an OMITTED JournalSeed.chain_scope binds to the
verifier pins and only an explicit `null` creates an unbound journal "tested under SPEC-06 §6(4)(1)", and (b)
rewriting SPEC-06 §6(1): "an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below".

SPEC-06 §6(4)(1): unbound (null) scope binds ONLY when pos == 0, witness_pos == 0, no explicit
witness_commitment, and any external_witness.{network, genesis} matches -> else CHAIN_MISMATCH;
(2) readable + matching journal_id & (network, genesis) -> else JOURNAL_LOST; (3) token/recovery -> JOURNAL_FENCED;
(4) CAS head comparison. SPEC-06 §6(2): every append MUST execute check_continuity() unconditionally.

This PoC evaluates that predicate (clean-room, from the text) on:
  part A: every vector whose seed/flattened journal carries an EXPLICIT chain_scope: null (5 rows);
  part B: (regression of prior BLK-4) every seed whose outcome depends on how an OMITTED scope is read.
CONFIRMED iff the explicit-null journal_cas_fence row `d19-mc1-cas-null-chain-scope-lost` (expected JOURNAL_LOST)
is not reproducible under any reading of the text while the other explicit-null rows are.
Run from repo root with the venv python (-P -s). Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

MAIN_G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
PINS = ("main", MAIN_G)
JOURNAL_CODES = {"CHAIN_MISMATCH", "JOURNAL_LOST", "JOURNAL_FENCED"}
OMITTED = object()


def c0(net, gen, jid):
    return B.h_tag("seallink-journal-init/1", B.jcs_bytes({"genesis": gen, "journal_id": jid, "network": net}))


def chain_commit(scope, jid, entries):
    cur = c0(scope[0], scope[1], jid)
    prev = None
    for i, e in enumerate(entries, 1):
        full = e if "type" in e else {"type": "seallink-journal-entry/1", "journal_id": jid, "pos": i,
                                      "prev_commitment": cur.hex(), "kind": e["kind"], "body": e["body"]}
        prev = cur
        cur = B.h_tag("seallink-journal-step/1", cur + B.jcs_bytes(full))
    return cur.hex(), (prev.hex() if prev else None)


def check_continuity(j, omitted_reading="bound", ew_commit_is_witness_commitment=False, null_is_lacking=False):
    """SPEC-06 §6(4) precedence at predicate level. Returns refusal code or None (continuity intact/pending).
    null_is_lacking: reading R3 - treat an explicit null like 'lacking chain_scope' (SPEC-06 §6(1)) so that a NON-EMPTY
    journal (pos > 0, witness_pos > 0 or a witness commitment set, counting external_witness.commitment) is JOURNAL_LOST."""
    if null_is_lacking and "chain_scope" in j and j["chain_scope"] is None:
        ew0 = j.get("external_witness")
        if (j.get("initial_entries") or j.get("witness_pos", 0) or "witness_commitment" in j
                or (ew0 is not None and "commitment" in ew0)):
            return "JOURNAL_LOST"
    if "chain_scope" in j:
        scope = tuple(j["chain_scope"]) if j["chain_scope"] else None
    elif "network" in j or "genesis" in j:
        scope = (j.get("network", PINS[0]), j.get("genesis", PINS[1]))
    else:
        scope = PINS if omitted_reading == "bound" else None
    entries = j.get("initial_entries") or []
    store_pos = len(entries)
    ew = j.get("external_witness")
    if scope is None:  # (1) unbound -> bind_chain
        explicit_wc = "witness_commitment" in j or (ew_commit_is_witness_commitment and ew is not None and "commitment" in ew)
        ok = (store_pos == 0 and j.get("witness_pos", 0) == 0 and not explicit_wc
              and (ew is None or (ew.get("network", PINS[0]) == PINS[0] and ew.get("genesis", PINS[1]) == PINS[1])))
        if not ok:
            return "CHAIN_MISMATCH"
        scope = PINS
    elif scope != PINS:
        return "CHAIN_MISMATCH"
    store_commit, prev_commit = chain_commit(scope, j["journal_id"], entries)
    # (2)
    if not j.get("witness_readable", True) or not j.get("store_readable", True):
        return "JOURNAL_LOST"
    if "pos" in j and j["pos"] != store_pos:  # RUNNERS §2.2 header-only snapshot rule
        return "JOURNAL_LOST"
    if j.get("witness_journal_id", j["journal_id"]) != j["journal_id"]:
        return "JOURNAL_LOST"
    if ew is not None:
        if ew.get("journal_id") != j["journal_id"] or ew.get("network", scope[0]) != scope[0] \
                or ew.get("genesis", scope[1]) != scope[1]:
            return "JOURNAL_LOST"
    # (3)
    if not j.get("write_token_active", True):
        return "JOURNAL_FENCED"
    fenced_at, ht = None, None
    for e in entries:
        body = e.get("body", {})
        if e.get("kind") == "recovery":
            fenced_at, ht = body["fenced_at"], body.get("boundary_header_time")
        elif e.get("kind") == "boundary" and fenced_at is not None:
            ht = max(ht or 0, body.get("header_time", 0))
    if fenced_at is not None and not (ht is not None and ht > fenced_at + 7200):
        return "JOURNAL_FENCED"
    if ew is not None and ew.get("active_write_token") != j.get("write_token", 1):
        return "JOURNAL_FENCED"
    # (4)
    if ew is not None:
        if ew["pos"] > store_pos:
            return "JOURNAL_FENCED"
        if ew["pos"] == store_pos and ew.get("commitment", store_commit) == store_commit:
            return None
        if store_pos == ew["pos"] + 1 and ew.get("commitment") == prev_commit:
            return None
        return "JOURNAL_LOST"
    wpos = j.get("witness_pos", store_pos)
    wc = j.get("witness_commitment", store_commit if wpos == store_pos else None)
    if wpos == store_pos and wc == store_commit:
        return None
    if store_pos == wpos + 1 and wc == prev_commit:
        return None
    return "JOURNAL_LOST"


def flat_jcf(inp):
    keys = ("journal_id", "chain_scope", "external_witness", "write_token", "initial_entries", "store_readable",
            "witness_readable", "witness_pos", "witness_journal_id", "witness_commitment", "write_token_active")
    j = {k: inp[k] for k in keys if k in inp}
    if j.get("external_witness", OMITTED) is None:
        j.pop("external_witness")
    return j


def wrong(pred, exp_v, exp_r):
    if exp_v != "REFUSE":
        return pred is not None
    if exp_r in JOURNAL_CODES:
        return pred != exp_r
    return False  # later-stage refusal, not decidable here


def main():
    try:
        md = "\n".join(B.runners_lines())
        s6 = open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
        q_runners = "only an explicit `\"chain_scope\": null` creates an unbound journal tested under `SPEC-06 §6(4)(1)`"
        q_s6a = "whereas an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below"
        q_s6b = "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches `(network, genesis)` -> else **`CHAIN_MISMATCH`**"
        q_s6c = "Every `append` MUST execute `check_continuity()` unconditionally"
        for q, src in ((q_runners, md), (q_s6a, s6), (q_s6b, s6), (q_s6c, s6)):
            assert q in src, q
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    lines = md.split("\n")
    print("RUNNERS.md:%d  ...%s..." % (B.find_line("only an explicit `\"chain_scope\": null`", lines), q_runners))
    s6l = s6.split("\n")
    for q in (q_s6a, q_s6b, q_s6c):
        ln = next(i for i, x in enumerate(s6l, 1) if q in x)
        print("SPEC-06:%d  ...%s..." % (ln, q))
    # ---------- part A: explicit null
    print("\nPart A - every vector with an explicit chain_scope: null")
    target = None
    a_rows = []
    for suite, cases in (("matrix", mat), ("security", sec)):
        for c in cases:
            inp = c["inputs"]
            if c["runner"] == "journal_cas_fence":
                j = flat_jcf(inp)
            else:
                j = inp.get("journal")
            if not isinstance(j, dict) or "chain_scope" not in j or j["chain_scope"] is not None:
                continue
            p1 = check_continuity(j)
            p2 = check_continuity(j, ew_commit_is_witness_commitment=True)
            p3 = check_continuity(j, null_is_lacking=True)
            exp_v, exp_r = c.get("expected_verdict", "REFUSE"), c["expected_refusal"]
            verdict1 = "continuity OK -> append/admission proceeds" if p1 is None else "REFUSE %s" % p1
            verdict2 = "continuity OK" if p2 is None else "REFUSE %s" % p2
            a_rows.append((c.get("id") or c.get("code"), c["runner"], exp_v, exp_r, p1, p2, p3))
            print("  %-48s %-18s expected=%s/%s  R1 text(4)(1)-> %s | R2 ew.commitment as witness_commitment-> %s | R3 null as 'lacking'-> %s"
                  % (c.get("id") or c.get("code"), c["runner"], exp_v, exp_r, verdict1, verdict2, p3 or "continuity OK"))
            if c["id"] == "d19-mc1-cas-null-chain-scope-lost":
                target = (c, j, p1, p2)
    others_ok = all(not wrong(r[4], r[2], r[3]) for r in a_rows if r[0] != "d19-mc1-cas-null-chain-scope-lost")
    readings = {}
    for idx, name in ((4, "R1"), (5, "R2"), (6, "R3")):
        readings[name] = [r[0] for r in a_rows if wrong(r[idx], r[2], r[3])]
    print("\n  rows mispredicted per reading: %s" % readings)
    # the appended body is identical to the ADMIT row d19-mc1-cas-rec-boundary-7201-cleared-admit
    same_body_admit = [c["id"] for c in sec if c["runner"] == "journal_cas_fence" and c["expected_verdict"] == "ADMIT"
                       and target and c["inputs"].get("append_body") == target[0]["inputs"].get("append_body")
                       and c["inputs"].get("append_kind") == target[0]["inputs"].get("append_kind")]
    if target:
        c, j, p1, p2 = target
        print("\n  target row: d19-mc1-cas-null-chain-scope-lost  note=%r" % c["note"])
        print("  ew.commitment == c(0)(main, pinned genesis, journal_id): %s; ew has network/genesis: %s"
              % (j["external_witness"]["commitment"] == c0(PINS[0], PINS[1], j["journal_id"]).hex(),
                 any(k in j["external_witness"] for k in ("network", "genesis"))))
        print("  identical (append_kind, append_body) ADMITs elsewhere: %s" % same_body_admit)
    # ---------- part B: regression of BLK-4 (omitted scope)
    rows = []
    for suite, cases in (("matrix", mat), ("security", sec)):
        for c in cases:
            inp = c["inputs"]
            j = flat_jcf(inp) if c["runner"] == "journal_cas_fence" else inp.get("journal")
            if not isinstance(j, dict) or "chain_scope" in j or "network" in j or "genesis" in j:
                continue
            r1, r2 = check_continuity(j, "bound"), check_continuity(j, "unbound")
            if r1 == r2:
                continue
            rows.append((c.get("id") or c.get("code"), c["runner"], c.get("expected_verdict", "REFUSE"), c["expected_refusal"], r1, r2))
    w1 = [r for r in rows if wrong(r[4], r[2], r[3])]
    w2 = [r for r in rows if wrong(r[5], r[2], r[3])]
    print("\nPart B - prior BLK-4 regression: %d seeds depend on the omitted-scope reading; RUNNERS 'bound' mispredicts %d %s; "
          "'unbound' mispredicts %d" % (len(rows), len(w1), [r[0] for r in w1], len(w2)))
    jcf_dep = [r for r in rows if r[1] == "journal_cas_fence"]
    print("  of which journal_cas_fence rows (top-level chain_scope is NOT a JournalSeed member; default stated only for "
          "JournalSeed): %d %s" % (len(jcf_dep), [r[0] for r in jcf_dep][:12]))
    if target and others_ok and target[2] is None and target[3] != "JOURNAL_LOST" and not w1 and all(readings.values()):
        print("RESULT: CONFIRMED d19-mc1-cas-null-chain-scope-lost expects JOURNAL_LOST but SPEC-06 §6(1)/(4)(1) give "
              "continuity OK (append -> ADMIT) [R2: %s]; the only JOURNAL_LOST reading (R3) breaks %s; all %d omitted-scope rows derive"
              % (target[3] or "continuity OK", readings["R3"], len(rows)))
        return 0
    print("RESULT: NOT-CONFIRMED (target=%s others_ok=%s w1=%d)" % (target[2:] if target else None, others_ok, len(w1)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
