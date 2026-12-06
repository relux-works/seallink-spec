#!/usr/bin/env python3
"""PoC B: the JournalSeed `chain_scope` default is not derivable from the corpus.

RUNNERS.md §2.2 (line 91): seed `network`/`genesis` or `chain_scope` are optional and an omitted scope
"defaults to verifier (pinned_network, pinned_genesis)" (i.e. a BOUND journal).
SPEC-06 §6(4)(1): an UNBOUND (null) chain_scope binds only when pos == 0, witness_pos == 0, no explicit
witness_commitment, and any external_witness.{network, genesis} matches -> else CHAIN_MISMATCH; a BOUND
journal whose external witness (network, genesis) mismatches fails step (2) -> JOURNAL_LOST.

The PoC implements SPEC-06 §6(4) check_continuity() at predicate level for every JournalSeed / flattened
journal_cas_fence journal whose outcome depends on how an *omitted* scope is read, under:
  R1 = RUNNERS §2.2 literal: omitted scope -> bound to verifier pins (main, mainnet genesis)
  R2 = omitted scope == unbound (null) -> SPEC-06 §6(4)(1) bind_chain rules
and compares with the vectors' expected outcome. CONFIRMED iff neither reading reproduces every vector.
Clean-room: reads only vectors/RUNNERS.md, spec/SPEC-06, and vectors/*.json.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

MAIN_G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
PINS = ("main", MAIN_G)
JOURNAL_CODES = {"CHAIN_MISMATCH", "JOURNAL_LOST", "JOURNAL_FENCED"}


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


def check_continuity(j, reading):
    """SPEC-06 §6(4) precedence, predicate level. Returns refusal code or None (continuity OK)."""
    if "chain_scope" in j:
        scope = tuple(j["chain_scope"]) if j["chain_scope"] else None
    elif "network" in j or "genesis" in j:
        scope = (j.get("network", PINS[0]), j.get("genesis", PINS[1]))
    else:
        scope = PINS if reading == "R1" else None
    entries = j.get("initial_entries") or []
    store_pos = len(entries)
    ew = j.get("external_witness")
    wpos = j.get("witness_pos", 0 if scope is None else None)
    # (1) chain_scope binding
    if scope is None:
        ok = (store_pos == 0 and j.get("witness_pos", 0) == 0 and "witness_commitment" not in j
              and (ew is None or (ew.get("network", PINS[0]) == PINS[0] and ew.get("genesis", PINS[1]) == PINS[1])))
        if not ok:
            return "CHAIN_MISMATCH"
        scope = PINS
    elif scope != PINS:
        return "CHAIN_MISMATCH"
    store_commit, prev_commit = chain_commit(scope, j["journal_id"], entries)
    # (2) readability, journal_id, (network, genesis)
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
    # (3) write token + attended-recovery boundary wait (SPEC-06 §6(4)(3): header_time > fenced_at + 7200s)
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
    # (4) head comparison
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
    if j.get("external_witness") is None:
        j.pop("external_witness", None)
    return j


def main():
    try:
        md = B.runners_lines()
        s6 = open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
        l91 = md[90]
        assert "defaults to verifier `(pinned_network, pinned_genesis)`" in l91
        assert "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`" in s6
        assert "omitting `chain_scope` fails closed `JOURNAL_LOST`" in s6
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    print("RUNNERS.md:91  ...`network` & `genesis` or `chain_scope` (`null` or `[network, genesis]`; "
          "defaults to verifier `(pinned_network, pinned_genesis)`)...")
    print("SPEC-06 §6(1)  ...omitting `chain_scope` fails closed `JOURNAL_LOST`...")
    print("SPEC-06 §6(4)  ...if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, "
          "no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches -> else `CHAIN_MISMATCH`")
    rows = []
    for suite, cases in (("matrix", mat), ("security", sec)):
        for c in cases:
            inp = c["inputs"]
            if c["runner"] == "journal_cas_fence":
                j = flat_jcf(inp)
            else:
                j = inp.get("journal")
            if not isinstance(j, dict) or "chain_scope" in j or "network" in j or "genesis" in j:
                continue
            r1, r2 = check_continuity(j, "R1"), check_continuity(j, "R2")
            if r1 == r2:
                continue
            exp_v = c.get("expected_verdict", "REFUSE")
            exp_r = c["expected_refusal"]
            rows.append((suite, c.get("id") or c.get("code"), c["runner"], exp_v, exp_r, r1, r2))

    def wrong(pred, exp_v, exp_r):
        if exp_v != "REFUSE":
            return pred is not None  # a journal-stage refusal cannot coexist with a non-REFUSE verdict
        if exp_r in JOURNAL_CODES:
            return pred != exp_r
        return False  # later-stage refusal: not decidable at predicate level

    w1 = [r for r in rows if wrong(r[5], r[3], r[4])]
    w2 = [r for r in rows if wrong(r[6], r[3], r[4])]
    print("\nseeds whose continuity outcome depends on the omitted-scope reading: %d" % len(rows))
    for r in rows:
        tag = ("R1-WRONG " if r in w1 else "") + ("R2-WRONG" if r in w2 else "")
        print("  %-8s %-58s %-18s expected=%s/%s  R1->%s  R2->%s  %s" % (r[0], r[1][:58], r[2], r[3], r[4], r[5], r[6], tag))
    byid = {c["id"]: c for c in sec}
    for r in w1:
        c = byid.get(r[1])
        if c and c["runner"] == "invocation":
            i = c["inputs"]
            print("  %s: chain=(%s,%s..) invocation=(%s,%s..) pinned_network=%s -> only the journal can yield CHAIN_MISMATCH; "
                  "seed=%s" % (r[1], i["chain"]["network"], i["chain"]["genesis"][:12], i["invocation"]["payload"].get("network"),
                               i["invocation"]["payload"].get("genesis", "")[:12], i.get("pinned_network", "<default main>"),
                               sorted(i["journal"])))
            print("     note: %s" % c["note"])
    print("\nR1 (RUNNERS §2.2 literal) contradicts %d vector(s): %s" % (len(w1), [r[1] for r in w1]))
    print("R2 (omitted == unbound)   contradicts %d vector(s): %s" % (len(w2), [r[1] for r in w2][:12]))
    if w1 and w2:
        print("RESULT: CONFIRMED no reading of an omitted JournalSeed chain_scope reproduces all vectors "
              "(RUNNERS-literal R1 mispredicts %d rows, unbound R2 mispredicts %d rows)" % (len(w1), len(w2)))
        return 0
    print("RESULT: NOT-CONFIRMED a single reading reproduces all vectors (R1 wrong=%d, R2 wrong=%d)" % (len(w1), len(w2)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
