#!/usr/bin/env python3
"""Slice B verified-clean checks that are not covered by a PoC (each prints PASS/FAIL + evidence).
C1 zero bare/open object placeholders reachable from JournalSeed and LogCtx (claim RUNNERS §2.2 / D22-FIX-10).
C2 JournalSeed `sessions` keys == SHA256(UTF8(token)) and `auth_nonces` keys == presented challenge/upgrade nonce.
C3 full-form `initial_entries`: journal_id == seed journal_id, pos == 1..N, prev_commitment == c(n-1) (SPEC-06 §6 c(0)/c(n)).
C4 JournalEntryShorthand bodies identical to invocation.schema.json JournalEntry bodies (12/12 kinds).
C5 `actual_quota_usage` keys: well-formed "<kind>|<resource>|<unit>|<window>" or the vector expects WIRE_MEMBER (RUNNERS §4).
C6 raw_wire exactly-one-of {object, raw_bytes_hex, raw_bytes_utf8}: schema oneOf + vectors.
C7 module tag counts (CHANGELOG draft.22) and matrix 90/90 registry coverage with code == expected_refusal.
C8 RUNNERS §3.1 `origin_anchor_txid` (never `origin_txid`) across all vectors.
C9 draft.21 H-2: `expected_host_id` absent everywhere; `local_host_id` in schema + vectors; `account_upgraded` documented.
Run from repo root with the venv python. Exit 0 if all PASS else 1.
"""
import collections
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

MAIN_G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def open_objects(defname, rc, sbi):
    seen, out = set(), []

    def isopen(n):
        if not isinstance(n, dict):
            return False
        t = n.get("type")
        if not (t == "object" or (isinstance(t, list) and "object" in t)):
            return False
        if isinstance(n.get("additionalProperties"), dict) or n.get("additionalProperties") is False:
            return False
        return not any(k in n for k in ("$ref", "oneOf", "anyOf", "allOf", "propertyNames")) or \
            ("properties" in n and n.get("additionalProperties") is not False)

    def walk(node, base, path):
        if isinstance(node, dict):
            if isopen(node):
                out.append("/".join(map(str, path)))
            for k, v in node.items():
                if k == "$ref":
                    tgt, nb = B.resolve_ref(v, base, sbi)
                    key = (nb, v.split("#")[-1])
                    if key not in seen:
                        seen.add(key)
                        walk(tgt, nb, path + ["->" + v])
                elif k not in ("description", "const", "enum"):
                    walk(v, base, path + [k])
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, base, path + [i])
    walk(rc["$defs"][defname], rc["$id"], [defname])
    return out


def main():
    rc = B.load(B.RC_SCHEMA)
    sbi = B.schemas_by_id()
    inv = B.load("schemas/invocation.schema.json")
    sec = B.load(B.SEC)
    mat = B.load(B.MAT)
    cases = [("security", c) for c in sec["cases"]] + [("matrix", c) for c in mat["cases"]]
    res = []
    # C1
    o1, o2 = open_objects("JournalSeed", rc, sbi), open_objects("LogCtx", rc, sbi)
    res.append(("C1", not o1 and not o2, "open placeholders reachable: JournalSeed=%d LogCtx=%d" % (len(o1), len(o2))))
    # C2
    s_ok = s_bad = n_ok = n_bad = 0
    for _, c in cases:
        j = c["inputs"].get("journal")
        if not isinstance(j, dict):
            continue
        blob = json.dumps(c["inputs"])
        toks = set(re.findall(r'"(?:token|bearer_token|expect_bearer_token)": "([^"]+)"', blob))
        hs = {hashlib.sha256(t.encode("utf-8")).hexdigest() for t in toks}
        for k in j.get("sessions", {}):
            s_ok, s_bad = (s_ok + 1, s_bad) if k in hs else (s_ok, s_bad + 1)
        presented = set()

        def nn(o):
            if isinstance(o, dict):
                if o.get("type") in ("seallink-auth-challenge/1", "seallink-auth-upgrade/1") and "nonce" in o:
                    presented.add(o["nonce"])
                for v in o.values():
                    nn(v)
            elif isinstance(o, list):
                for v in o:
                    nn(v)
        nn(c["inputs"])
        for k in j.get("auth_nonces", {}):
            n_ok, n_bad = (n_ok + 1, n_bad) if k in presented else (n_ok, n_bad + 1)
    res.append(("C2", s_bad == 0 and n_bad == 0 and s_ok and n_ok,
                "sessions keyed by SHA256(UTF8(token)) %d/%d ; auth_nonces keyed by presented nonce %d/%d"
                % (s_ok, s_ok + s_bad, n_ok, n_ok + n_bad)))
    # C3
    seeds = full = bad = 0
    for _, c in cases:
        j = c["inputs"].get("journal")
        if not isinstance(j, dict) or not j.get("initial_entries"):
            continue
        seeds += 1
        if "chain_scope" in j and j["chain_scope"]:
            net, gen = j["chain_scope"]
        else:
            net, gen = j.get("network", "main"), j.get("genesis", MAIN_G)
        cur = B.h_tag("seallink-journal-init/1", B.jcs_bytes({"genesis": gen, "journal_id": j["journal_id"], "network": net}))
        for i, e in enumerate(j["initial_entries"], 1):
            if "type" in e:
                full += 1
                if e["journal_id"] != j["journal_id"] or e["pos"] != i or e["prev_commitment"] != cur.hex():
                    bad += 1
                fe = e
            else:
                fe = {"type": "seallink-journal-entry/1", "journal_id": j["journal_id"], "pos": i,
                      "prev_commitment": cur.hex(), "kind": e["kind"], "body": e["body"]}
            cur = B.h_tag("seallink-journal-step/1", cur + B.jcs_bytes(fe))
    res.append(("C3", bad == 0 and full > 0, "%d seeds with initial_entries, %d full-form entries, %d inconsistent" % (seeds, full, bad)))

    # C4
    def norm(o):
        if isinstance(o, dict):
            return {k: norm(v.replace("invocation.schema.json#", "#") if k == "$ref" else v) for k, v in o.items() if k != "description"}
        if isinstance(o, list):
            return [norm(x) for x in o]
        return o
    fullb = {b["properties"]["kind"]["const"]: b["properties"]["body"] for b in inv["$defs"]["JournalEntry"]["oneOf"]}
    shortb = {b["properties"]["kind"]["const"]: b["properties"]["body"] for b in rc["$defs"]["JournalEntryShorthand"]["oneOf"]}
    same = sum(1 for k in fullb if k in shortb and norm(fullb[k]) == norm(shortb[k]))
    res.append(("C4", same == len(fullb) == len(shortb), "identical bodies %d/%d kinds" % (same, len(fullb))))
    # C5
    good = mal_ok = mal_bad = 0

    def aq(o, exp):
        nonlocal good, mal_ok, mal_bad
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "actual_quota_usage" and isinstance(v, dict):
                    for kk in v:
                        p = kk.split("|")
                        if len(p) == 4 and all(p):
                            good += 1
                        elif exp == "WIRE_MEMBER":
                            mal_ok += 1
                        else:
                            mal_bad += 1
                aq(v, exp)
        elif isinstance(o, list):
            for v in o:
                aq(v, exp)
    for _, c in cases:
        aq(c["inputs"], c["expected_refusal"])
    res.append(("C5", mal_bad == 0, "well-formed keys %d ; malformed keys all in WIRE_MEMBER vectors %d (others %d)" % (good, mal_ok, mal_bad)))
    # C6
    br = B.schema_runner_branches(rc, "SecurityCase")["raw_wire"]
    cnt = collections.Counter(tuple(sorted(set(c["inputs"]) & {"object", "raw_bytes_hex", "raw_bytes_utf8"}))
                              for s, c in cases if c["runner"] == "raw_wire")
    res.append(("C6", "oneOf" in br and all(len(k) == 1 for k in cnt), "schema oneOf=%s vectors=%s" % (len(br.get("oneOf", [])), dict(cnt))))
    # C7
    mods = collections.Counter(c["module"] for c in sec["cases"])
    want = {"core": 2081, "artifact-notarization": 237, "bearer-sessions": 106, "service-migration": 104,
            "federated-screening": 96, "webauthn-fido2": 91}
    reg = {x["code"] for x in B.load("registry/refusal-codes.json")["codes"]}
    mcodes = [c["code"] for c in mat["cases"]]
    ok7 = dict(mods) == want and sorted(mcodes) == sorted(reg) and all(c["code"] == c["expected_refusal"] for c in mat["cases"]) \
        and sec["total_cases"] == len(sec["cases"]) == 2715
    res.append(("C7", ok7, "modules=%s ; matrix codes=%d registry=%d" % (dict(mods), len(set(mcodes)), len(reg))))
    # C8
    blobs = [json.dumps(c["inputs"]) for _, c in cases] + [open(t, encoding="utf-8").read() for t in B.TRACES]
    n_bad = sum(b.count('"origin_txid"') for b in blobs)
    n_good = sum(b.count('"origin_anchor_txid"') for b in blobs)
    res.append(("C8", n_bad == 0 and n_good > 0, "origin_txid=%d origin_anchor_txid=%d" % (n_bad, n_good)))
    # C9
    rcs = open(B.RC_SCHEMA, encoding="utf-8").read()
    md = open(B.RUNNERS, encoding="utf-8").read()
    ehi = sum(b.count('"expected_host_id"') for b in blobs) + rcs.count("expected_host_id") + md.count("expected_host_id")
    lhi = sum(b.count('"local_host_id"') for b in blobs)
    res.append(("C9", ehi == 0 and lhi > 0 and "account_upgraded" in md and '"account_upgraded"' in rcs,
                "expected_host_id occurrences=%d ; local_host_id in vectors=%d ; account_upgraded documented=%s"
                % (ehi, lhi, "account_upgraded" in md)))
    allok = True
    for cid, ok, ev in res:
        allok &= bool(ok)
        print("%s %s  %s" % (cid, "PASS" if ok else "FAIL", ev))
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
