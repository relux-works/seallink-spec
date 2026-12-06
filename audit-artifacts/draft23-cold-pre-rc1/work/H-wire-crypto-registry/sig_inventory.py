#!/usr/bin/env python3
"""Task 1 (prior H-3): per-algorithm inventory of every signature entry in all 9 vector suites, classified by the
clean-room classifier sigcheck.py (SPEC-01 §4.1/§4.2):
  valid / key-invalid / encoding-invalid / webauthn-rule-invalid / MATH-ONLY invalid (passes every encoding and
  WebAuthn check, fails only the final signature equation).
Then, for every math-only negative that sits in a directly executable wire context (wire-jcs negative_signaturesets,
security-conformance raw_wire, constraints-and-schemas fixtures) the FULL SPEC-01 §7 pipeline (hwire.run_wire) is run
twice: normally, and with the signature equation of that algorithm skipped. A vector "discriminates" the equation
iff the outcome flips (REFUSE/WIRE_SIGNATURE -> PASS).

security-conformance.json is parsed once. Output: table on stdout + logs/sig_inventory.json.
Run from the repo root with the venv python (-P -s)."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, LOGDIR, write_json, jcs_bytes, h_tag, VECTOR_FILES
import sigcheck as SC
import hcrypto as C
import hwire as W

ALGS = ["bip340", "p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa"]
entries = []   # dict per signature entry
RAWKEYS = ("raw_bytes_utf8", "raw_bytes_hex", "raw_hex", "input_utf8", "input_hex", "canonical_jcs")


def find_ctx(inputs):
    """allowed_fido2_origins anywhere in the case inputs (native allowlist is case config)."""
    out = []

    def w(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("allowed_fido2_origins", "allowed_origins") and isinstance(v, list):
                    out.extend(v)
                else:
                    w(v)
        elif isinstance(x, list):
            for v in x:
                w(v)
    w(inputs)
    return tuple(out)


def take(ss, dg, ctx, path, raw):
    if not isinstance(ss, dict) or not isinstance(ss.get("policy"), dict) or not isinstance(ss.get("sigs"), list):
        return
    pol = ss["policy"]
    alg = pol.get("alg", "bip340")
    for s in ss["sigs"]:
        if isinstance(s, dict) and isinstance(s.get("pk"), str) and isinstance(s.get("sig"), str):
            entries.append(dict(ctx, alg=alg, pk=s["pk"], sig=s["sig"], digest=dg.hex(), entry=s,
                                rp_id=pol.get("rp_id"), path=path, in_raw=raw))


def walk(n, ctx, path, raw=False):
    if isinstance(n, dict):
        pl = n.get("payload")
        if isinstance(pl, dict) and isinstance(pl.get("type"), str):
            try:
                dg = h_tag(pl["type"], jcs_bytes(pl))
            except Exception:
                dg = None
            if dg is not None:
                take(n.get("signatures"), dg, ctx, path + "/signatures", raw)
                ga = n.get("guardian_approvals")
                if isinstance(ga, list):
                    for i, g in enumerate(ga):
                        try:
                            ad = h_tag("seallink-guardian-approval/1",
                                       dg + g["slot"].to_bytes(4, "big") + g["guardian_name"].encode())
                            take(g["signatures"], ad, ctx, path + f"/guardian_approvals/{i}", raw)
                        except Exception:
                            pass
        for k, v in n.items():
            if k in RAWKEYS and isinstance(v, str):
                txt = None
                try:
                    txt = bytes.fromhex(v).decode("utf-8") if k.endswith("hex") else v
                except Exception:
                    pass
                if txt and txt.lstrip().startswith("{"):
                    try:
                        walk(json.loads(txt), ctx, path + "/" + k, True)
                    except Exception:
                        pass
            else:
                walk(v, ctx, path + "/" + k, raw)
    elif isinstance(n, list):
        for i, v in enumerate(n):
            walk(v, ctx, path + f"/{i}", raw)


prims = []  # standalone primitive signature vectors (wire-jcs)
for vf in VECTOR_FILES:
    with open(rp(vf), encoding="utf-8") as f:
        d = json.load(f)
    base = os.path.basename(vf)
    if base in ("security-conformance.json", "refusal-coverage-matrix.json"):
        for c in d["cases"]:
            exp = (c.get("expected_verdict", "REFUSE"), c.get("expected_refusal") if "expected_verdict" in c else c.get("expected_refusal"))
            ctx = dict(suite=base, case=c.get("id", c.get("code")), runner=c.get("runner"), module=c.get("module"), exp=exp,
                       allowed=find_ctx(c.get("inputs")))
            walk(c.get("inputs"), ctx, "")
        del d
    elif base == "wire-jcs-and-hashes.json":
        T = d["three_hashes_and_signatureset"]
        for k in ("envelope_2of3_subset_ab", "envelope_2of3_subset_ac"):
            walk(T[k]["object"], dict(suite=base, case="three_hashes_and_signatureset#" + k, runner="wire", module="core",
                                      exp=("PASS", None), allowed=()), "")
        for x in T["negative_signaturesets"]:
            walk(x["object"], dict(suite=base, case="negative_signaturesets#" + x["id"], runner="wire",
                                   module=x.get("module", "core"), exp=("REFUSE", x["expected_refusal"]), allowed=()), "",
                 False)
        for k, e in d["device_signature_algorithms"].items():
            if k == "rule":
                continue
            walk(e["object"], dict(suite=base, case="device_signature_algorithms#" + k, runner="wire",
                                   module=e.get("module", "core"), exp=("PASS", None), allowed=()), "")
        for x in d["ed25519_speccheck"]:
            prims.append(dict(suite=base, case="ed25519_speccheck#" + x["id"], alg="ed25519", pk=x["pubkey_hex"],
                              msg=x["msg_hex"], sig=x["sig_hex"], exp_valid=x["expected_valid"]))
        m = d["artifact_and_log_primitives"]["ed25519_mixed_order_R_reject"]
        prims.append(dict(suite=base, case="artifact_and_log_primitives.ed25519_mixed_order_R_reject#0", alg="ed25519",
                          pk=m["pk_hex"], msg=m["msg_hex"], sig=m["sig_hex"], exp_valid=False))
        s = d["artifact_and_log_primitives"]["sshsig_real_keygen"]
        prims.append(dict(suite=base, case="artifact_and_log_primitives.sshsig_real_keygen#0", alg="ssh-ed25519",
                          pk=s["pubkey_hex"], digest=s["digest_hex"], sig=s["sig_hex"], exp_valid=True))
        for x in d["fido2_wire_checks"]:
            prims.append(dict(suite=base, case="fido2_wire_checks#" + x["id"], alg=x["alg"], pk=x["pubkey_hex"],
                              digest=x["digest_hex"], sig=x["sig_hex"], rp_id=x["rp_id"], exp_valid=x["expected_valid"],
                              entry={"authenticator_data_hex": x["authenticator_data_hex"],
                                     "client_data_hex": x["client_data_hex"]},
                              expected_hosts=x.get("expected_hosts")))
        J = d["journal_commit_vectors"]
        walk(J, dict(suite=base, case="journal_commit_vectors", runner="wire", module="core", exp=("PASS", None),
                     allowed=()), "")
        walk(d["artifact_and_log_primitives"], dict(suite=base, case="artifact_and_log_primitives", runner="prim",
                                                     module="core", exp=("?", None), allowed=()), "")
    elif base == "constraints-and-schemas.json":
        for k in ("negative_schema_fixtures", "negative_semantic_fixtures"):
            for x in d[k]:
                walk(x["object"], dict(suite=base, case=f"{k}#{x['id']}", runner="wire", module=x.get("module", "core"),
                                       exp=("REFUSE", x["expected_refusal"]), allowed=()), "")
    else:  # traces & ledger suite: sequential; expectation is per step -- record '?' (only signature validity matters)
        walk(d, dict(suite=base, case=base, runner="trace", module="core", exp=("?", None), allowed=()), "")

# ------------------------------------------------------------------ classify every entry
for e in entries:
    st, why = SC.classify(e["alg"], e["pk"], e["sig"], bytes.fromhex(e["digest"]), e["entry"], e["rp_id"],
                          allowed_origins=e["allowed"])
    e["status"], e["why"] = st, why
    if st == "math":
        st2, _ = SC.classify(e["alg"], e["pk"], e["sig"], bytes.fromhex(e["digest"]), e["entry"], e["rp_id"],
                             allowed_origins=e["allowed"], skip=frozenset({"math"}))
        assert st2 == "valid", (e["case"], st2)
for p in prims:
    if "msg" in p:
        st, why = SC._ed(bytes.fromhex(p["pk"]), bytes.fromhex(p["msg"]), bytes.fromhex(p["sig"]), frozenset())
    else:
        st, why = SC.classify(p["alg"], p["pk"], p["sig"], bytes.fromhex(p["digest"]), p.get("entry"), p.get("rp_id"),
                              expected_hosts=p.get("expected_hosts"))
    p["status"], p["why"] = st, why
    p["agrees_with_vector"] = (st == "valid") == p["exp_valid"]

# ------------------------------------------------------------------ dedupe identical signature uses
def key(e):
    return (e["alg"], e["pk"], e["sig"], e["digest"], json.dumps(e["entry"], sort_keys=True), e.get("rp_id"))


table = {}
for a in ALGS:
    es = [e for e in entries if e["alg"] == a]
    ps = [p for p in prims if p["alg"] == a]
    uniq = {}
    for e in es:
        uniq.setdefault(key(e), e)
    st = collections.Counter(e["status"] for e in uniq.values())
    enc = collections.Counter(e["why"] for e in uniq.values() if e["status"] in ("encoding", "key", "fido"))
    mo = [e for e in es if e["status"] == "math"]
    table[a] = {
        "entries_total": len(es), "distinct": len(uniq), "distinct_by_status": dict(st),
        "distinct_encoding_or_rule_reasons": dict(enc),
        "math_only_entries": [(e["suite"], e["case"], e["exp"], e["path"]) for e in mo],
        "primitives": [(p["case"], p["exp_valid"], p["status"], p["why"]) for p in ps],
    }

# ------------------------------------------------------------------ case-level: run full pipeline, normal vs equation-skipped
wire_ctx = []
WJ = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
for x in WJ["three_hashes_and_signatureset"]["negative_signaturesets"]:
    wire_ctx.append(("wire-jcs negative_signaturesets#" + x["id"], jcs_bytes(x["object"]),
                     ("core", x["module"]) if x.get("module") else ("core",), ("REFUSE", x["expected_refusal"])))
for k, e in WJ["device_signature_algorithms"].items():
    if k != "rule":
        wire_ctx.append(("wire-jcs device_signature_algorithms#" + k, e["canonical_jcs"].encode(),
                         ("core", e["module"]) if e.get("module") else ("core",), ("PASS", None)))
flips = collections.defaultdict(list)
wire_rows = []
for cid, raw, mods, exp in wire_ctx:
    W.MATH_SKIP = frozenset()
    full = W.run_wire(raw, enabled_modules=mods)
    row = {"case": cid, "expected": exp, "full": full[:2], "mutants": {}}
    for a in ALGS:
        W.MATH_SKIP = frozenset([a])
        mut = W.run_wire(raw, enabled_modules=mods)
        if mut[:2] != full[:2]:
            row["mutants"][a] = mut[:2]
            flips[a].append(cid)
    W.MATH_SKIP = frozenset()
    wire_rows.append(row)
prim_flips = collections.defaultdict(list)
for p in prims:
    if p["status"] == "math":
        prim_flips[p["alg"]].append(p["case"])

print(f"signature entries collected in envelopes: {len(entries)}; standalone primitive signature vectors: {len(prims)}")
print(f"{'alg':12s} {'entries':>7s} {'distinct':>8s} {'valid':>6s} {'key':>4s} {'enc':>4s} {'fido':>5s} {'MATH':>5s} | "
      f"wire-pipeline equation-skip flips | primitive math-only")
for a in ALGS:
    t = table[a]
    s = t["distinct_by_status"]
    print(f"{a:12s} {t['entries_total']:7d} {t['distinct']:8d} {s.get('valid',0):6d} {s.get('key',0):4d} "
          f"{s.get('encoding',0):4d} {s.get('fido',0):5d} {s.get('math',0):5d} | {flips.get(a, [])} | {prim_flips.get(a, [])}")
print()
for a in ALGS:
    print(f"== {a}: math-only entries (suite, case, expected):")
    seen = set()
    for su, ca, ex, pa in table[a]["math_only_entries"]:
        if (su, ca) in seen:
            continue
        seen.add((su, ca))
        print(f"     {su} {ca} {ex}")
    print(f"   encoding/rule reasons (distinct entries): {table[a]['distinct_encoding_or_rule_reasons']}")
    for c, ev, st, why in table[a]["primitives"]:
        print(f"   primitive {c}: expected_valid={ev} -> {st} {why}")
print()
print("full-pipeline rows (wire-jcs signature sections):")
for r in wire_rows:
    ok = (r["full"][0], r["full"][1] if r["full"][0] == "REFUSE" else None) == (r["expected"][0], r["expected"][1])
    print(f"   {'ok ' if ok else 'MISMATCH'} {r['case']}: expected {r['expected']} full {r['full']} equation-skip flips {r['mutants']}")
disagree = [p["case"] for p in prims if not p["agrees_with_vector"]]
print("primitive classifications disagreeing with the vector's expected_valid:", disagree)
write_json(os.path.join(LOGDIR, "sig_inventory.json"),
           {"table": table, "wire_rows": wire_rows, "flips": flips, "prim_flips": prim_flips,
            "prims": [{k: v for k, v in p.items() if k != "entry"} for p in prims]})
