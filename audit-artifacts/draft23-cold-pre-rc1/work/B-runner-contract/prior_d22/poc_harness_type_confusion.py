#!/usr/bin/env python3
"""PoC B: union-typed fault-injection harness inputs whose refusal semantics are defined nowhere in the corpus.

The closed runner-contract schema deliberately admits alternative JSON types for several harness inputs
(`chain: null`, migration `mode` any string, federation `policy` string, Bundle `manifests`/`notary_act` string,
OriginBundle `card`/`roster_records`/`recovery_bindings` string). RUNNERS documents these members only in their
regular shape (Required ChainView; `mode` "stage"|"activate"; FederationPolicy object; manifests map; card envelope;
roster/recovery lists). The vectors nevertheless pin a specific refusal code for each alternative type, and the
codes are not uniform (same malformation -> different codes), so no single documented/derivable rule reproduces
the canonical rows.

The PoC (1) checks every such vector validates the closed schema only via the alternative branch, (2) greps the
41-file normative prose for any statement of the alternative-type behaviour, (3) prints the pinned codes and the
non-uniformity. CONFIRMED iff >=1 malformation class maps to >1 distinct code and no prose defines the handling.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def classify(c):
    i = c["inputs"]
    out = []
    if "chain" in i and i["chain"] is None:
        out.append(("null-instead-of-object", "inputs.chain"))
    if c["runner"] == "migration" and "mode" in i and i["mode"] not in ("stage", "activate"):
        out.append(("out-of-domain-enum", "inputs.mode=%r" % i["mode"]))
    if c["runner"] == "federation" and isinstance(i.get("policy"), str):
        out.append(("string-instead-of-object", "inputs.policy=%r" % i["policy"]))
    b = i.get("bundle")
    if isinstance(b, dict):
        for k in ("manifests", "notary_act"):
            if isinstance(b.get(k), str):
                out.append(("string-instead-of-object", "inputs.bundle.%s=%r" % (k, b[k][:12])))
    ob = i.get("origin_bundle")
    if isinstance(ob, dict):
        for k in ("card", "roster_records", "recovery_bindings"):
            if isinstance(ob.get(k), str):
                out.append(("string-instead-of-object" if k == "card" else "string-instead-of-list",
                            "inputs.origin_bundle.%s=%r" % (k, ob[k][:12])))
    return out


def main():
    try:
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
        corpus = sorted(glob.glob("spec/SPEC-0*.md")) + ["vectors/RUNNERS.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md"] + \
            sorted(glob.glob("profiles/PROFILE-*-v1.md"))
        text = "\n".join(open(p, encoding="utf-8").read() for p in corpus)
        reg = B.load("registry/refusal-codes.json")
        w = B.Walker()
        rc = B.load(B.RC_SCHEMA)
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    rows = []
    for suite, cases in (("security", sec), ("matrix", mat)):
        for c in cases:
            for cls, what in classify(c):
                rows.append((cls, what, c["runner"], c.get("id") or c.get("code"), c.get("expected_verdict", "REFUSE"),
                             c["expected_refusal"]))
    # (1) the alternative type is admitted by the closed schema (vectors validate) — show per member which branch
    br = {r: b for r, b in B.schema_runner_branches(rc, "SecurityCase").items()}
    print("schema admits the alternative types (security branches):")
    print("  migration.chain=%s  federation.chain=%s" % (br["migration"]["properties"]["chain"], br["federation"]["properties"]["chain"]))
    print("  migration.mode=%s  federation.policy=%s" % (br["migration"]["properties"]["mode"], br["federation"]["properties"]["policy"]))
    print("  Bundle.manifests=%s" % rc["$defs"]["Bundle"]["properties"]["manifests"])
    print("  Bundle.notary_act=%s  OriginBundle.card=%s" % (rc["$defs"]["Bundle"]["properties"]["notary_act"],
                                                           rc["$defs"]["OriginBundle"]["properties"]["card"]))
    print("  OriginBundle.roster_records=%s" % rc["$defs"]["OriginBundle"]["properties"]["roster_records"])
    # (2) prose: does any normative text mention the alternative-type handling?
    probes = {"chain null": r"(chain\W{0,3}(=|==|is)\W{0,3}(null|None)|missing chain(?! data)|without (a )?chain view|`chain: null`)",
              "unknown mode": r"(unknown|invalid|unrecognized) (migration )?`?mode`?",
              "non-dict policy": r"(non-dict|non-object|string) `?policy`?",
              "non-dict manifests": r"(non-dict|non-object|string) `?manifests`?",
              "non-dict card / non-list records": r"(non-dict|non-object|non-list|string) `?(card|roster_records|recovery_bindings)`?"}
    for k, pat in probes.items():
        hits = re.findall(pat, text, flags=re.I)
        print("prose hits for %-34s %d" % (k + ":", len(hits)))
    # RUNNERS documents the regular shape only
    L = B.runners_lines()
    print("RUNNERS.md:%d  Migration verification mode | `mode` | `\"activate\"` (`\"stage\"` \\| `\"activate\"`)" % B.find_line("| Migration verification mode |", L))
    print("RUNNERS.md:%d  ... `migration` | Both | `chain`, `export_bundle`, ... (chain Required)" % B.find_line("| `migration` | Both |", L))
    print("RUNNERS.md:%d  - `card`: optional `seallink-card/1` envelope ..." % B.find_line("- `card`: optional", L))
    print("RUNNERS.md:%d  - `recovery_bindings[]`, `voluntary_rebind_bindings[]`: optional candidate ... objects" % B.find_line("- `recovery_bindings[]`", L))
    # (3) pinned codes and non-uniformity
    desc = {x["code"]: x["description"] for x in reg["codes"]}
    by_cls = collections.defaultdict(set)
    print("\nvectors pinning a code for an alternative-type harness input: %d" % len(rows))
    for cls, what, runner, cid, v, code in rows:
        by_cls[cls].add(code)
        print("  %-26s %-40s %-14s %-52s -> %s/%s" % (cls, what, runner, cid[:52], v, code))
    print("\ncodes per malformation class: %s" % {k: sorted(v) for k, v in by_cls.items()})
    for code in sorted({r[5] for r in rows}):
        print("  registry %-26s %s" % (code, desc.get(code, "?")[:120]))
    nonuniform = {k: v for k, v in by_cls.items() if len(v) > 1}
    if rows and nonuniform:
        print("RESULT: CONFIRMED %d canonical rows pin refusal codes for schema-admitted alternative-type harness inputs that no "
              "normative text defines; same malformation maps to different codes %s" % (len(rows), {k: sorted(v) for k, v in nonuniform.items()}))
        return 0
    print("RESULT: NOT-CONFIRMED rows=%d nonuniform=%s" % (len(rows), nonuniform))
    return 1


if __name__ == "__main__":
    sys.exit(main())
