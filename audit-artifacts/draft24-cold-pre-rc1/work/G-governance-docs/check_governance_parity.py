#!/usr/bin/env python3
"""Slice G (draft.24 re-run of the draft.23 G-05 check): governance-text parity, SPEC-00 §5.1(2)/(4)/(5) vs CONFORMANCE.md §4 (+ precedence clauses).

Mechanical extraction (read-only, offline):
  P1 promotion: which digests stay byte-identical (SPEC-00:121 vs CONFORMANCE:70)
  P2 what forces rc(N+1) + which digests it invalidates
  P3 editorial-errata carve-out conditions
  P4 dual-impl definition: disjoint crypto stack vs crypto+JSON stacks (SPEC-00:119 vs CONFORMANCE:64)
  P5 chain-tested definition scope (SPEC-00:120 vs CONFORMANCE:69)
  P6 precedence clauses (SPEC-00:114, decisions/README.md:9, 38 ADR boilerplates) vs the 41-file normative corpus
Prints each comparison; ends with one RESULT line. CONFIRMED (exit 0) = at least one rule differs between the two
normative restatements or a precedence clause omits normative-corpus categories; NOT-CONFIRMED (exit 1); error 2.
"""
import glob, re, sys

DIG = ["normative_tree_sha256", "normative_content_sha256", "vectors_tree_sha256", "live_traces_sha256",
       "canonical_ndjson_sha256", "total_cases"]


def line(path, n):
    return open(path, encoding="utf-8").read().split("\n")[n - 1]


def digs(s):
    return [d for d in DIG if d in s]


def main():
    s121, c70 = line("spec/SPEC-00-architecture.md", 121), line("CONFORMANCE.md", 70)
    s119, s120 = line("spec/SPEC-00-architecture.md", 119), line("spec/SPEC-00-architecture.md", 120)
    c64, c69 = line("CONFORMANCE.md", 64), line("CONFORMANCE.md", 69)
    diffs = []
    # P1
    sp = s121[s121.index("leaving"): s121.index("byte-identical")]
    cp = c70[c70.index("plus byte-identical"): c70.index("(still requiring")]
    a, b = set(digs(sp)), set(digs(cp)) | ({"normative_content_sha256"} if "keeping **`normative_content_sha256` byte-identical" in c70 else set())
    print(f"P1 identical-at-promotion: SPEC-00:121 {sorted(a)} | CONFORMANCE:70 {sorted(b)} | only-CONF {sorted(b - a)} only-SPEC {sorted(a - b)}")
    if a != b:
        diffs.append(f"P1 promotion-identical set differs: CONFORMANCE adds {sorted(b - a)}")
    # P2
    s2 = s121[s121.index("Any normative change"): s121.index("before `v1.0.0`")]
    c2 = c70[c70.index("Any normative change"): c70.index("before cutting")]
    print(f"P2 rc(N+1) trigger: SPEC {digs(s2)} 'MUST cut a new release candidate'={'MUST** cut a new release candidate' in s2 or 'MUST cut a new release candidate' in s2} | "
          f"CONF {digs(c2)} 'MUST** increment'={'MUST** increment' in c2}")
    if set(digs(s2)) != set(digs(c2)):
        diffs.append("P2 invalidated-digest set differs")
    # P3
    s3 = s121[s121.index("strictly non-normative editorial errata"):]
    c3 = c70[c70.index("Strictly non-normative editorial errata"):]
    print(f"P3 errata: SPEC 'all hashes'={'all hashes' in s3} digests={digs(s3)} | CONF digests={digs(c3)} live-regtest={'live regtest evidence' in c3}")
    # P4
    print(f"P4 dual-impl: SPEC-00:119 JSON-stack disjointness required={'JSON stack' in s119} | CONFORMANCE:64 ={'JSON stacks' in c64}")
    if ("JSON stack" in s119) != ("JSON stacks" in c64):
        diffs.append("P4 dual-impl: CONFORMANCE requires disjoint JSON stacks, SPEC-00 only disjoint crypto stacks")
    # P5
    s5 = {"regtest": "regtest" in s120, "mainnet": "mainnet" in s120, "fee-competition": "fee-competition" in s120,
          "all traces on mainnet": bool(re.search(r"traces.*against (?:\*\*)?BOTH(?:\*\*)?.*mainnet", s120))}
    c5 = {"regtest": "regtest" in c69, "mainnet": "mainnet" in c69, "fee-competition": "fee-competition" in c69 or "fee competition" in c69,
          "all traces on mainnet": bool(re.search(r"traces.*against (?:\*\*)?BOTH(?:\*\*)?.*mainnet", c69))}
    print(f"P5 chain-tested: SPEC-00:120 {s5} | CONFORMANCE:69 {c5}")
    if s5 != c5:
        diffs.append("P5 chain-tested: SPEC-00 = regtest + mainnet propagation & fee-competition qualification; CONFORMANCE = all traces "
                     "executed against regtest AND production/mainnet conditions (no fee-competition term)")
    # P6
    corpus_cats = {"spec/": "spec/", "profiles/": "profiles/", "registry/": "registry/", "schemas/": "schemas/",
                   "conformance/schemas/": "conformance/schemas", "CONFORMANCE.md": "CONFORMANCE", "OPEN-QUESTIONS.md": "OPEN-QUESTIONS",
                   "vectors/RUNNERS.md": "RUNNERS"}
    clauses = {"spec/SPEC-00-architecture.md:114": line("spec/SPEC-00-architecture.md", 114),
               "decisions/README.md:9": line("decisions/README.md", 9)}
    boiler = {l for p in glob.glob("decisions/ADR-0*.md") for l in open(p, encoding="utf-8").read().split("\n") if l.startswith("> **Non-Normative Record:**")}
    for i, b_ in enumerate(sorted(boiler)):
        clauses[f"decisions/ADR-*.md boilerplate (38 files, variant {i + 1}/{len(boiler)})"] = b_
    for where, txt in clauses.items():
        named = [k for k, v in corpus_cats.items() if v in txt]
        missing = [k for k in corpus_cats if k not in named]
        print(f"P6 {where}: names {named}; omits {missing}")
        if missing:
            diffs.append(f"P6 {where} omits {missing}")
    if diffs:
        print("RESULT: CONFIRMED " + str(len(diffs)) + " governance-text divergence(s): " + " | ".join(diffs))
        return 0
    print("RESULT: NOT-CONFIRMED SPEC-00 §5.1 and CONFORMANCE §4 restate identical rules; precedence clauses cover the corpus")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
