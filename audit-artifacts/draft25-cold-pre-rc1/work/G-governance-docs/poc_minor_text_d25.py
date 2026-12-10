#!/usr/bin/env python3
"""Three LOW text-hygiene items in the draft.25 normative corpus (one PoC, itemized; each item has its own verdict):
 L1 SealVout (D25-FIX-09): schemas/common.schema.json bounds Seal/RevocableSeal/P2wpkhSeal.vout <= 4294967294 (Step 8
    WIRE_MEMBER) but no SPEC/PROFILE/RUNNERS prose states the general bound (only SPEC-06:101 for a delegating parent's
    seal); no vector admits the boundary value 0xFFFFFFFE; the schema description cites D25-FIX-08 while CHANGELOG files
    it under D25-FIX-09.
 L2 SPEC-05:220 names an alternative refusal "CHAIN_FRAME_INVALID if schema validation is disabled" although Step 8
    schema validation is mandatory (SPEC-01:46 'WIRE_MEMBER (any Step 8 schema error)').
 L3 Release-scoped "FORK #N" labels are reused across releases: normative SPEC-05:205 'FORK #5' (= draft.22 D22-FIX-09)
    and schemas/log.schema.json 'FORK #2 Option A, D23-FIX-05' collide with draft.25's FORK #5 (ssh-rsa drop) / FORK #2
    (B_1 cutoff); ADR-027:24 uses 'Fork #5' for a third meaning.
Usage: python -I poc_minor_text_d25.py [<checkout>]. RESULT CONFIRMED if >= 1 item holds."""
import glob, json, os, re, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
os.chdir(ROOT)
def T(p): return open(p, encoding="utf-8").read()
def lines(p, pat):
    return [f"{p}:{i}" for i, l in enumerate(T(p).split("\n"), 1) if re.search(pat, l)]
res = {}
try:
    cm = json.load(open("schemas/common.schema.json"))["$defs"]; sv = cm["SealVout"]
    prose = [p for p in sorted(glob.glob("spec/*.md")) + sorted(glob.glob("profiles/PROFILE-*-v1.md")) + ["vectors/RUNNERS.md", "CONFORMANCE.md"] if re.search(r"4294967294|0xFFFFFFFE|SealVout", T(p))]
    parent = lines("spec/SPEC-06-grants-and-delegation.md", r"`0 <= seal\.vout < 0xFFFFFFFF` REQUIRED")
    bvals = []
    for p in glob.glob("vectors/*.json"):
        t = T(p); bvals += [p] if re.search(r'"vout":\s*4294967294\b', t) else []
    neg = [c["id"] for c in json.load(open("vectors/constraints-and-schemas.json"))["negative_schema_fixtures"] if "vout" in c["id"]]
    ch = lines("CHANGELOG.md", r"bounded `SealVout <= 4294967294`")
    print(f"L1 SealVout maximum={sv['maximum']} (desc cites {re.findall(r'D25-FIX-\d+', sv['description'])}); CHANGELOG bullet {ch} is D25-FIX-09: {'D25-FIX-09' in T('CHANGELOG.md').split(chr(10))[int(ch[0].split(':')[1]) - 1] if ch else None}")
    print(f"   prose files stating the general bound: {prose or 'none'}; parent-seal clause only: {parent}; negative vectors: {neg}; vectors with vout == 4294967294: {bvals or 'none'}")
    res["L1"] = not prose and bool(parent) and not bvals
    alt = lines("spec/SPEC-05-contracts-and-credentials.md", r"or `CHAIN_FRAME_INVALID` if schema validation is disabled")
    s8 = lines("spec/SPEC-01-wire-and-crypto.md", r"`WIRE_MEMBER` \(any Step 8 schema error\)")
    others = [x for p in sorted(glob.glob("spec/*.md")) + ["vectors/RUNNERS.md", "CONFORMANCE.md"] for x in lines(p, r"schema validation (is )?disabled")]
    print(f"L2 alternative-outcome clause: {alt}; all 'schema validation disabled' clauses in corpus: {others}; SPEC-01 Step 8 mapping: {s8}")
    res["L2"] = bool(alt) and bool(s8)
    f5 = lines("spec/SPEC-05-contracts-and-credentials.md", r"\(`D22-FIX-09`, FORK #5\)")
    f2 = lines("schemas/log.schema.json", r"FORK #2 Option A, D23-FIX-05")
    c5 = lines("CHANGELOG.md", r"^\s*- \*\*`D25-FIX-02` \(`FORK #5`")
    c2 = lines("CHANGELOG.md", r"`D25-FIX-10` \(`FORK #2`")
    a27 = lines(glob.glob("decisions/ADR-027-*.md")[0], r"`Fork #5` Variant B")
    meanings = sorted({m for m in re.findall(r"FORK #5[a-f]?", T("CHANGELOG.md"))})
    print(f"L3 normative unqualified labels: SPEC-05 {f5}, log.schema {f2}; draft.25 FORK #5 {c5}, FORK #2 {c2}; ADR-027 {a27}; FORK #5 variants in CHANGELOG: {meanings}")
    res["L3"] = bool(f5) and bool(c5) and bool(f2) and bool(c2)
    for k, v in res.items(): print(f"[{k}] {'HOLDS' if v else 'not reproduced'}")
    held = [k for k, v in res.items() if v]
    if held: print(f"RESULT: CONFIRMED {len(held)}/3 LOW text items hold: {', '.join(held)}"); sys.exit(0)
    print("RESULT: NOT-CONFIRMED"); sys.exit(1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
