#!/usr/bin/env python3
"""DOCS PoC (LOW, grouped): editorial / count drift between release documents at v1.0.0-draft.19.

Each item prints both sides with path:line.  None changes wire behaviour; they are listed so the release can make
its own "100% prose<->schema<->registry<->code<->vector parity" statement (README.md:5) true.

 a. CONFORMANCE.md §4 says "6-operator AST mutation audits"; tools/mutation_audit.py has 4 operator modes
    (README / CHANGELOG / ADR-038 say "4-mode").
 b. README.md "Automated Verification" says "dual-file multi-operator mutation audits"; three files are audited.
 c. profiles/README.md lists the three profiles with Status `decided`; each PROFILE-*.md header says `draft`.
 d. SPEC-00 §5.1(6) and README enumerate the `mti_v1` core without `hash160`, which the registry classes `mti_v1`.
 e. GUIDE-01 gives two renewal cadences ("every ~8 months" and "every ~6-7 months") for D = 36000 blocks
    (~250 days); SPEC-02 §2.1 recommends a 4000-block margin (renew by ~222 days, ~7.3 months).
 f. archive/rule-inventory.md `SL-WIRE-005` summary predates D19-DEC-7B (no noncharacters, no C1 block).
 g. "How many normative schemas": README 14 (+2), SPEC-00 15 (+1), bundle Part V labels all 16 "Normative SSOT".
 h. registry/opreturn-actions.json (normative) cites exploratory draft `PROFILE-social-v1` by name.
 i. CONFORMANCE.md §1.1 and ADR-033 name the Contour-A routing input `hops`; SPEC-07 §3, the runner-contract schema,
    the reference and all vectors name it `route_hops`.
"""
import argparse
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)


def cite(rel: str, pat: str, before: int = 50, after: int = 110) -> int:
    hits = 0
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            print(f"    {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            hits += 1
    return hits


res = {}
print("a. mutation operator count")
h = cite("CONFORMANCE.md", r"6-operator AST mutation audits", 40, 60)
ma = (ROOT / "tools/mutation_audit.py").read_text(encoding="utf-8")
m = re.search(r'"--mode",\s*choices=\[([^\]]+)\]', ma)
modes = [x.strip().strip('"') for x in m.group(1).split(",")]
ln = ma[:m.start()].count("\n") + 1
print(f"    tools/mutation_audit.py:{ln}: --mode choices = {modes} -> {len([x for x in modes if x != 'all'])} operator modes")
res["a"] = bool(h) and len([x for x in modes if x != "all"]) == 4

print("b. number of audited files")
h = cite("README.md", r"dual-file multi-operator mutation audits", 30, 40)
h2 = cite("README.md", r"triple-file 4-mode strict-semantic mutation audit matrix", 30, 60)
tf = re.search(r"TARGET_FILES[^=]*=\s*\{([^}]+)\}", ma)
targets = re.findall(r'"(tools/[a-z_]+\.py)"', tf.group(1)) if tf else []
print(f"    tools/mutation_audit.py:{ma[:tf.start()].count(chr(10)) + 1}: TARGET_FILES = {targets}")
res["b"] = bool(h and h2) and len(targets) == 3

print("c. profile status labels")
hs = 0
for prof in ("mail", "agent", "artifact"):
    hs += cite("profiles/README.md", rf"\[`PROFILE-{prof}-v1\.md`\]\(PROFILE-{prof}-v1\.md\) \| [^|]+\| `decided`", 0, 20)
    hs += cite(f"profiles/PROFILE-{prof}-v1.md", r"^- \*\*Status:\*\* `draft`", 0, 60)
res["c"] = hs == 6

print("d. mti_v1 core enumeration")
h = cite("spec/SPEC-00-architecture.md", r"\(`bip340`, `p256`, `ed25519`, `ssh-ed25519`, `ecdsa-secp256k1-bip66`, `sha256`, `x25519`, `sha256-spki`, `sha256-fingerprint` in `registry/crypto-algorithms\.json`\)", 60, 5)
h2 = cite("README.md", r"supporting primitives \(`ecdsa-secp256k1-bip66`, `sha256`, `x25519`, `sha256-spki`, `sha256-fingerprint`\)", 5, 5)
ca = json.loads((ROOT / "registry/crypto-algorithms.json").read_text(encoding="utf-8"))["algorithms"]
key = "status" if "status" in ca[0] else "class"
mti = [a["id"] for a in ca if a.get(key) == "mti_v1"]
calines = (ROOT / "registry/crypto-algorithms.json").read_text(encoding="utf-8").splitlines()
hl = next(i for i, l in enumerate(calines, 1) if '"id": "hash160"' in l)
print(f"    registry/crypto-algorithms.json:{hl}: mti_v1 ids = {mti}")
res["d"] = bool(h and h2) and "hash160" in mti

print("e. renewal cadence")
h = cite("guides/GUIDE-01-custody-and-signers.md", r"`0\.01 NMC` every ~8 months", 60, 40)
h2 = cite("guides/GUIDE-01-custody-and-signers.md", r"`OP_NAME_UPDATE` every ~6–7 months on Namecoin", 30, 40)
h3 = cite("spec/SPEC-02-ledger-and-names.md", r"operators SHOULD renew with ample safety margin, e\.g\. `<= h \+ D - 4000`", 30, 5)
print(f"    D = 36000 blocks = {36000 * 10 / 1440:.0f} days = {36000 * 10 / 1440 / 30.44:.1f} months; "
      f"D - 4000 = {32000 * 10 / 1440:.0f} days = {32000 * 10 / 1440 / 30.44:.1f} months")
res["e"] = bool(h and h2 and h3)

print("f. inventory SL-WIRE-005 summary")
h = cite("archive/rule-inventory.md", r"Strings restricted to Unicode scalar values `>= U\+0020`, excluding surrogates and `U\+007F`", 30, 20)
h2 = cite("spec/SPEC-01-wire-and-crypto.md", r"excluding `U\+007F` \(DEL\), the C1 control block `U\+0080\.\.U\+009F`, unpaired surrogates, and all Unicode noncharacters", 40, 60)
res["f"] = bool(h and h2)

print("g. normative schema count wording")
h = cite("README.md", r"14 closed Draft 2020-12 core schemas", 40, 20)
h2 = cite("spec/SPEC-00-architecture.md", r"15 closed JSON Schemas \(`schemas/\*\.schema\.json`, plus `conformance/schemas/chainview\.schema\.json`\)", 20, 5)
h3 = cite("tools/build_bundle.py", r'toc\.append\("\\n\*\*Part V — Formal Wire & Conformance JSON Schemas \(Normative SSOT\)\*\*"\)', 5, 5)
h4 = cite("vectors/RUNNERS.md", r"^- \*\*Status:\*\* `decided` \(normative conformance harness specification\)", 0, 5)
h5 = cite("tools/build_bundle.py", r"Part VI — Informative Implementation Guides & Conformance Runner Contract", 20, 5)
res["g"] = bool(h and h2 and h3 and h4 and h5)

print("h. normative registry naming an exploratory draft")
h = cite("registry/opreturn-actions.json", r"PROFILE-social-v1", 110, 30)
h2 = cite("spec/SPEC-00-architecture.md", r"Exploratory drafts under `profiles/drafts/`", 5, 130)
res["h"] = bool(h and h2) and (ROOT / "profiles/drafts/PROFILE-social-v1.md").exists()

print("i. federated-screening hop field name")
h = cite("CONFORMANCE.md", r"`len\(hops\) == 1` & `hops\[0\]\.actor == grant\.recipient\.name`", 40, 5)
h2 = cite("decisions/ADR-033-federated-screening-contour-a-and-bearer-sessions.md", r"`len\(hops\) == 1`, `hops\[0\]\.actor == grant\.recipient\.name`", 40, 5)
h3 = cite("spec/SPEC-07-services-and-portability.md", r"`len\(route_hops\) == 1`, AND `route_hops\[0\]\.actor == grant\.recipient\.name`", 60, 5)
h4 = cite("schemas/runner-contract.schema.json", r'^\s+"route_hops": \{', 0, 5)
h5 = cite("tools/seallink_verifier.py", r'peer_ctx\.get\("route_hops", \[\]\)', 5, 5)
res["i"] = bool(h and h2 and h3 and h4 and h5)

print("\nper-item:", res)
if all(res.values()):
    print("CONFIRMED: 9 editorial/count drifts (operator count, file count, profile status, mti_v1 list, renewal cadence, "
          "SL-WIRE-005 summary, normative-schema count wording, draft named in a normative registry, hops vs route_hops) "
          "exist at the tag")
    sys.exit(0)
print("NOT REPRODUCED: " + str([k for k, v in res.items() if not v]))
sys.exit(1)
