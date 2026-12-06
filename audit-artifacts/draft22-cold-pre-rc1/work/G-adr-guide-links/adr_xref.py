#!/usr/bin/env python3
"""Slice G (adapted from the draft.21 slice-C xref_check.py, read-only reuse): mechanical cross-reference checks of
decisions/ADR-001..038 + decisions/README.md against the normative corpus of SealLink v1.0.0-draft.22.

Run from the repo root:
    <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/adr_xref.py [--verbose]

Checks (every hit is reported with file:line and the ADR section it sits in):
  X1  refusal codes mentioned in decisions/ exist in registry/refusal-codes.json
  X2  SL-* rule IDs mentioned (incl. compound forms 001/008, 001..009, 004/009..012) are declared in
      spec/ or the decided profiles, and listed in archive/rule-inventory.md (claimed 123 unique rules)
  X3  seallink-*/N object types mentioned exist in registry/object-types.json (types or reserved domains)
  X4  schemas/...#/$defs/X pointers resolve (decisions/); X4b: the same check over the normative corpus
  X5  OP_RETURN action bytes paired with an action NAME match registry/opreturn-actions.json;
      'N-byte 0xNN' frame-size claims match registry script_bytes / payload size;
      reserved (0x15..0x1f) and advisory (0x20..0x2f) ranges match the registry
  X6  'SPEC-0N §x.y' / PROFILE / CONFORMANCE / OPEN-QUESTIONS section references resolve to a heading
  X7  review aid (not a finding by itself): backticked identifiers in *Decision* sections that occur
      nowhere in the normative corpus (spec/, schemas/, registry/, decided profiles, CONFORMANCE.md,
      OPEN-QUESTIONS.md, vectors/RUNNERS.md, conformance/schemas/chainview.schema.json, vectors/*.json)
  X9  identifiers in *Decision* sections that exist nowhere in the repository (corpus, vectors, tools/,
      conformance/, CI workflows) -- dangling references
  X8  decisions/README.md index integrity: 38 rows, IDs 001..038 in order, link targets exist and match
      the row ID, status badge vs the ADR Status line, timeline end vs the last draft in the ADR History,
      badges used vs the README legend

Only hits inside *Decision* sections or the README index count as dangling defects. Hits inside
Context / Alternatives / History / Status lines are reported as historical references (they name
rejected or superseded designs on purpose).

Ends with exactly one line: RESULT: CONFIRMED|NOT-CONFIRMED <reason>.
Exit code: 0 if at least one Decision/README dangling reference exists, 1 if none, 2 on error.
"""
import glob
import json
import os
import re
import sys

VERBOSE = "--verbose" in sys.argv


def rd(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def lines_of(p):
    return rd(p).split("\n")


if not os.path.isdir("decisions") or not os.path.isdir("spec"):
    print("ERROR: run from repo root")
    print("RESULT: NOT-CONFIRMED error: not at repo root")
    sys.exit(2)

ADR_FILES = sorted(glob.glob("decisions/ADR-0*.md"))
README = "decisions/README.md"
DOC_FILES = ADR_FILES + [README]
SPEC_FILES = sorted(glob.glob("spec/SPEC-0*.md"))
PROFILE_FILES = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
SCHEMA_FILES = sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json"))
REGISTRY_FILES = sorted(glob.glob("registry/*.json"))
OTHER_NORM = ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
VECTOR_FILES = sorted(glob.glob("vectors/*.json"))

# ---------------------------------------------------------------- registries
refusal = {c["code"] for c in json.loads(rd("registry/refusal-codes.json"))["codes"]}
ot = json.loads(rd("registry/object-types.json"))
obj_types = {t["type"] for t in ot["types"]}
reserved_domains = set(ot.get("reserved_internal_domains", []))
opr = json.loads(rd("registry/opreturn-actions.json"))
actions = {a["code"].lower(): a for a in opr["actions"]}
action_name_to_code = {a["name"]: a["code"].lower() for a in opr["actions"]}

# ---------------------------------------------------------------- corpus text
norm_text_files = SPEC_FILES + PROFILE_FILES + OTHER_NORM + SCHEMA_FILES + REGISTRY_FILES
norm_blob = "\n".join(rd(p) for p in norm_text_files)
spec_blob = "\n".join(rd(p) for p in SPEC_FILES)
spec_prof_blob = "\n".join(rd(p) for p in SPEC_FILES + PROFILE_FILES)
inventory = rd("archive/rule-inventory.md")

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
corpus_tokens = set(IDENT.findall(norm_blob))
for vf in VECTOR_FILES:  # vectors are normative data; each file is read once (security-conformance.json is ~75 MB)
    corpus_tokens.update(IDENT.findall(rd(vf)))


def section_map(f):
    """line number -> section label ('Title', 'Status', 'History', ..., 'Decision', 'Consequences', ...)."""
    out = {}
    cur = "Header"
    for i, line in enumerate(lines_of(f), 1):
        if f.endswith("README.md"):
            out[i] = "README"
            continue
        if line.startswith("# "):
            cur = "Title"
        elif line.startswith("- **Status:**"):
            cur = "Status"
        elif line.startswith("- **History:**"):
            cur = "History"
        elif line.startswith("- **Normative Anchors:**") or line.startswith("- **Related ADRs:**") or line.startswith("- **Chapter:**"):
            cur = "Header"
        elif line.startswith("## "):
            h = line[3:].strip()
            cur = ("Decision" if h == "Decision" else "Context" if h.startswith("Context") else
                   "Drivers" if h.startswith("Decision Drivers") else "Alternatives" if h.startswith("Considered") else
                   "Consequences" if h.startswith("Consequences") else "Reconsideration" if h.startswith("Reconsideration") else h)
        elif line.startswith("> **Non-Normative"):
            cur = "Disclaimer"
        out[i] = cur
    return out


SECTIONS = {f: section_map(f) for f in DOC_FILES}
problems = []  # (check, file, line, section, message)


def add(check, f, ln, msg):
    problems.append((check, f, ln, SECTIONS[f].get(ln, "?"), msg))


def iter_lines(files):
    for f in files:
        for i, line in enumerate(lines_of(f), 1):
            yield f, i, line


# ---------------------------------------------------------------- X1 refusal codes
REFUSAL_PREFIXES = sorted({c.split("_")[0] + "_" for c in refusal})
CAPS = re.compile(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?![A-Za-z0-9_])")
x1_seen = {}
for f, i, line in iter_lines(DOC_FILES):
    for m in CAPS.finditer(line):
        tok = m.group(1)
        if tok in refusal:
            x1_seen.setdefault(tok, []).append((f, i))
            continue
        if tok in action_name_to_code:
            continue
        if any(tok.startswith(p) for p in REFUSAL_PREFIXES) and not tok.startswith(("OP_", "SIGHASH_", "MAX_")):
            if tok not in corpus_tokens:
                add("X1", f, i, f"refusal-like code `{tok}` is not in registry/refusal-codes.json and occurs nowhere in the normative corpus")

# ---------------------------------------------------------------- X2 SL-* rules
RULE_RE = re.compile(r"SL-([A-Z]+)-(\d{3})((?:(?:/|\.\.|–)(?:`?SL-[A-Z]+-)?\d{3})*)")
spec_rules = set(re.findall(r"SL-[A-Z]+-\d{3}", spec_blob))
specprof_rules = set(re.findall(r"SL-[A-Z]+-\d{3}", spec_prof_blob))
inv_rules = set(re.findall(r"SL-[A-Z]+-\d{3}", inventory))


def expand(m):
    fam, first, rest = m.group(1), int(m.group(2)), m.group(3)
    out, prev = [first], first
    for sep, num in re.findall(r"(/|\.\.|–)(?:`?SL-[A-Z]+-)?(\d{3})", rest):
        n = int(num)
        out.extend(range(prev + 1, n + 1) if sep in ("..", "–") else [n])
        prev = n
    return [f"SL-{fam}-{n:03d}" for n in out]


x2_mentioned = set()
for f, i, line in iter_lines(DOC_FILES):
    for m in RULE_RE.finditer(line):
        for rid in expand(m):
            x2_mentioned.add(rid)
            if rid not in specprof_rules:
                add("X2", f, i, f"rule `{rid}` (from `{m.group(0)}`) is not declared in spec/ or the decided profiles")
            elif rid not in inv_rules:
                add("X2", f, i, f"rule `{rid}` is not listed in archive/rule-inventory.md")

# ---------------------------------------------------------------- X3 object types
OT_RE = re.compile(r"seallink-[a-z0-9-]+/\d+")
x3_count = 0
for f, i, line in iter_lines(DOC_FILES):
    for m in OT_RE.finditer(line):
        x3_count += 1
        t = m.group(0)
        if t in obj_types or t in reserved_domains:
            continue
        add("X3", f, i, f"object type `{t}` is not in registry/object-types.json (types or reserved_internal_domains)")

# ---------------------------------------------------------------- X4 $defs pointers
PTR_RE = re.compile(r"((?:schemas/|conformance/schemas/)?[a-z0-9-]+\.schema\.json)#/\$defs/([A-Za-z0-9_]+)")
schema_defs = {os.path.basename(p): set(json.loads(rd(p)).get("$defs", {}).keys()) for p in SCHEMA_FILES}
x4_count = 0
for f, i, line in iter_lines(DOC_FILES):
    for m in PTR_RE.finditer(line):
        x4_count += 1
        base = os.path.basename(m.group(1))
        if base not in schema_defs:
            add("X4", f, i, f"pointer `{m.group(0)}`: schema file does not exist")
        elif m.group(2) not in schema_defs[base]:
            add("X4", f, i, f"pointer `{m.group(0)}`: $defs/{m.group(2)} does not exist")
x4b = []
x4b_count = 0
for p in norm_text_files:
    for i, line in enumerate(lines_of(p), 1):
        for m in PTR_RE.finditer(line):
            x4b_count += 1
            base = os.path.basename(m.group(1))
            if base not in schema_defs or m.group(2) not in schema_defs[base]:
                x4b.append((p, i, m.group(0)))

# ---------------------------------------------------------------- X5 OP_RETURN action bytes
PAIR_RE = re.compile(r"0x([0-9a-fA-F]{2})`?\s*\(?`?\s*([A-Z][A-Z_]{3,})")
SIZE_RE = re.compile(r"(\d+)(?:-byte|B)(?: self-describing)? `?0x([0-9a-fA-F]{2})(?![0-9a-fA-F])")
LEGACY_STD = {42, 74}  # standard SLNK frame sizes (loc_type 0x00 / 32-byte pointer), cited for rejected legacy frames
x5_pairs = x5_sizes = 0
for f, i, line in iter_lines(DOC_FILES):
    for m in PAIR_RE.finditer(line):
        code, name = "0x" + m.group(1).lower(), m.group(2)
        if name in action_name_to_code:
            x5_pairs += 1
            if action_name_to_code[name] != code:
                add("X5", f, i, f"`{m.group(0)}`: registry maps {name} to {action_name_to_code[name]}")
    for m in SIZE_RE.finditer(line):
        n, code = int(m.group(1)), "0x" + m.group(2).lower()
        a = actions.get(code)
        if not a:
            continue
        x5_sizes += 1
        sb = a.get("script_bytes", 42)
        ok = n in (sb, sb - 8) or (n in LEGACY_STD and ("legacy" in line[max(0, m.start() - 40):m.end() + 40].lower()))
        if not ok:
            add("X5", f, i, f"frame-size claim `{m.group(0)}` vs registry script_bytes={sb} (payload {sb - 8})")
    for m in re.finditer(r"0x([0-9a-fA-F]{2})`?\s*(?:–|\.\.)\s*`?0x([0-9a-fA-F]{2})", line):
        lo, hi = "0x" + m.group(1).lower(), "0x" + m.group(2).lower()
        rng = f"{lo}..{hi}"
        # 0x15..0x2f is the union of both ranges (SPEC-02 §5.2 rule 5: "any unknown action outside 0x15-0x2f")
        union = opr["critical_forward_only_reserved_range"].split("..")[0] + ".." + opr["advisory_ignorable_range"].split("..")[1]
        if lo in ("0x15", "0x20") and rng not in (opr["critical_forward_only_reserved_range"], opr["advisory_ignorable_range"], union):
            add("X5", f, i, f"range `{m.group(0)}` matches neither reserved {opr['critical_forward_only_reserved_range']} nor advisory {opr['advisory_ignorable_range']}")
        if lo == "0x01" and hi != "0x14" and ("action" in line.lower() or "OP_RETURN" in line):
            add("X5", f, i, f"action range `{m.group(0)}`, but the registry defines 0x01..0x14")

# ---------------------------------------------------------------- X6 section references
heads = {}
for p in SPEC_FILES + PROFILE_FILES + ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]:
    hs = set()
    for line in lines_of(p):
        mm = re.match(r"#+\s+(?:Part\s+)?§?([0-9]+(?:\.[0-9]+)*)[.)]?\s", line)
        if mm:
            hs.add(mm.group(1))
    b = os.path.basename(p)
    key = "-".join(b.split("-")[:2]) if p.startswith("spec/") else b[:-3]
    heads[key] = hs
SEC_RE = re.compile(r"(SPEC-0[0-7]|CONFORMANCE|OPEN-QUESTIONS|PROFILE-(?:artifact|agent|mail)-v1)(?:\.md)?`?\]?\(?[^§\s]{0,60}?\)?\s*§\s*([0-9]+(?:\.[0-9]+)*)((?:\s*(?:,|–|-|/|and)\s*§?\s*[0-9]+(?:\.[0-9]+)*)*)")
x6_count = 0
for f, i, line in iter_lines(DOC_FILES):
    for m in SEC_RE.finditer(line):
        key = m.group(1)
        secs = [m.group(2)] + re.findall(r"[0-9]+(?:\.[0-9]+)*", m.group(3) or "")
        for s in secs:
            x6_count += 1
            if key in heads and not any(h == s or h.startswith(s + ".") for h in heads[key]):
                add("X6", f, i, f"section ref `{key} §{s}` has no matching heading")

# ---------------------------------------------------------------- X7 review aid
x7 = []
BT = re.compile(r"`([^`]+)`")
for f in ADR_FILES:
    for i, line in enumerate(lines_of(f), 1):
        if SECTIONS[f].get(i) != "Decision":
            continue
        for span in BT.findall(line):
            for tok in IDENT.findall(span):
                if len(tok) < 4 or tok.isdigit():
                    continue
                if ("_" in tok or re.search(r"[a-z][A-Z]", tok)) and tok not in corpus_tokens:
                    x7.append((f, i, tok, span))

# ---------------------------------------------------------------- X9 identifiers dangling everywhere
# An X7 identifier that is also absent from the implementation / CI tree (tools/, conformance/, .github/workflows/)
# names nothing anywhere in the repository: a dangling reference, counted as a defect.
impl_files = [p for p in glob.glob("tools/*.py") + glob.glob("conformance/**/*", recursive=True) + glob.glob(".github/workflows/*")
              if os.path.isfile(p)]
impl_tokens = set()
for p in impl_files:
    with open(p, encoding="utf-8", errors="ignore") as fh:
        impl_tokens.update(IDENT.findall(fh.read()))
x9_seen = set()
for f, i, tok, span in x7:
    if tok not in impl_tokens and (f, tok) not in x9_seen:
        x9_seen.add((f, tok))
        add("X9", f, i, f"identifier `{tok}` (in `{span[:60]}`) exists nowhere: not in the normative corpus, vectors, tools/, conformance/ or CI workflows")

# ---------------------------------------------------------------- X8 README index
rl = lines_of(README)
rows = [(i, l) for i, l in enumerate(rl, 1) if re.match(r"\| \*\*\[ADR-\d{3}\]", l)]
# legend rows look like "| `Accepted (v1.0) · Optional Module` | meaning |": one code span, parts joined by " · "
legend_badges = set()
_legend_spans = []
for _row in rl[:30]:
    if _row.startswith("| `"):
        _first = _row.strip().strip("|").split("|")[0]
        _legend_spans += re.findall(r"`([^`]+)`", _first)
for span in _legend_spans:
    for part in span.split(" · "):
        legend_badges.add(part.strip())
        if "—" in part:
            legend_badges.add(part.split("—", 1)[1].strip())  # "Rejected — Hold the Line" also defines "Hold the Line"
ids = []
x8_badges_outside_legend = []
for i, l in rows:
    cells = [c.strip() for c in l.strip().strip("|").split("|")]
    m = re.match(r"\*\*\[ADR-(\d{3})\]\(([^)]+)\)\*\*", cells[0])
    num, target = m.group(1), m.group(2)
    ids.append(int(num))
    tp = os.path.join("decisions", target)
    if not os.path.isfile(tp):
        add("X8", README, i, f"link target `{target}` does not exist")
        continue
    if not os.path.basename(tp).startswith(f"ADR-{num}-"):
        add("X8", README, i, f"row ADR-{num} links to `{target}`")
    al = lines_of(tp)
    if not al[0].startswith(f"# ADR-{num}:"):
        add("X8", README, i, f"ADR file title does not start with `# ADR-{num}:`")
    status_line = next((x for x in al if x.startswith("- **Status:**")), "")
    hist_line = next((x for x in al if x.startswith("- **History:**")), "")
    badges = re.findall(r"`([^`]+)`", cells[2])
    for b in badges:
        if b not in legend_badges:
            x8_badges_outside_legend.append((i, num, b))
    if badges and badges[0] not in status_line:
        add("X8", README, i, f"status badge `{badges[0]}` not found in ADR-{num} Status line")
    tl = re.findall(r"draft\.(\d+)", cells[3])
    hist_drafts = [int(x) for x in re.findall(r"draft\.(\d+)", hist_line)]
    if tl and hist_drafts and int(tl[-1]) != max(hist_drafts):
        add("X8", README, i, f"timeline end draft.{tl[-1]} != last draft in ADR-{num} History (draft.{max(hist_drafts)})")
if ids != list(range(1, 39)):
    add("X8", README, rows[0][0] if rows else 1, f"README rows are not exactly ADR-001..038 in order: {ids}")
if len(ADR_FILES) != 38:
    add("X8", README, 1, f"decisions/ holds {len(ADR_FILES)} ADR files, expected 38")
m38 = re.search(r"Chapters \((\d+) Decisions\)", rd(README))
if not m38 or int(m38.group(1)) != len(rows):
    add("X8", README, 1, f"'Chapters (N Decisions)' does not match {len(rows)} rows")

# ---------------------------------------------------------------- report
print("== Slice G adr_xref: decisions/ vs normative corpus (v1.0.0-draft.22) ==")
print(f"ADR files: {len(ADR_FILES)} (+ README rows: {len(rows)}); registry: refusal codes {len(refusal)}, object types {len(obj_types)} "
      f"(+{len(reserved_domains)} reserved domains), OP_RETURN actions {len(actions)}")
print(f"SL-* rules: spec/ {len(spec_rules)}, spec/+decided profiles {len(specprof_rules)}, archive/rule-inventory.md {len(inv_rules)}; "
      f"inventory-only {sorted(inv_rules - specprof_rules)}; spec/profile-only {sorted(specprof_rules - inv_rules)}")
print(f"mentions checked: refusal codes {len(x1_seen)} distinct / {sum(len(v) for v in x1_seen.values())} occurrences; "
      f"SL-* rules {len(x2_mentioned)} distinct (expanded); object-type mentions {x3_count}; $defs pointers {x4_count} "
      f"(+{x4b_count} in corpus); action name/byte pairs {x5_pairs}; frame-size claims {x5_sizes}; section refs {x6_count}")
dec_or_readme = 0
by = {}
for c, f, ln, sec, msg in problems:
    by.setdefault(c, []).append((f, ln, sec, msg))
for c in ("X1", "X2", "X3", "X4", "X5", "X6", "X8", "X9"):
    items = by.get(c, [])
    print(f"-- {c}: {len(items)} hit(s)")
    for f, ln, sec, msg in items:
        kind = "DANGLING" if sec in ("Decision", "README") else f"historical/{sec}"
        if sec in ("Decision", "README"):
            dec_or_readme += 1
        print(f"   [{kind}] {f}:{ln}: {msg}")
print(f"-- X4b (out of slice; normative corpus $defs pointers): {len(x4b)} dangling")
for p, i, s in x4b:
    print(f"   [CORPUS-DANGLING] {p}:{i}: `{s}` does not resolve")
print(f"-- X8 info: README badges not defined in the legend {sorted(legend_badges)}: "
      f"{sorted({b for _, _, b in x8_badges_outside_legend})} on rows {sorted({n for _, n, _ in x8_badges_outside_legend})}")
print(f"-- X7 (review aid; Decision-section identifiers absent from the normative corpus): {len(x7)}")
seen = set()
for f, ln, tok, span in x7:
    if (f, tok) in seen:
        continue
    seen.add((f, tok))
    print(f"   {f}:{ln}: `{tok}`  (in `{span[:80]}`)")
if dec_or_readme:
    print(f"RESULT: CONFIRMED {dec_or_readme} dangling reference(s) inside Decision sections / README index")
    sys.exit(0)
print(f"RESULT: NOT-CONFIRMED 0 dangling references inside Decision sections / README index "
      f"({sum(len(v) for v in by.values())} historical non-Decision hits, {len(x4b)} corpus-side dangling pointer(s))")
sys.exit(1)
