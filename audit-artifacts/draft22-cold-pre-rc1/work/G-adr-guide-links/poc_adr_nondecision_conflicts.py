#!/usr/bin/env python3
"""Slice G PoC: ADR statements OUTSIDE the *Decision* sections (Context / Alternatives / Reconsideration / header) that
conflict with the current corpus or published artifacts, plus traceability IDs in Decision sections that resolve nowhere
in the repository (SealLink v1.0.0-draft.22). Lower severity than poc_adr_decision_contradictions.py.

Each item: exact ADR quote on the cited line (+ the section it sits in), exact corpus quotes, an optional mechanical
predicate, CONFIRMED / NOT-CONFIRMED. Run from repo root with the venv python.
Ends with one RESULT line: CONFIRMED (exit 0) if every item is confirmed, NOT-CONFIRMED (exit 1) otherwise, 2 on error.
"""
import glob
import json
import os
import re
import subprocess
import sys

_C = {}


def text(p):
    if p not in _C:
        with open(p, encoding="utf-8") as f:
            _C[p] = f.read()
    return _C[p]


def line(p, n):
    return text(p).split("\n")[n - 1]


def adr(n):
    return glob.glob(f"decisions/ADR-{n:03d}-*.md")[0]


def section_of(p, n):
    cur = "Header"
    for i, l in enumerate(text(p).split("\n"), 1):
        if l.startswith("## "):
            h = l[3:].strip()
            cur = ("Decision" if h == "Decision" else "Drivers" if h.startswith("Decision Drivers") else
                   "Alternatives" if h.startswith("Considered") else h.split(" ")[0])
        if i == n:
            return cur
    return "?"


S02, S06 = glob.glob("spec/SPEC-02-*.md")[0], glob.glob("spec/SPEC-06-*.md")[0]


def p_bundle_parts():
    s = text("tools/build_bundle.py")
    iv = "Part IV — Machine-Readable Registries (Normative SSOT)" in s
    v = "Part V — Formal Wire & Conformance JSON Schemas (Normative SSOT)" in s
    return iv and v, ("tools/build_bundle.py: Part IV = registries, Part V = wire AND conformance schemas together "
                      f"(found: {iv}, {v}); there is no 'Part IV on-the-wire schema set' and no separate conformance Part")


def p_act_kind():
    c = json.loads(text("schemas/credential.schema.json"))
    ak = c["$defs"]["NotaryAct"]["properties"]["payload"]["properties"]["act_kind"]
    ck = c["$defs"]["Credential"]["properties"]["payload"]["properties"]["credential_kind"]
    return "enum" in ak and "pattern" in ck, f"act_kind is a closed enum {ak.get('enum')}; credential_kind is an open pattern {ck.get('pattern')}"


def p_dangling_ids():
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    blob = "\n".join(text(f) for f in tracked if not f.startswith("decisions/") and os.path.isfile(f)
                     and not f.endswith((".png", ".jpg")))
    out = {}
    for tid in ("D17-H22", "D18-DEC-7A", "D19-DEC-2D", "D20-FIX-21"):
        out[tid] = bool(re.search(r"(?<![A-Za-z0-9-])" + re.escape(tid) + r"(?![0-9A-Za-z])", blob))
    return not any(out.values()), f"found outside decisions/ (any tracked file incl. CHANGELOG, tools/, spec/): {out}"


ITEMS = [
    ("G-N01", "ADR-014 (Alternatives, rewritten by D22-FIX-12): 'normative on-the-wire schema set (Part IV)' vs the release bundle layout",
     (adr(14), 24, "mixing test-harness schemas into the normative on-the-wire schema set (Part IV) rather than separating them into companion conformance Part V"),
     [("tools/build_bundle.py", 191, "Part IV — Machine-Readable Registries (Normative SSOT)"),
      ("tools/build_bundle.py", 196, "Part V — Formal Wire & Conformance JSON Schemas (Normative SSOT)")], p_bundle_parts),
    ("G-N02", "ADR-005 (Reconsideration): external MPC signing needs a future LedgerBindingProfile SLIP once activated on L1",
     (adr(5), 43, "external MPC signing (`OQ-007`) can be enabled in a future `LedgerBindingProfile` SLIP once activated on L1"),
     [("OPEN-QUESTIONS.md", 17, "Optional external threshold-ECDSA MPC signing for single-key `P2WPKH` outputs remains an independent deployment option outside the v1.0 wire freeze."),
      (S02, 89, "to use either a single key / threshold-ECDSA MPC signer OR a native offline PSBT `m-of-n` multisig")], None),
    ("G-N03", "ADR-017 (Context): 521..1023-byte historical pushes parse as NAME_VALUE_INVALID without the owner-authored condition",
     (adr(17), 13, "while parsing `521..1023`-byte historical pushes cleanly as `NAME_VALUE_INVALID`"),
     [(S02, 50, "as `NAME_VALUE_INVALID` on `owner_authored == true` updates and inert on non-owner-authored updates per `§3.2`/`§3.3`")], None),
    ("G-N04", "ADR-018 (Normative Anchors header): recipient-mode ADR anchored to SL-GRNT-003 (executor rule) instead of SL-GRNT-002",
     (adr(18), 6, "`SL-ARCH-006`, `SL-GRNT-003`"),
     [(S06, 20, "### 1.2 Recipient Modes (`SL-GRNT-002`, `decided`)"),
      (S06, 27, "### 1.3 Concrete `executor` vs. Stateless `executor_ref` (`SL-GRNT-003`, `decided`)")], None),
    ("G-N05", "ADR-024 (Reconsideration): reverse-DNS `act_kind` values (act_kind is a closed 6-value enum)",
     (adr(24), 39, "New domain attestation semantics use reverse-DNS `credential_kind` / `act_kind` / `scheme` fields inside these 3 types without minting new Core object types."),
     [("schemas/credential.schema.json", 143, "\"act_kind\": { \"type\": \"string\", \"enum\": [\"contract-notarization\", \"certified-copy\", \"fact-attestation\", \"child-within-parent\", \"artifact-notarization\", \"contract-ruling\"] }")], p_act_kind),
    ("G-N06", "ADR-038 (Reconsideration): floors 'adjusted downward' with CHANGELOG justification vs 'monotonic' floor.json / CHANGELOG",
     (adr(38), 43, "adjusted downward only with explicit `CHANGELOG.md` justification"),
     [("conformance/floor.json", 2, "Minimum monotonic conformance floors"),
      ("CHANGELOG.md", 37, "updated monotonic `conformance/floor.json` (strictly raising every site & kill-rate floor)")], None),
    ("G-N07", "Decision-section traceability IDs that resolve nowhere in the repository (D17-H22, D18-DEC-7A, D19-DEC-2D, D20-FIX-21)",
     (adr(32), 34, "**Unified `manifest.service.receipt_key` (`D17-H22`):**"),
     [(adr(21), 34, "`D18-DEC-7A`"), (adr(21), 34, "`D19-DEC-2D`"), (adr(18), 33, "`D20-FIX-21`")], p_dangling_ids),
]


def main():
    if not os.path.isdir("decisions"):
        print("RESULT: NOT-CONFIRMED error: run from repo root")
        return 2
    sel = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
    bad = []
    n = 0
    for iid, title, (p, ln, q), corpus, fn in ITEMS:
        if sel and iid not in sel:
            continue
        n += 1
        ok = q in line(p, ln)
        print(f"[{iid}] {title}")
        print(f"   ADR    {p}:{ln} ({section_of(p, ln)}): \"{q}\"  [{'present' if ok else 'MISSING'}]")
        for cp, cn, cq in corpus:
            h = cq in line(cp, cn)
            ok &= h
            print(f"   CORPUS {cp}:{cn}: \"{cq}\"  [{'present' if h else 'MISSING'}]")
        if fn:
            r, msg = fn()
            ok &= bool(r)
            print(f"   CHECK  {msg}  [{'holds' if r else 'FAILS'}]")
        print(f"   => {'CONFIRMED' if ok else 'NOT-CONFIRMED'}")
        if not ok:
            bad.append(iid)
    if bad:
        print(f"RESULT: NOT-CONFIRMED {n - len(bad)}/{n} confirmed; not confirmed: {bad}")
        return 1
    print(f"RESULT: CONFIRMED {n}/{n} non-Decision ADR conflicts / dangling Decision-section traceability IDs")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
