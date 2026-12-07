#!/usr/bin/env python3
"""G-0x PoC: published (informative) wording that no longer matches the draft.24 repository:
 (a) OQ-006 headline 'OQ-006 -> chain-tested' / 'OQ-006: chain-tested' vs the table (status open, Blocks chain-tested)
 (b) README.md:76 '12 forbidden schemes' vs registry/locator-schemes.json (16)
 (c) decisions/README.md:7 '23 draft iterations' vs baseline 1.0.0-draft.24 (README.md:24 'draft.1–draft.24')
 (d) CHANGELOG 'strict 1-to-1 ... traceability' / '100% closure' of R23-6: M-4 is cited by no draft.24 bullet
 (e) CHANGELOG D24-FIX-13 'added all wire/CBOR/FIDO2/SSRF vectors to vectors/wire-jcs-and-hashes.json': the d24 SSRF
     locator/transport vectors live in vectors/constraints-and-schemas.json
Light-weight (no 99 MB parse). Exit 0 CONFIRMED (>=1 holds) / 1 / 2."""
import json, re, sys
def L(p): return open(p, encoding="utf-8").read().split("\n")
try:
    res = {}
    OQ = L("OPEN-QUESTIONS.md"); row6 = [l for l in OQ if l.startswith("| `OQ-006`")][0].split("|")
    heads = [f"{p}:{i}" for p in ["README.md", "CHANGELOG.md", ".github/workflows/release.yml"] for i, l in enumerate(L(p), 1) if re.search(r"OQ-006 -> chain-tested|OQ-006: chain-tested", l)]
    res["a"] = (row6[3].strip() == "`open`" and row6[4].strip() == "`chain-tested`" and bool(heads), f"OQ-006 status={row6[3].strip()} Blocks={row6[4].strip()}; headlines {heads}")
    n_forb = len(json.load(open("registry/locator-schemes.json"))["forbidden_schemes"])
    r76 = L("README.md")[75]
    res["b"] = ("12 forbidden schemes" in r76 and n_forb != 12, f"README.md:76 says '12 forbidden schemes'; registry has {n_forb}")
    d7 = L("decisions/README.md")[6]; base = L("decisions/README.md")[2]
    res["c"] = ("**23 draft iterations**" in d7 and "1.0.0-draft.24" in base and "draft.1`–`draft.24`" in L("README.md")[23],
                f"decisions/README.md:7 '23 draft iterations'; decisions/README.md:3 {base.strip()!r}; README.md:24 says draft.1–draft.24")
    ch = "\n".join(L("CHANGELOG.md")[4:34])
    m4 = re.search(r"(?<![\w-])M-4(?![\d])", ch)
    rep = open("/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/REPORT.md", encoding="utf-8").read()
    m4row = re.search(r"^\| M-4 \| (.{0,120})", rep, re.M)
    runners_fixed = "When neither `chain_scope` nor `network`/`genesis` is present, defaults to `(pinned_network, pinned_genesis)`" in open("vectors/RUNNERS.md", encoding="utf-8").read()
    res["d"] = (m4 is None and "strict **1-to-1 `D24-FIX-01`–`D24-FIX-22` traceability**" in ch and bool(m4row),
                f"R23-6 M-4 ({m4row.group(1) if m4row else '?'}...) cited in draft.24 entry: {m4 is not None}; the fix is present in RUNNERS.md omission table: {runners_fixed}")
    cs = open("vectors/constraints-and-schemas.json", encoding="utf-8").read(); wj = open("vectors/wire-jcs-and-hashes.json", encoding="utf-8").read()
    pat = r'"id": ?"(d24-(?:locator|transport-binding|card-transport)[^"]*)"'
    n_cs, n_wj = len(set(re.findall(pat, cs))), len(set(re.findall(pat, wj)))
    claim13 = "added all wire/CBOR/FIDO2/SSRF vectors to `vectors/wire-jcs-and-hashes.json`" in ch
    res["e"] = (claim13 and n_cs > 0 and n_wj == 0, f"D24-FIX-13 claim present: {claim13}; d24 SSRF/locator/transport vector ids in constraints-and-schemas.json: {n_cs}, in wire-jcs-and-hashes.json: {n_wj}")
    for k, (ok, msg) in res.items(): print(f"({k}) {'HOLDS' if ok else 'not reproduced'}: {msg}")
    held = [k for k, (ok, _) in res.items() if ok]
    if held:
        print(f"RESULT: CONFIRMED {len(held)}/5 published-wording drifts hold: {', '.join(held)}"); sys.exit(0)
    print("RESULT: NOT-CONFIRMED"); sys.exit(1)
except Exception as e:
    import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
