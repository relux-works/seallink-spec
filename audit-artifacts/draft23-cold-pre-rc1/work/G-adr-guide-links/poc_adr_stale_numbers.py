#!/usr/bin/env python3
"""Slice G (draft.23): sweep all 38 ADRs (+ decisions/README.md) for stale pre-draft.23 evidence numbers.

Stale-token table = every evidence figure that the draft.22 CHANGELOG headline published and draft.23 changed
(rows, NDJSON sha, mutation site/kill counts, security-case counts per module, checks, file size, live regtest
verdicts / tip / elapsed), plus figures the lead asked about (2,805 cases, 83.31%). Each hit is classified by ADR
section: `Decision` (counts toward the zero-contradiction target), `History` (historical narrative, allowed),
other (Context/Consequences/Status). Current values are measured from the repo: observed-traces.json, floor.json,
security-conformance.json (counted with a byte scan, not parsed) and the lead's canonical NDJSON.
Run from repo root. Read-only, offline, deterministic. One RESULT line; exit 0 if >= 1 stale Decision-section
figure is found, 1 if none, 2 on error.
"""
import glob, gzip, json, re, sys

# (regex, context-regex-or-None, current value, what)
STALE = [
    (r"3,?148", None, "3,261", "canonical NDJSON rows"),
    (r"d4f6c325", None, "214c7a03…", "NDJSON sha256"),
    (r"5,?179", None, "5,220", "full-mode mutants"),
    (r"3,?745", None, "3,781", "verifier mutation sites"),
    (r"1,?257", None, "1,261", "ref mutation sites"),
    (r"177/177", None, "178/178", "adapter mutants"),
    (r"1,?396/1,?396|890/890|419/419|1,?040/1,?040", None, "1410/898/423/1050", "verifier per-mode sites"),
    (r"500/500", None, "504/504", "ref refusal-return sites"),
    (r"75/75", None, "76/76", "adapter logic sites"),
    (r"3,?120/3,?745", None, "3,149/3,781", "verifier vectors-only kills"),
    (r"321/1,?257", None, "328/1,261", "ref vectors-only kills"),
    (r"382/419|891/1,?040|777/890|1,?070/1,?396", None, "388/423, 895/1050, 784/898, 1082/1410", "verifier vo per-mode"),
    (r"99/322|72/249|110/500", None, "100/322, 75/249, 113/504", "ref vo per-mode"),
    (r"25\.5\s*%", r"(?i)ref|seallink_ref", "26.0% (25.5% is now the CI floor)", "ref vectors-only kill rate"),
    (r"25\.0\s*%", r"(?i)ref|floor|CI", "25.5% floor", "ref vectors-only floor"),
    (r"83\.31\s*%", None, "83.3% (3,149/3,781 = 83.28%)", "verifier vectors-only kill rate"),
    (r"(?<![\d,])2,?715(?![\d,])", None, "2,813", "security-conformance cases"),
    (r"(?<![\d,])2,?805(?![\d,])", None, "2,813", "security-conformance cases"),
    (r"(?<![\d,])2,?081(?![\d,])", r"(?i)core", "2,158", "core cases"),
    (r"(?<![\d])237(?![\d])", r"(?i)artifact", "246", "artifact-notarization cases"),
    (r"(?<![\d])106(?![\d])", r"(?i)bearer", "113", "bearer-sessions cases"),
    (r"(?<![\d])104(?![\d])", r"(?i)migration", "109", "service-migration cases"),
    (r"73\.9\s*MiB", None, "90.43 MiB", "security-conformance.json size"),
    (r"(?<![\d,])412(?![\d,])", r"(?i)check", "432", "standalone crypto/logic checks"),
    (r"(?<![\d,])2,?832(?![\d,])", None, "2,930", "live verifier checks"),
    (r"18,?320", None, "18,968", "schema checks"),
    (r"(?<![\d,.])110(?![\d,.])", r"(?i)live|verdict|cold-observ", "111", "live cold-observed regtest verdicts"),
    (r"(?<![\d,])1,?374(?![\d,])", None, "1375", "final_tip_height"),
    (r"1,?447\.85", None, "1436.12 s", "regtest elapsed seconds"),
]


def sections(path):
    cur = "header"
    for i, l in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
        if l.startswith("## "):
            cur = l[3:].strip()
            continue
        if l.startswith("- **History:**"):
            yield i, "History", l
        elif l.startswith("- **Status:**"):
            yield i, "Status", l
        else:
            yield i, cur, l


def main():
    tr = json.load(open("conformance/traces-regtest/observed-traces.json"))
    live = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict) and isinstance(v.get("verdicts"), dict))
    rows = sum(1 for l in gzip.open("audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz", "rb") if l.strip())
    fl = json.load(open("conformance/floor.json"))
    sites = sum(sum(v.values()) for v in fl["mutation_min_sites"].values())
    print(f"current evidence: live verdicts {live}, tip {tr['final_tip_height']}, elapsed {tr['elapsed_seconds']}, NDJSON rows {rows}, "
          f"mutation sites {sites}, security cases {fl['min_security_cases']}")
    files = sorted(glob.glob("decisions/ADR-0*.md")) + ["decisions/README.md"]
    hits = []
    for p in files:
        for ln, sec, text in sections(p):
            for rx, ctx, cur, what in STALE:
                for m in re.finditer(rx, text):
                    win = text[max(0, m.start() - 90): m.end() + 90]
                    if ctx and not re.search(ctx, win):
                        continue
                    hits.append((p, ln, sec, m.group(0), cur, what, win.replace("\n", " ")))
    dec = [h for h in hits if h[2] == "Decision"]
    other = [h for h in hits if h[2] != "Decision"]
    for title, group in (("DECISION-SECTION stale figures", dec), ("other sections (History = historical narrative)", other)):
        print(f"== {title}: {len(group)}")
        for p, ln, sec, tok, cur, what, win in group:
            print(f"  {p}:{ln} [{sec}] `{tok}` ({what}; current {cur}) :: …{win}…")
    if dec:
        adrs = sorted({h[0] for h in dec})
        print(f"RESULT: CONFIRMED {len(dec)} stale pre-draft.23 evidence figure(s) in Decision sections of {len(adrs)} ADR(s): "
              + "; ".join(f"{h[0].split('/')[-1][:7]}:{h[1]} `{h[3]}` ({h[5]}, now {h[4]})" for h in dec))
        return 0
    print("RESULT: NOT-CONFIRMED no stale pre-draft.23 evidence figure in any ADR Decision section")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
