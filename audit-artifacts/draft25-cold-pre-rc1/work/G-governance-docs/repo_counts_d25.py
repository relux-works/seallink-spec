#!/usr/bin/env python3
"""Item 7 (draft.25): mechanically checkable numbers in the draft.25 CHANGELOG entry (CHANGELOG.md:5-27), README.md,
decisions/README.md and the release-notes heredoc in .github/workflows/release.yml vs the repository.
Skipped by instruction (lead-verified): 3,845 NDJSON rows / NDJSON sha256 / 517, 3,424, 21,764 check counts (only
compared with floor.json deltas); CHANGELOG.md:31 '+57' nit (draft.24 entry).
Reads: normative files, vectors/*.json (each shard parsed once), conformance/floor.json, observed-traces.json, SHA256SUMS,
git objects at 58ab5b5 (draft.24) for deltas. Usage: python -I repo_counts_d25.py [<checkout>]
Rows: OK | MISMATCH | ARITH | INFO | N/A | NEEDLE? (needle not found: audit-side, not counted). Exit 0 if >=1 MISMATCH."""
import collections, glob, hashlib, json, os, re, subprocess, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g"
os.chdir(ROOT)
ROWS = []
rd = lambda p: open(p, encoding="utf-8").read()
jl = lambda p: json.load(open(p, encoding="utf-8"))
def git(*a): return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout.strip()
def gshow(rev, p): return subprocess.run(["git", "show", f"{rev}:{p}"], capture_output=True, check=True).stdout
def line_of(path, needle, maxline=None):
    for i, l in enumerate(rd(path).split("\n"), 1):
        if maxline and i > maxline: break
        if needle in l: return i
    return None
def claim(desc, path, needle, claimed, observed, ok=None, maxline=None):
    ln = line_of(path, needle, maxline)
    if ln is None: ROWS.append(("NEEDLE?", desc, f"{path}:? {needle[:60]!r}", claimed, observed)); return
    if ok is None: ok = claimed == observed
    ROWS.append(("OK" if ok else "MISMATCH", desc, f"{path}:{ln}", claimed, observed))
def arith(desc, where, claimed_pct, num, den):
    got = round(100 * num / den, 1)
    ROWS.append(("ARITH" if got == claimed_pct else "MISMATCH", f"{desc} {num}/{den} = {claimed_pct}%", where, claimed_pct, got))
def main():
    CH, RM, RN, CF, DR, RY = "CHANGELOG.md", "README.md", "vectors/RUNNERS.md", "CONFORMANCE.md", "decisions/README.md", ".github/workflows/release.yml"
    E = 27  # last line of the draft.25 CHANGELOG entry
    adrs = sorted(glob.glob("decisions/ADR-0*.md")); regs = sorted(glob.glob("registry/*.json"))
    schemas = sorted(glob.glob("schemas/*.schema.json")); cschemas = sorted(glob.glob("conformance/schemas/*.schema.json"))
    specs = sorted(glob.glob("spec/SPEC-0*.md")); profs = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
    normative = specs + schemas + regs + profs + cschemas + [CF, "OPEN-QUESTIONS.md", RN]
    vec = sorted(glob.glob("vectors/*.json")); fl = jl("conformance/floor.json")
    fl24 = json.loads(gshow("58ab5b5", "conformance/floor.json"))
    # ---- corpus
    claim("registries = 10", CH, "exact **`10` normative SSOT registries**", 10, len(regs), maxline=E)
    claim("schemas/ = 15", CH, "**`15` closed Draft 2020-12 schemas**", 15, len(schemas), maxline=E)
    claim("15 + 2 = 17 schemas", CH, "(`+2` conformance schemas = `17`", 17, len(schemas) + len(cschemas), maxline=E)
    claim("41 pinned normative files", CH, "across **41** pinned normative files", 41, len(normative), maxline=E)
    claim("floor.json min_schemas", "conformance/floor.json", '"min_schemas": 15', 15, len(schemas))
    claim("README '17 closed Draft 2020-12 schemas'", RM, "17 closed Draft 2020-12 schemas", 17, len(schemas) + len(cschemas))
    claim("ADR count 38", DR, "(38 Decisions)", 38, len(adrs))
    types = jl("registry/object-types.json")["types"]
    claim("39/39 object types", CH, "**`39/39` exercised object types**", 39, len(types), maxline=E)
    claim("floor min_object_types", "conformance/floor.json", '"min_object_types": 39', 39, len(types))
    rc = [c["code"] for c in jl("registry/refusal-codes.json")["codes"]]
    claim("90/90 refusal codes", CH, "exact **`90/90` executed refusal codes**", 90, len(rc), maxline=E)
    loc = jl("registry/locator-schemes.json")
    claim("README '16 forbidden schemes'", RM, "16 forbidden schemes", 16, len(loc["forbidden_schemes"]))
    claim("CHANGELOG D25-FIX-18 '16 forbidden schemes'", CH, "(`16` forbidden schemes", 16, len(loc["forbidden_schemes"]), maxline=E)
    claim("README allowed LocatorUri schemes (7)", RM, "Sole SSOT for off-chain `LocatorUri` allowlist", 7, len(loc["allowed_schemes"]))
    allref = set()
    for p in specs + profs: allref |= set(re.findall(r"SL-[A-Z]+-\d{3}", rd(p)))
    inv = set(re.findall(r"SL-[A-Z]+-\d{3}", rd("archive/rule-inventory.md")))
    claim("123 unique SL-* rules", CH, "**`123` unique `SL-*` rules**", 123, len(allref), maxline=E)
    claim("rule inventory == corpus rule set (123)", RY, "Complete 123-Rule Inventory", 123, len(inv), ok=(inv == allref and len(inv) == 123))
    claim("floor min_unique_rule_ids", "conformance/floor.json", '"min_unique_rule_ids": 123', 123, len(allref))
    opr = jl("registry/opreturn-actions.json")
    dec = [a for a in opr.get("actions", []) if a.get("status") == "decided"]
    claim("19 non-reserved OP_RETURN action bytes (registry decided)", CH, "**19/19 non-reserved v1.0 `OP_RETURN` action bytes", 19, len(dec), maxline=E)
    # ---- vectors: suites, shards, sizes, cases, modules
    claim("N = 11 suites", CH, "total **`N = 11`** pinned suites", 11, len(vec), maxline=E)
    sizes = {os.path.basename(p): os.path.getsize(p) / 1048576 for p in vec}
    sh = {"security-conformance-01-wire-identity-origin.json": ("`1,272` cases / `34.50 MiB`", 1272, "34.50"),
          "security-conformance-02-logs-contracts-spv.json": ("`1,158` cases / `38.08 MiB`", 1158, "38.08"),
          "security-conformance-03-grants-sessions-modules.json": ("`877` cases / `31.93 MiB`", 877, "31.93")}
    allcases = []; mods = collections.Counter(); runners = set(); refuse = 0
    for f, (needle, n, mib) in sh.items():
        d = jl("vectors/" + f); cs = d["cases"]
        claim(f"{f} cases", CH, needle, n, len(cs), maxline=E)
        claim(f"{f} MiB (2 d.p., MiB = 2^20 B)", CH, needle, mib, f"{sizes[f]:.2f}", maxline=E)
        claim(f"{f} total_cases field", CH, needle, n, d.get("total_cases"), maxline=E)
        for c in cs:
            mods[c.get("module", "core")] += 1; runners.add(c.get("runner")); refuse += c.get("expected_verdict") == "REFUSE"
            allcases.append(c["id"])
        del d, cs
    claim("every vector file <= 45 MiB", CH, "every file `<= 45 MiB`", True, round(max(sizes.values()), 2), ok=max(sizes.values()) <= 45, maxline=E)
    claim("3,307 security cases", CH, "across **`3,307` module-tagged sharded security cases**", 3307, len(allcases), maxline=E)
    claim("ids unique across shards", CH, "across **`3,307` module-tagged sharded security cases**", len(allcases), len(set(allcases)), maxline=E)
    claim("security cases by module", CH, "(`core`: `2,532`, `artifact-notarization`: `297`",
          {"core": 2532, "artifact-notarization": 297, "service-migration": 131, "bearer-sessions": 124, "federated-screening": 120, "webauthn-fido2": 103}, dict(mods), maxline=E)
    claim("release notes module counts", RY, "[\\`core\\`: 2532, \\`artifact-notarization\\`: 297",
          {"core": 2532, "artifact-notarization": 297, "service-migration": 131, "bearer-sessions": 124, "federated-screening": 120, "webauthn-fido2": 103}, dict(mods))
    claim("2,375 direct REFUSE", CH, "`2,375` direct `REFUSE`", 2375, refuse, maxline=E)
    claim("floor min_security_cases / min_security_refuse_cases", "conformance/floor.json", '"min_security_cases": 3307', (3307, 2375), (fl["min_security_cases"], fl["min_security_refuse_cases"]))
    old = json.loads(gshow("58ab5b5", "vectors/security-conformance.json")); old_ids = {c["id"] for c in old["cases"]}; n_old = len(old["cases"]); del old
    new_ids = set(allcases)
    claim("D25-FIX-16 '416 new ... portable security cases' (id set delta vs draft.24)", CH, "**416 new discriminating portable security cases**", 416, len(new_ids - old_ids), maxline=E)
    ROWS.append(("INFO", "draft.24 security cases / ids removed in draft.25", "58ab5b5:vectors/security-conformance.json", n_old, sorted(old_ids - new_ids)[:10]))
    claim("'+9 standalone crypto/logic checks' == floor delta", CH, "`+9` standalone crypto/logic checks", 9, fl["min_vector_checks"] - fl24["min_vector_checks"], maxline=E)
    claim("'+2,136 schema checks' == floor delta", CH, "`+2,136` schema checks", 2136, fl["min_schema_checks"] - fl24["min_schema_checks"], maxline=E)
    claim("exec checks delta == 416 new cases", CH, "**`3,424` live verifier checks**", 416, fl["min_exec_checks"] - fl24["min_exec_checks"], maxline=E)
    mx = jl("vectors/refusal-coverage-matrix.json")
    claim("matrix 90 cases / 90 covered codes", RY, "90/90 module-tagged \\`refusal-coverage-matrix.json\\` cases", (90, set(rc)), (len(mx["cases"]), {c.get("expected_refusal") for c in mx["cases"]} - {None}))
    vl = {os.path.basename(p): jl(p).get("version") for p in vec if "security" not in p}
    vl.update({f: "1.0.0-draft.25" for f in sh})  # checked in check_closed_schemas_d25.py
    claim("vectors/*.json version labels all 1.0.0-draft.25", CH, "bumped `1.0.0-draft.24 -> 1.0.0-draft.25`", {"1.0.0-draft.25"}, set(vl.values()), maxline=E)
    # ---- mutation / floor arithmetic
    ms = fl["mutation_min_sites"]
    claim("verifier sites 1553/991/476/1177", CH, "(`1553/1553` `refusal-return`, `991/991` `wrong-code`, `476/476` `boundary`, `1177/1177` `logic`",
          {"refusal-return": 1553, "wrong-code": 991, "boundary": 476, "logic": 1177}, ms["verifier"], maxline=E)
    claim("ref sites 527/186/339/251", CH, "(`527/527` `refusal-return`, `186/186` `wrong-code`, `339/339` `boundary`, `251/251` `logic`",
          {"refusal-return": 527, "wrong-code": 186, "boundary": 339, "logic": 251}, ms["ref"], maxline=E)
    claim("adapter sites 39/64/77", CH, "(`39/39` `refusal-return`, `64/64` `boundary`, `77/77` `logic`", {"refusal-return": 39, "boundary": 64, "logic": 77}, ms["adapter"], maxline=E)
    claim("4,197 / 1,303 / 180 / 5,680 sums", CH, "**`5,680/5,680`", (4197, 1303, 180, 5680),
          (sum(ms["verifier"].values()), sum(ms["ref"].values()), sum(ms["adapter"].values()), sum(sum(v.values()) for v in ms.values())), maxline=E)
    vo = fl["mutation_min_kill_pct"]["vectors_only"]
    claim("verifier vectors-only floor 83.8", CH, "calibrated floor `>= 83.8%` enforced in CI", 83.8, vo["verifier"]["all"], maxline=E)
    claim("ref vectors-only floor 26.9", CH, "calibrated floor `>= 26.9%` enforced in CI", 26.9, vo["ref"]["all"], maxline=E)
    W = "CHANGELOG.md:7"
    for lab, num, den, pct in [("vo verifier all", 3542, 4197, 84.4), ("vo verifier boundary", 423, 476, 88.9), ("vo verifier logic", 1004, 1177, 85.3),
                               ("vo verifier wrong-code", 877, 991, 88.5), ("vo verifier refusal-return", 1238, 1553, 79.7), ("touched lines", 258, 307, 84.0),
                               ("vo ref all", 356, 1303, 27.3), ("vo ref boundary", 103, 339, 30.4), ("vo ref logic", 83, 251, 33.1),
                               ("vo ref refusal-return", 129, 527, 24.5), ("vo ref wrong-code", 41, 186, 22.0)]:
        arith(f"CHANGELOG {lab}", W, pct, num, den)
    ROWS.append(("ARITH" if 423 + 1004 + 877 + 1238 == 3542 and 103 + 83 + 129 + 41 == 356 else "MISMATCH", "per-mode sums 3542 / 356", W, (3542, 356), (423 + 1004 + 877 + 1238, 103 + 83 + 129 + 41)))
    for tgt, modes in (("verifier", {"boundary": 423 / 476, "logic": 1004 / 1177, "wrong-code": 877 / 991, "refusal-return": 1238 / 1553, "all": 3542 / 4197}),
                       ("ref", {"boundary": 103 / 339, "logic": 83 / 251, "wrong-code": 41 / 186, "refusal-return": 129 / 527, "all": 356 / 1303})):
        for m, v in modes.items():
            ROWS.append(("ARITH" if 100 * v >= vo[tgt][m] else "MISMATCH", f"claimed vo {tgt}/{m} {100*v:.2f}% >= floor {vo[tgt][m]}", "conformance/floor.json", vo[tgt][m], round(100 * v, 2)))
    # monotonic floors (D25-FIX-18 'Calibrated conformance/floor.json monotonically')
    def flat(d, p=""):
        o = {}
        for k, v in d.items():
            if isinstance(v, dict): o.update(flat(v, p + k + "."))
            elif isinstance(v, (int, float)) and not isinstance(v, bool): o[p + k] = v
        return o
    f25, f24 = flat(fl), flat(fl24)
    lowered = {k: (f24[k], f25[k]) for k in f24 if k in f25 and f25[k] < f24[k]}
    claim("floor.json monotonic vs draft.24 (no numeric floor lowered)", CH, "Calibrated `conformance/floor.json` monotonically", {}, lowered, maxline=E)
    ROWS.append(("INFO", "floor.json keys added/removed vs draft.24", "conformance/floor.json", sorted(set(f25) - set(f24)), sorted(set(f24) - set(f25))))
    # ---- live traces evidence
    tr = jl("conformance/traces-regtest/observed-traces.json")
    verdicts = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict) and isinstance(v.get("verdicts"), dict))
    offline = sum(len(v.get("offline_supplementary_checks", {})) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict))
    claim("111 live verdicts", CH, "**`111` live cold-observed verdicts**", 111, verdicts, maxline=E)
    claim("4 offline checks", CH, "**`4` offline supplementary checks**", 4, offline, maxline=E)
    claim("9 traces", CH, "**9-trace** cold-observer regtest proof", 9, sum(1 for k in tr if k.startswith("trace_")), maxline=E)
    claim("19 live action bytes", CH, "dynamically decoded across `78` Node B raw txs", 19, len(tr["live_opreturn_actions_covered"]), maxline=E)
    claim("78 raw txs", CH, "dynamically decoded across `78` Node B raw txs", 78, sum(tr["live_opreturn_action_counts"].values()), maxline=E)
    claim("final_tip_height 1375", CH, "`final_tip_height: 1375`", 1375, tr["final_tip_height"], maxline=E)
    claim("elapsed 1413.89 s", CH, "`1413.89 s`", 1413.89, tr["elapsed_seconds"], maxline=E)
    claim("README elapsed 1413.89 s", RM, "`1413.89 s`", 1413.89, tr["elapsed_seconds"])
    claim("21 artifact_sha256 + 21 artifact_content_sha256", CH, "dual `21/21` `artifact_sha256`", (21, 21), (len(tr["artifact_sha256"]), len(tr["artifact_content_sha256"])), maxline=E)
    claim("observed-traces spec_version draft.25", CH, "`1413.89 s`", "1.0.0-draft.25", tr.get("spec_version"), maxline=E)
    claim("op_nop_raw_tx_hex persisted", CH, "persisted `op_nop_raw_tx_hex` verified in `--self-check`", True, "op_nop_raw_tx_hex" in json.dumps(tr), maxline=E)
    p2a_dust = json.dumps(tr)
    sums = {l.split()[1]: l.split()[0] for l in rd("conformance/traces-regtest/SHA256SUMS").strip().split("\n")}
    for f, h in sums.items():
        claim(f"SHA256SUMS {f}", "conformance/traces-regtest/SHA256SUMS", f, h, hashlib.sha256(open(f"conformance/traces-regtest/{f}", "rb").read()).hexdigest())
    claim("p2a-regtest tree id", CH, "untouched at tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`", "2e513a722d7f0cd900a13aece0f31289349f2a5b", git("rev-parse", "HEAD:conformance/p2a-regtest"), maxline=E)
    claim("p2a-regtest unchanged since draft.24", CH, "untouched at tree", git("rev-parse", "58ab5b5:conformance/p2a-regtest"), git("rev-parse", "HEAD:conformance/p2a-regtest"), maxline=E)
    # ---- traceability: finding-ID tallies vs '12 BLOCKER, 20 HIGH, 19 MEDIUM, 16 LOW'
    ent = "\n".join(rd(CH).split("\n")[4:E])
    bul = "\n".join(l for l in rd(CH).split("\n")[8:E])
    ids = {"B": sorted(set(re.findall(r"`B(\d{2})`", bul))), "H": sorted(set(re.findall(r"`H(\d{2})`", bul))),
           "M": sorted(set(re.findall(r"`M(\d{2})[a-d]?(?:/[a-d])*`", bul))), "L": sorted(set(re.findall(r"`L(\d{2})`", bul)))}
    ROWS.append(("INFO", "R24 finding IDs cited in D25-FIX bullets (B/H/M/L two-digit)", "CHANGELOG.md:9-27", "12/20/19/16", {k: (len(v), v) for k, v in ids.items()}))
    claim("all B01..B12 cited", CH, "12 BLOCKER, 20 HIGH, 19 MEDIUM, 16 LOW", [f"{i:02d}" for i in range(1, 13)], ids["B"], maxline=E)
    claim("all H01..H20 cited", CH, "12 BLOCKER, 20 HIGH, 19 MEDIUM, 16 LOW", [f"{i:02d}" for i in range(1, 21)], ids["H"], maxline=E)
    ROWS.append(("N/A", "'19 MEDIUM' / '16 LOW' tallies: the consolidated R24 ID list is not in the repo; distinct cited M-IDs / L-IDs (max L-number)", "CHANGELOG.md:7",
                 (19, 16), (len(ids["M"]), len(ids["L"]), "max L" + max(ids["L"]))))
    fixes = sorted(set(re.findall(r"\*\*`(D25-FIX-\d{2})`", ent)))
    claim("D25-FIX-01..18 bullets 1-to-1", CH, "**1-to-1 `D25-FIX-01`–`D25-FIX-18` traceability**", [f"D25-FIX-{i:02d}" for i in range(1, 19)], fixes, maxline=E)
    # ---- informative labels
    labels = {}
    for p in ["guides/GUIDE-01-custody-and-signers.md", RM, DR] + sorted(glob.glob("profiles/drafts/PROFILE-*.md")) + ["profiles/drafts/registry/payment-schemes.json"]:
        labels[p] = sorted(set(re.findall(r"1\.0\.0-draft\.\d+", rd(p)[:600])))
    stale = {p: v for p, v in labels.items() if v and v != ["1.0.0-draft.25"]}
    claim("informative version labels bumped to draft.25 (GUIDE-01, READMEs, 12 drafts, draft registry)", CH, "bumped `1.0.0-draft.24 -> 1.0.0-draft.25`", {}, stale, maxline=E)
    claim("decisions/README 'N draft iterations' == 25", DR, "**25 draft iterations**", 25, int(re.search(r"draft\.(\d+)", rd(DR)[:300]).group(1)))
    # ---- print
    bad = [r for r in ROWS if r[0] == "MISMATCH"]
    print("== Slice G repo_counts_d25: published claims vs repository (v1.0.0-draft.25) ==")
    def canon(x):
        if isinstance(x, (set, frozenset)): return sorted(x)
        if isinstance(x, dict): return {k: canon(v) for k, v in sorted(x.items())}
        if isinstance(x, (list, tuple)): return type(x)(canon(v) for v in x)
        return x
    for st, desc, where, cl, ob in ROWS:
        s_cl = repr(canon(cl)); s_ob = repr(canon(ob))
        print(f"{st:9} {desc}  @ {where}  claimed={s_cl[:300]}  observed={s_ob[:400]}")
    n = sum(1 for r in ROWS if r[0] in ("OK", "MISMATCH", "ARITH"))
    print(f"SUMMARY: {n - len(bad)}/{n} hold; NEEDLE? rows (audit-side): {sum(1 for r in ROWS if r[0] == 'NEEDLE?')}")
    if bad:
        print(f"RESULT: CONFIRMED {len(bad)} of {n} published claims mismatch: " + "; ".join(f"{d} @ {w}" for _, d, w, *_ in bad)); return 0
    print(f"RESULT: NOT-CONFIRMED all {n} mechanically checkable published claims hold"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}"); sys.exit(2)
