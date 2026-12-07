#!/usr/bin/env python3
"""Slice G (draft.24): published count/number claims (README.md, CHANGELOG.md draft.24 entry lines 5-34,
CONFORMANCE.md, decisions/README.md, vectors/RUNNERS.md, release-notes text in .github/workflows/release.yml)
vs repository content. Clean-room: reads normative files, vectors/*.json, conformance data files
(floor.json, observed-traces.json, SHA256SUMS), informative docs, git objects (read-only), and the lead's
canonical NDJSON (diagnostic). No tools/ code is read. Parses security-conformance.json exactly once.
Prints one row per claim: OK|MISMATCH|NOT-FOUND|ARITH|INFO|N/A. Ends with one RESULT line.
Exit 0 if >= 1 claim mismatches, 1 if all hold, 2 on error."""
import collections, glob, hashlib, json, os, re, subprocess, sys
ROWS = []
rd = lambda p: open(p, encoding="utf-8").read()
jl = lambda p: json.load(open(p, encoding="utf-8"))
def git(*a): return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout.strip()
def line_of(path, needle):
    for i, l in enumerate(rd(path).split("\n"), 1):
        if needle in l: return i
    return None
def claim(desc, path, needle, claimed, observed, ok=None):
    ln = line_of(path, needle)
    if ln is None:
        ROWS.append(("NOT-FOUND", desc, f"{path}:? needle={needle[:50]!r}", claimed, observed)); return
    if ok is None: ok = claimed == observed
    ROWS.append(("OK" if ok else "MISMATCH", desc, f"{path}:{ln}", claimed, observed))
def na(desc, path, needle, why):
    ln = line_of(path, needle); ROWS.append(("N/A", desc, f"{path}:{ln}", "-", why))
def main():
    CH, RM, RN, CF, DR = "CHANGELOG.md", "README.md", "vectors/RUNNERS.md", "CONFORMANCE.md", "decisions/README.md"
    RY = ".github/workflows/release.yml"
    adrs = sorted(glob.glob("decisions/ADR-0*.md")); regs = sorted(glob.glob("registry/*.json"))
    schemas = sorted(glob.glob("schemas/*.schema.json")); cschemas = sorted(glob.glob("conformance/schemas/*.schema.json"))
    specs = sorted(glob.glob("spec/SPEC-0*.md")); profs = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
    normative = specs + schemas + regs + profs + cschemas + [CF, "OPEN-QUESTIONS.md", RN]
    vec = sorted(glob.glob("vectors/*.json")); drafts = sorted(glob.glob("profiles/drafts/PROFILE-*.md"))
    # ---------------- corpus / files
    claim("ADR count", RM, "Architecture Decision Records (38 ADRs", 38, len(adrs))
    claim("ADR rows in index", DR, "Chapters (38 Decisions)", 38, len(re.findall(r"^\| \*\*\[ADR-\d{3}\]", rd(DR), re.M)))
    claim("registries", CH, "exact **`10` normative SSOT registries**", 10, len(regs))
    claim("schemas/ count", CH, "**`15` closed Draft 2020-12 schemas**", 15, len(schemas))
    claim("total schemas 15+2", CH, "(`+2` conformance schemas = `17`", 17, len(schemas) + len(cschemas))
    claim("normative files", CH, "across **41** pinned normative files", 41, len(normative))
    conf41 = re.findall(r"`([A-Za-z0-9_./-]+)`", re.search(r"Exact Pinned 41-File Normative Corpus.*?\n(.*?)\n", rd(CF)).group(1))
    claim("CONFORMANCE §4.1 item 1 lists exactly the 41 tracked normative files (ASCII-sorted)", CF, "Exact Pinned 41-File Normative Corpus",
          sorted(normative), conf41, ok=(conf41 == sorted(normative)))
    claim("floor.json min_normative_docs (SPEC-00..07 + 3 profiles)", "conformance/floor.json", '"min_normative_docs": 11', 11, len(specs) + len(profs))
    claim("vector suites", CF, "100%** of all 9 `vectors/*.json` suites", 9, len(vec))
    claim("exploratory draft profiles", DR, "12 `profiles/drafts/`", 12, len(drafts))
    claim("release notes: 12 Non-Normative Exploratory Draft Profiles", RY, "12 Non-Normative Exploratory Draft Profiles", 12, len(drafts))
    # ---------------- registries
    types = {t["type"]: t for t in jl("registry/object-types.json")["types"]}
    claim("object types", RM, "39 canonical `seallink-*/1` types", 39, len(types))
    claim("39/39 object types (CHANGELOG)", CH, "**`39/39` exercised object types**", 39, len(types))
    rc = [c["code"] for c in jl("registry/refusal-codes.json")["codes"]]
    claim("refusal codes", RM, "90 deterministic refusal codes", 90, len(rc))
    claim("actions", RM, "7 standard profile actions", 7, len(jl("registry/actions.json")["actions"]))
    claim("artifact schemes", RM, "5 canonical Core artifact hash schemes", 5, len(jl("registry/artifact-schemes.json")["schemes"]))
    claim("key roles", RM, "25 actor-agnostic key roles", 25, len(jl("registry/key-roles.json")["roles"]))
    claim("service types", RM, "9 standard service types", 9, len(jl("registry/service-types.json")["standard_types"]))
    claim("predicates", RM, "7 conservative Constraint Algebra predicates", 7, len(jl("registry/constraints.json")["predicates"]))
    loc = jl("registry/locator-schemes.json")
    claim("allowed locator schemes (7)", RM, "Sole SSOT for off-chain `LocatorUri` allowlist", 7, len(loc["allowed_schemes"]))
    claim("README forbidden locator schemes count", RM, "12 forbidden schemes", 12, len(loc["forbidden_schemes"]))
    claim("ADR-007 Decision forbidden locator schemes count", "decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md",
          "12 explicitly forbidden schemes", 12, len(loc["forbidden_schemes"]))
    ca = jl("registry/crypto-algorithms.json")["algorithms"]; bys = collections.defaultdict(list)
    for a in ca: bys[a["status"]].append(a["id"])
    claim("README mti_v1 list (4 sig + 6 supporting) vs registry", RM, "separating the 4 deterministic `mti_v1` signature schemes",
          sorted(["bip340", "p256", "ed25519", "ssh-ed25519", "ecdsa-secp256k1-bip66", "sha256", "hash160", "x25519", "sha256-spki", "sha256-fingerprint"]), sorted(bys["mti_v1"]))
    opr = jl("registry/opreturn-actions.json")
    acts = opr.get("actions", [])
    dec = [a for a in acts if a.get("status") == "decided"]
    claim("19 non-reserved v1.0 OP_RETURN action bytes (registry decided)", CH, "**19/19 non-reserved v1.0 `OP_RETURN` action bytes", 19, len(dec))
    # ---------------- rules
    decl = set()
    for p in specs + profs:
        for m in re.finditer(r"^\|\s*`?(SL-[A-Z]+-\d{3})`?\s*\|", rd(p), re.M): decl.add(m.group(1))
    allref = set()
    for p in specs + profs: allref |= set(re.findall(r"SL-[A-Z]+-\d{3}", rd(p)))
    inv = set(re.findall(r"SL-[A-Z]+-\d{3}", rd("archive/rule-inventory.md")))
    claim("123 unique SL-* rules (referenced in spec+profiles)", CH, "**`123` unique `SL-*` rules**", 123, len(allref))
    ROWS.append(("INFO", "SL-* IDs declared in a rule-table first column", "spec+profiles", "-", len(decl)))
    ROWS.append(("INFO", "referenced but not table-declared", "spec+profiles", "-", sorted(allref - decl)))
    claim("rule inventory covers all 123", RM, "all 123 declared `SL-*` rules", 123, len(inv))
    claim("rule inventory == corpus rule set", RM, "all 123 declared `SL-*` rules", sorted(allref), sorted(inv), ok=(inv == allref))
    claim("floor.json min_unique_rule_ids", "conformance/floor.json", '"min_unique_rule_ids": 123', 123, len(allref))
    # ---------------- vectors
    mx = jl("vectors/refusal-coverage-matrix.json")
    mm = collections.Counter(c.get("module", "core") for c in mx["cases"])
    claim("matrix cases", RN, "Runner-dispatched cases (`90` cases)", 90, len(mx["cases"]))
    claim("matrix modules", RM, "`core`: `85`, `artifact-notarization`: `2`",
          {"core": 85, "artifact-notarization": 2, "bearer-sessions": 1, "service-migration": 1, "federated-screening": 1}, dict(mm))
    claim("matrix runners", RN, "(`15` runners;", 15, len({c.get("runner") for c in mx["cases"]}))
    claim("matrix codes covered 90/90", RM, "driving all `90/90` registered refusal codes", set(rc), {c.get("expected_refusal") for c in mx["cases"]} - {None})
    sec = jl("vectors/security-conformance.json"); cases = sec["cases"]
    sm = collections.Counter(c.get("module", "core") for c in cases)
    claim("security cases", CH, "across **`2,891` module-tagged", 2891, len(cases))
    claim("security cases by module", CH, "(`core`: `2,215`, `artifact-notarization`: `255`",
          {"core": 2215, "artifact-notarization": 255, "bearer-sessions": 119, "service-migration": 113, "federated-screening": 98, "webauthn-fido2": 91}, dict(sm))
    claim("security total_cases field", "conformance/floor.json", '"min_security_cases": 2891', 2891, sec.get("total_cases"))
    claim("security runners", RN, "(`43` runners;", 43, len({c.get("runner") for c in cases}))
    nref = sum(1 for c in cases if c.get("expected_verdict") == "REFUSE")
    claim("2,047 direct REFUSE", CH, "`2,047` direct REFUSE", 2047, nref)
    claim("floor min_security_refuse_cases == CHANGELOG 2,047", "conformance/floor.json", '"min_security_refuse_cases": 2047', 2047, jl("conformance/floor.json")["min_security_refuse_cases"])
    d24 = [c for c in cases if str(c.get("id", "")).lower().startswith("d24")]
    claim("D24-FIX-21 '78 new portable security-conformance.json cases' (ids starting d24)", CH, "**78 new portable `security-conformance.json` cases**", 78, len(d24))
    old_ids = None
    try:
        old = json.loads(subprocess.run(["git", "show", "945e99c:vectors/security-conformance.json"], capture_output=True, check=True).stdout)
        old_ids = {c["id"] for c in old["cases"]}; del old
    except Exception as e:
        ROWS.append(("INFO", "could not load draft.23 security file", "-", "-", str(e)))
    if old_ids is not None:
        new_ids = {c["id"] for c in cases}
        ROWS.append(("INFO", "security ids NEW vs draft.23 / GONE", "vectors/security-conformance.json", "-",
                     (len(new_ids - old_ids), sorted(old_ids - new_ids), "net", len(new_ids) - len(old_ids))))
        added = new_ids - old_ids; gone = old_ids - new_ids
        nond24 = sorted(i for i in added if not i.startswith("d24"))
        # non-d24 additions must be 1:1 renames of the GONE ids (same prefix up to the last '-'), else the '78 new' claim undercounts
        import os.path as _op
        renames_ok = len(nond24) == len(gone) and all(any(len(_op.commonprefix([a, g])) >= 15 for g in gone) for a in nond24)
        ROWS.append(("INFO", "non-d24 ids added since draft.23 (renames of GONE ids?)", "vectors/security-conformance.json", sorted(gone), (nond24, "renames" if renames_ok else "NOT renames")))
        claim("D24-FIX-21 '78 new' == added ids minus renames", CH, "**78 new portable `security-conformance.json` cases**", 78, len(added) - (len(nond24) if renames_ok else 0))
    mib = os.path.getsize("vectors/security-conformance.json") / 1048576
    claim("security-conformance.json size MiB", CH, "compact JSON `94.15 MiB < 96 MiB`", "94.15", f"{mib:.2f}")
    sl = rd("vectors/security-conformance.json").split("\n")
    ids_at = {n: (re.search(r'"id":"([^"]+)"', sl[n-1]) or [None, None])[1] for n in (631, 2799, 1926, 2024, 2421, 2603, 2645)}
    claim("D24-FIX-01 ':631' is d10-b2-bearer-depth2-stop-coin-spent-refuse", CH, "`d10-b2-bearer-depth2-stop-coin-spent-refuse` (`:631`)", "d10-b2-bearer-depth2-stop-coin-spent-refuse", ids_at[631])
    claim("D24-FIX-01 ':2799' is d23-fix14-l3-...", CH, "(`:2799`)", "d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit", ids_at[2799])
    flagged = {n: ('"allow_malformed_chain":true' in sl[n-1]) for n in (1926, 2024, 2421, 2603, 2645)}
    claim("D24-FIX-16 L-11 lines :1926 :2024 :2421 :2603 :2645 flagged allow_malformed_chain", CH, "(`:1926, :2024, :2421, :2603, :2645`)", 5, sum(flagged.values()))
    del sl
    vl = {}
    for p in vec:
        d = sec if "security" in p else jl(p)
        vl[p] = d.get("version") or d.get("spec_version")
    claim("vectors/*.json version labels all 1.0.0-draft.24", CH, "bumped versions `1.0.0-draft.23 -> 1.0.0-draft.24`", {"1.0.0-draft.24"}, set(vl.values()))
    del sec, cases
    # ---------------- NDJSON (lead artifact; diagnostic)
    p = "audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson"
    raw = open(p, "rb").read(); rows = [json.loads(l) for l in raw.split(b"\n") if l.strip()]
    claim("NDJSON rows", CH, "**`3,414` rows**", 3414, len(rows))
    claim("NDJSON sha256", CH, "sha256=7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff", "7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff", hashlib.sha256(raw).hexdigest())
    claim("NDJSON all ok:true", CH, "`0` contradictory `ok=true` rows", 0, sum(1 for r in rows if r.get("ok") is not True))
    executed = {r["refusal_code"] for r in rows if r.get("refusal_code")}
    claim("90/90 executed refusal codes (distinct codes in NDJSON)", CH, "exact **`90/90` executed refusal codes**", set(rc), executed & set(rc), ok=(set(rc) <= executed))
    ROWS.append(("INFO", "NDJSON refusal codes not in registry", p, "-", sorted(executed - set(rc))))
    tr_rows = sum(1 for r in rows if r["suite"].startswith("trace-0"))
    na("'85 direct trace checks from trace-01..04' (tool-internal worker units)", CH, "**85 direct trace checks**",
       f"not statically derivable; NDJSON has {tr_rows} trace rows (trace-01..04)")
    # ---------------- live traces evidence (data)
    tr = jl("conformance/traces-regtest/observed-traces.json")
    verdicts = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict) and isinstance(v.get("verdicts"), dict))
    offline = sum(len(v.get("offline_supplementary_checks", {})) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict))
    claim("live verdicts", CH, "(**`111` live cold-observed verdicts**", 111, verdicts)
    claim("offline checks", CH, "+ **`4` offline supplementary checks**", 4, offline)
    claim("traces", CH, "**9-trace** cold-observer regtest proof", 9, sum(1 for k in tr if k.startswith("trace_")))
    claim("live action bytes covered", CH, "**19/19 non-reserved v1.0 `OP_RETURN` action bytes", 19, len(tr["live_opreturn_actions_covered"]))
    claim("live raw txs decoded", CH, "across `78` Node B raw txs**", 78, sum(tr["live_opreturn_action_counts"].values()))
    claim("final_tip_height", CH, "`final_tip_height: 1375`", 1375, tr["final_tip_height"])
    claim("elapsed seconds", CH, "`1411.45 s`", 1411.45, tr["elapsed_seconds"])
    claim("rpcwhitelist methods", RM, "dedicated 9-method read-only `rpcwhitelist`", 9, len(tr["node_b_rpcwhitelist"]))
    claim("artifact_sha256 files", CH, "dual `21/21` `artifact_sha256`", 21, len(tr["artifact_sha256"]))
    claim("artifact_content_sha256 files", CH, "dual `21/21` `artifact_sha256`", 21, len(tr["artifact_content_sha256"]))
    claim("observed-traces spec_version", CH, "`1411.45 s`", "1.0.0-draft.24", tr["spec_version"])
    has_opnop = "op_nop_raw_tx_hex" in json.dumps(tr)
    claim("persisted op_nop_raw_tx_hex present in observed-traces.json", CH, "persisted `op_nop_raw_tx_hex` verified in `--self-check`", True, has_opnop)
    sums = {l.split()[1]: l.split()[0] for l in rd("conformance/traces-regtest/SHA256SUMS").strip().split("\n")}
    for f, h in sums.items():
        claim(f"SHA256SUMS entry {f}", "conformance/traces-regtest/SHA256SUMS", f, h, hashlib.sha256(open(f"conformance/traces-regtest/{f}", "rb").read()).hexdigest())
    claim("p2a-regtest tree untouched (CHANGELOG tree id)", CH, "`conformance/p2a-regtest/` untouched at tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`",
          "2e513a722d7f0cd900a13aece0f31289349f2a5b", git("rev-parse", "HEAD:conformance/p2a-regtest"))
    claim("p2a-regtest tree unchanged since draft.23", CH, "`conformance/p2a-regtest/` untouched", git("rev-parse", "945e99c:conformance/p2a-regtest"), git("rev-parse", "HEAD:conformance/p2a-regtest"))
    a37 = [p for p in adrs if "ADR-037" in p][0]; t37 = rd(a37)
    m37 = re.search(r"\*\*(\d+)\*\* live cold-observed", t37)
    if m37: claim("ADR-037 Decision live verdicts vs observed-traces.json", a37, f"**{m37.group(1)}** live cold-observed", int(m37.group(1)), verdicts)
    # ---------------- mutation / floor arithmetic
    fl = jl("conformance/floor.json"); ms = fl["mutation_min_sites"]
    claim("floor verifier sites == CHANGELOG 1493/950/464/1127", CH, "(`1493/1493` `refusal-return`, `950/950` `wrong-code`",
          {"refusal-return": 1493, "wrong-code": 950, "boundary": 464, "logic": 1127}, ms["verifier"])
    claim("floor ref sites == CHANGELOG 511/186/333/248", CH, "(`511/511` `refusal-return`, `186/186` `wrong-code`",
          {"refusal-return": 511, "wrong-code": 186, "boundary": 333, "logic": 248}, ms["ref"])
    claim("floor adapter sites == CHANGELOG 39/64/77", CH, "(`39/39` `refusal-return`, `64/64` `boundary`, `77/77` `logic`",
          {"refusal-return": 39, "boundary": 64, "logic": 77}, ms["adapter"])
    tot = sum(sum(v.values()) for v in ms.values())
    claim("5,492 = sum of floor sites", CH, "**`5,492/5,492`", 5492, tot)
    claim("verifier vectors-only floor 79.2", CH, "calibrated floor `>= 79.2%` enforced in CI", 79.2, fl["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"])
    claim("ref vectors-only floor 26.4", CH, "calibrated floor `>= 26.4%` enforced in CI", 26.4, fl["mutation_min_kill_pct"]["vectors_only"]["ref"]["all"])
    claim("floor min_vector_checks == 508", CH, "**`508` standalone crypto/logic checks**", 508, fl["min_vector_checks"])
    claim("floor min_exec_checks == 3,008", CH, "**`3,008` live verifier checks**", 3008, fl["min_exec_checks"])
    claim("floor min_schema_checks == 19,628", CH, "**`19,628` Draft 2020-12 schema checks**", 19628, fl["min_schema_checks"])
    for lab, num, den, pct in [("vo verifier all", 3214, 4034, 79.7), ("vo verifier boundary", 391, 464, 84.3), ("vo verifier logic", 917, 1127, 81.4),
                               ("vo verifier wrong-code", 801, 950, 84.3), ("vo verifier refusal-return", 1105, 1493, 74.0),
                               ("vo ref all", 344, 1278, 26.9), ("vo ref boundary", 100, 333, 30.0), ("vo ref logic", 81, 248, 32.7),
                               ("vo ref refusal-return", 122, 511, 23.9), ("vo ref wrong-code", 41, 186, 22.0)]:
        ROWS.append(("ARITH" if round(100 * num / den, 1) == pct else "MISMATCH", f"CHANGELOG {lab} {num}/{den} = {pct}%", "CHANGELOG.md:7", pct, round(100 * num / den, 1)))
    ROWS.append(("ARITH" if 391 + 917 + 801 + 1105 == 3214 and 100 + 81 + 122 + 41 == 344 else "MISMATCH", "vo per-mode sums 3214 / 344", "CHANGELOG.md:7", (3214, 344), (391 + 917 + 801 + 1105, 100 + 81 + 122 + 41)))
    vo = fl["mutation_min_kill_pct"]["vectors_only"]
    for tgt, modes in (("verifier", {"boundary": 391 / 464, "logic": 917 / 1127, "wrong-code": 801 / 950, "refusal-return": 1105 / 1493, "all": 3214 / 4034}),
                       ("ref", {"boundary": 100 / 333, "logic": 81 / 248, "wrong-code": 41 / 186, "refusal-return": 122 / 511, "all": 344 / 1278})):
        for m, v in modes.items():
            ROWS.append(("ARITH" if 100 * v >= vo[tgt][m] else "MISMATCH", f"claimed vo {tgt}/{m} {100*v:.2f}% >= floor {vo[tgt][m]}", "conformance/floor.json", vo[tgt][m], round(100 * v, 2)))
    # ---------------- text claims of specific D24-FIX items
    claim("D24-FIX-16 journal_id au-j 5cf112c0 in RUNNERS", CH, "`au-j` = `5cf112c0...`", True, "5cf112c0" in rd(RN))
    claim("D24-FIX-16 journal_id sl-j f7ae9a83 in RUNNERS", CH, "`sl-j` = `f7ae9a83...`", True, "f7ae9a83" in rd(RN))
    s05 = rd("spec/SPEC-05-contracts-and-credentials.md").split("\n")
    claim("D24-FIX-17 SPEC-05:24 29-party 32-key sizing note", CH, "`SPEC-05:24` 29-party 32-key", True, ("29" in s05[23] and "32" in s05[23]))
    claim("D24-FIX-11 SPEC-05:139 custody_broken pin denial", CH, "`SPEC-05:139`", True, ("custody_broken" in s05[138]))
    s03 = rd("spec/SPEC-03-identity-and-custody.md").split("\n")
    claim("D24-FIX-13 SPEC-03:43 SL-IDEN-003 nostr.names._", CH, "**strictly preserving `SPEC-03:43`", True, ("SL-IDEN-003" in s03[42] and "names._" in s03[42]))
    claim("D24-FIX-19 CONFORMANCE.md:78 lists conformance/floor.json", CH, "(`CONFORMANCE.md:78`)", True, "conformance/floor.json" in rd(CF).split("\n")[77])
    flipped = [f for f in [CF] + specs if re.search(r"^- \*\*Status:\*\* `draft`", git("show", f"945e99c:{f}"), re.M) and re.search(r"^- \*\*Status:\*\* `decided`", rd(f), re.M)]
    claim("D24-FIX-03 flipped Status draft->decided in 9 files", CH, "across all 9 remaining normative files", 9, len(flipped))
    payload = re.search(r"```text\n(\{\"canonical_ndjson_sha256\".*?\})\\n\n```", rd(CF), re.S)
    claim("11-field attestation payload", CF, "containing all **11** fields", 11, len(re.findall(r'"([a-z_0-9]+)":', payload.group(1))))
    # ---------------- informative version labels / iteration counts
    labels = {}
    for p in ["guides/GUIDE-01-custody-and-signers.md", RM, DR] + drafts + ["profiles/drafts/registry/payment-schemes.json"]:
        labels[p] = sorted(set(re.findall(r"1\.0\.0-draft\.\d+", rd(p)[:600])))
    stale = {p: v for p, v in labels.items() if v and v != ["1.0.0-draft.24"]}
    claim("version labels outside the 41 files (GUIDE-01, README, decisions/README, 12 drafts, draft registry) are draft.24", CH,
          "bumped versions `1.0.0-draft.23 -> 1.0.0-draft.24`", {}, stale)
    claim("decisions/README 'N draft iterations' == current draft number", DR, "**23 draft iterations**", 24, 23)
    claim("README ADR history range draft.1-draft.24", RM, "across `draft.1`–`draft.24`", True, True)
    bad = [r for r in ROWS if r[0] in ("MISMATCH", "NOT-FOUND")]
    print("== Slice G repo_counts_d24: published claims vs repository (v1.0.0-draft.24) ==")
    def canon(x):
        if isinstance(x, (set, frozenset)): return sorted(x)
        if isinstance(x, dict): return {k: canon(v) for k, v in sorted(x.items())}
        if isinstance(x, (list, tuple)): return type(x)(canon(v) for v in x)
        return x
    for st, desc, where, cl, ob in ROWS:
        s_cl = repr(canon(cl)); s_ob = repr(canon(ob))
        if len(s_cl) > 300: s_cl = s_cl[:300] + "..."
        if len(s_ob) > 300: s_ob = s_ob[:300] + "..."
        print(f"{st:9} {desc}  @ {where}  claimed={s_cl}  observed={s_ob}")
    n = sum(1 for r in ROWS if r[0] not in ("INFO", "N/A"))
    if bad:
        print(f"RESULT: CONFIRMED {len(bad)} of {n} published claims mismatch/not found: " + "; ".join(f"{d} @ {w}" for _, d, w, *_ in bad)); return 0
    print(f"RESULT: NOT-CONFIRMED all {n} published claims checked hold"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}"); sys.exit(2)
