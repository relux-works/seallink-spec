#!/usr/bin/env python3
"""Slice G (draft.23): mechanical check of published count/number claims (README.md, CHANGELOG.md draft.23 entry
lines 5-33, CONFORMANCE.md, decisions/README.md, guides/GUIDE-01, vectors/RUNNERS.md) against repository content.
Clean-room: reads only normative files, vectors/*.json, conformance data (floor.json, observed-traces.json) and the
lead's canonical NDJSON (diagnostic). No tools/ code is read. Parses security-conformance.json exactly once.
Prints one row per claim: OK|MISMATCH|ARITH  <claim> @ <file:line> claimed=.. observed=..
Ends with one RESULT line. Exit 0 if at least one claim mismatches, 1 if all hold, 2 on error.
"""
import collections, glob, gzip, hashlib, json, os, re, sys

ROWS = []
rd = lambda p: open(p, encoding="utf-8").read()
jl = lambda p: json.load(open(p, encoding="utf-8"))


def line_of(path, needle):
    for i, l in enumerate(rd(path).split("\n"), 1):
        if needle in l:
            return i
    return None


def claim(desc, path, needle, claimed, observed, ok=None):
    ln = line_of(path, needle)
    if ln is None:
        ROWS.append(("NOT-FOUND", desc, f"{path}:?", claimed, observed))
        return
    if ok is None:
        ok = claimed == observed
    ROWS.append(("OK" if ok else "MISMATCH", desc, f"{path}:{ln}", claimed, observed))


def main():
    adrs = sorted(glob.glob("decisions/ADR-0*.md"))
    regs = sorted(glob.glob("registry/*.json"))
    schemas = sorted(glob.glob("schemas/*.schema.json"))
    cschemas = sorted(glob.glob("conformance/schemas/*.schema.json"))
    specs = sorted(glob.glob("spec/SPEC-0*.md"))
    profs = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
    normative = specs + schemas + regs + profs + cschemas + ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
    vec = sorted(glob.glob("vectors/*.json"))
    drafts = sorted(glob.glob("profiles/drafts/PROFILE-*.md"))
    CH = "CHANGELOG.md"
    # ---- files
    claim("ADR count", "README.md", "Architecture Decision Records (38 ADRs", 38, len(adrs))
    claim("ADR rows in index", "decisions/README.md", "Chapters (38 Decisions)", 38,
          len(re.findall(r"^\| \*\*\[ADR-\d{3}\]", rd("decisions/README.md"), re.M)))
    claim("registries", "README.md", "exact 10 normative SSOT registries", 10, len(regs))
    claim("schemas/ count", "README.md", "17 closed Draft 2020-12 schemas [`15` in `schemas/`", 15, len(schemas))
    claim("total schemas", CH, "`15` closed Draft 2020-12 schemas", 17, len(schemas) + len(cschemas))
    claim("normative files", CH, "across **41** pinned normative files", 41, len(normative))
    core_wire = ["common", "name-value", "manifest", "card", "origin", "guardian", "contract", "credential", "grant",
                 "invocation", "log", "profile-mail", "profile-agent", "profile-artifact"]
    claim("14 core wire schemas named", "README.md", "14 closed core wire schemas", sorted(core_wire),
          sorted(os.path.basename(s)[:-12] for s in schemas if "runner-contract" not in s))
    claim("Markdown normative files carrying Version header (CONFORMANCE §4.1: 13 + RUNNERS)", "CONFORMANCE.md",
          "*13 Markdown files", 14, sum(1 for p in normative if p.endswith(".md") and re.search(r"^- \*\*Version:\*\* `", rd(p), re.M)))
    claim("vector suites", "CONFORMANCE.md", "100%** of all 9 `vectors/*.json` suites", 9, len(vec))
    claim("exploratory draft profiles", "decisions/README.md", "12 `profiles/drafts/`", 12, len(drafts))
    # ---- registries
    types = {t["type"]: t for t in jl("registry/object-types.json")["types"]}
    claim("object types", "README.md", "39 canonical `seallink-*/1` types", 39, len(types))
    lim = {"seallink-tier2-name-history/1": 4194304, "seallink-log-fraud/1": 1048576, "seallink-ticket/1": 1048576,
           "seallink-end/1": 16384, "seallink-log-revocation/1": 16384, "seallink-log-reinstatement/1": 16384,
           "seallink-auth-challenge/1": 16384, "seallink-auth-upgrade/1": 16384, "seallink-member-entry/1": 8192}
    claim("object-type byte limits", "README.md", "byte limits (`seallink-tier2-name-history/1` `4194304` B", lim,
          {k: types.get(k, {}).get("max_bytes") for k in lim})
    rc = [c["code"] for c in jl("registry/refusal-codes.json")["codes"]]
    claim("refusal codes", "README.md", "90 deterministic refusal codes", 90, len(rc))
    claim("refusal codes (CHANGELOG)", CH, "exact **`90/90` executed refusal codes**", 90, len(rc))
    acts = jl("registry/actions.json")["actions"]
    claim("profile actions", "README.md", "7 standard profile actions", 7, len(acts))
    claim("artifact schemes", "README.md", "5 canonical Core artifact hash schemes", 5, len(jl("registry/artifact-schemes.json")["schemes"]))
    claim("artifact target_id_inputs", "README.md", 'target_id_inputs = ["digest", "scheme"]', ["digest", "scheme"],
          jl("registry/artifact-schemes.json")["target_id_inputs"])
    claim("key roles", "README.md", "25 actor-agnostic key roles", 25, len(jl("registry/key-roles.json")["roles"]))
    claim("service types", "README.md", "9 standard service types", 9, len(jl("registry/service-types.json")["standard_types"]))
    claim("constraint predicates", "README.md", "7 conservative Constraint Algebra predicates", 7, len(jl("registry/constraints.json")["predicates"]))
    loc = jl("registry/locator-schemes.json")
    claim("allowed locator schemes", "README.md", "Sole SSOT for off-chain `LocatorUri` allowlist",
          sorted(["https", "blossom", "ipfs", "magnet", "nostr", "sftp", "seallink"]), sorted(s["scheme"] for s in loc["allowed_schemes"]))
    claim("forbidden locator schemes", "README.md", "12 forbidden schemes", 12, len(loc["forbidden_schemes"]))
    ca = jl("registry/crypto-algorithms.json")["algorithms"]
    bys = collections.defaultdict(list)
    for a in ca:
        bys[a["status"]].append(a["id"])
    claim("reserved_optional_module slots", "README.md", "equal-footing `reserved_optional_module` slots",
          sorted(["ml-dsa-65", "bip340+ml-dsa-65", "gost-r-34.10-2012-256", "sm2", "brainpoolp256r1"]), sorted(bys["reserved_optional_module"]))
    claim("README mti_v1 list (4 sig + 5 supporting) vs registry mti_v1 ids", "README.md", "separating the 4 deterministic `mti_v1` signature schemes",
          sorted(["bip340", "p256", "ed25519", "ssh-ed25519", "ecdsa-secp256k1-bip66", "sha256", "x25519", "sha256-spki", "sha256-fingerprint"]),
          sorted(bys.get("mti_v1", [])))
    claim("SPEC-00 §5.1(6) mti_v1 list (10) vs registry", "spec/SPEC-00-architecture.md", "Mandatory-To-Implement (`mti_v1`)",
          sorted(["bip340", "p256", "ed25519", "ssh-ed25519", "ecdsa-secp256k1-bip66", "sha256", "hash160", "x25519", "sha256-spki", "sha256-fingerprint"]),
          sorted(bys.get("mti_v1", [])))
    claim("webauthn-fido2 module algorithms", "README.md", "5th optional module `webauthn-fido2` (`fido2-es256`, `fido2-eddsa`)",
          ["fido2-eddsa", "fido2-es256"], sorted(a["id"] for a in ca if a.get("module") == "webauthn-fido2" or a["status"] == "optional_module"))
    opr = jl("registry/opreturn-actions.json")
    sb = {a["code"].lower(): a.get("script_bytes") for a in opr.get("actions", [])}
    if sb:
        claim("0x0c frame bytes", "README.md", "78-byte self-describing `0x0c`", 78, sb.get("0x0c"))
        claim("0x13 frame bytes", "README.md", "82-byte self-describing `0x13`", 82, sb.get("0x13"))
    # ---- rules
    rules = set()
    for p in specs + profs:
        rules |= set(re.findall(r"SL-[A-Z]+-\d{3}", rd(p)))
    claim("SL-* rules", CH, "**`123` unique `SL-*` rules**", 123, len(rules))
    claim("rule inventory", "README.md", "all 123 declared `SL-*` rules", 123, len(set(re.findall(r"SL-[A-Z]+-\d{3}", rd("archive/rule-inventory.md")))))
    # ---- vectors
    mx = jl("vectors/refusal-coverage-matrix.json")
    mm = collections.Counter(c.get("module", "core") for c in mx["cases"])
    claim("matrix cases", "vectors/RUNNERS.md", "Runner-dispatched cases (`90` cases)", 90, len(mx["cases"]))
    claim("matrix modules", "README.md", "`core`: `85`, `artifact-notarization`: `2`",
          {"core": 85, "artifact-notarization": 2, "bearer-sessions": 1, "service-migration": 1, "federated-screening": 1}, dict(mm))
    claim("matrix runners", "vectors/RUNNERS.md", "(`15` runners;", 15, len({c.get("runner") for c in mx["cases"]}))
    claim("matrix codes covered", "README.md", "driving all `90/90` registered refusal codes", 90,
          len({c.get("expected_refusal") for c in mx["cases"]} - {None}))
    sec = jl("vectors/security-conformance.json")
    cases = sec["cases"]
    sm = collections.Counter(c.get("module", "core") for c in cases)
    claim("security cases", CH, "across **`2,813` module-tagged", 2813, len(cases))
    claim("security cases by module", CH, "(`core`: `2,158`, `artifact-notarization`: `246`",
          {"core": 2158, "artifact-notarization": 246, "bearer-sessions": 113, "service-migration": 109, "federated-screening": 96, "webauthn-fido2": 91}, dict(sm))
    claim("security total_cases field", "conformance/floor.json", '"min_security_cases": 2813', 2813, sec.get("total_cases"))
    claim("security runners", "vectors/RUNNERS.md", "(`43` runners;", 43, len({c.get("runner") for c in cases}))
    nref = sum(1 for c in cases if c.get("expected_verdict") == "REFUSE")
    claim("security REFUSE cases >= floor", "conformance/floor.json", '"min_security_refuse_cases": 2001', ">=2001", nref, ok=nref >= 2001)
    d23 = [c for c in cases if str(c.get("id", "")).lower().startswith("d23")]
    claim("D23-FIX-14 new portable vectors (ids starting d23)", CH, "**98 new portable vectors**", 98, len(d23))
    mib = os.path.getsize("vectors/security-conformance.json") / 1048576
    claim("security-conformance.json size MiB", CH, "compact JSON `90.43 MiB < 100 MiB`", "90.43", f"{mib:.2f}")
    one_line = sum(1 for _ in open("vectors/security-conformance.json", "rb"))
    ROWS.append(("INFO", "security-conformance.json physical lines (compact 1-line-per-case => ~cases+k)", "vectors/security-conformance.json", "-", one_line))
    # line-number artifacts in vectors (D23-FIX-13 claims 0 remaining)
    pat = re.compile(r"\bL\d{3,5}\b")
    hits = collections.Counter()
    pyref = collections.Counter()
    for p in vec:
        t = rd(p)
        hits[p] = len(pat.findall(t))
        pyref[p] = len(re.findall(r"\.py:\d+|\.py line \d+|line \d{3,5} of", t))
    claim("D23-FIX-13 Python L\\d{3,5} artifacts in vectors/*.json", CH, "line-number artifacts from `vectors/*.json` (`0` remaining)", 0, sum(hits.values()))
    claim("D23-FIX-13 '.py:NNN' style code refs in vectors/*.json", CH, "line-number artifacts from `vectors/*.json` (`0` remaining)", 0, sum(pyref.values()))
    # version labels in vectors
    vl = {}
    for p in vec:
        if "security" in p:
            vl[p] = sec.get("version") or sec.get("spec_version")
        else:
            d = jl(p)
            vl[p] = d.get("version") or d.get("spec_version")
    claim("vectors/*.json version labels all 1.0.0-draft.23", CH, "Bumped version `1.0.0-draft.22 -> 1.0.0-draft.23`", {"1.0.0-draft.23"}, set(vl.values()))
    # ---- NDJSON (lead artifact, diagnostic only)
    gz = "audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz"
    raw = gzip.open(gz, "rb").read()
    rows = [json.loads(l) for l in raw.split(b"\n") if l.strip()]
    claim("NDJSON rows", CH, "**`3,261` rows**", 3261, len(rows))
    claim("NDJSON sha256", CH, "sha256=214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2",
          "214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2", hashlib.sha256(raw).hexdigest())
    claim("NDJSON 0 contradictory ok=true rows (all ok)", CH, "`0` contradictory `ok=true` rows", 0, sum(1 for r in rows if r.get("ok") is not True))
    claim("NDJSON suites (README: all 9 deterministic suites)", "README.md", "across all 9 deterministic suites", 9, len({r["suite"] for r in rows}))
    vc = collections.Counter(r["verdict"] for r in rows)
    ROWS.append(("INFO", "NDJSON verdicts", gz, "-", dict(vc)))
    ROWS.append(("INFO", "NDJSON suites", gz, "-", dict(collections.Counter(r["suite"] for r in rows))))
    ndjson_sec = sum(1 for r in rows if r["suite"] == "security-conformance.json")
    claim("NDJSON security rows == security cases", CH, "across **`2,813` module-tagged", 2813, ndjson_sec)
    # §4.1 golden total_cases example vs NDJSON rows (informative)
    # ---- live traces evidence (data)
    tr = jl("conformance/traces-regtest/observed-traces.json")
    verdicts = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict) and isinstance(v.get("verdicts"), dict))
    offline = sum(len(v.get("offline_supplementary_checks", {})) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict))
    claim("live verdicts", CH, "(**`111` live cold-observed verdicts**", 111, verdicts)
    claim("offline checks", CH, "+ **`4` offline supplementary checks**", 4, offline)
    claim("traces", CH, "**9-trace** cold-observer regtest proof", 9, sum(1 for k in tr if k.startswith("trace_")))
    claim("live action bytes covered", CH, "**19/19 non-reserved v1.0 `OP_RETURN` action bytes dynamically decoded across `78` Node B raw txs**", 19, len(tr["live_opreturn_actions_covered"]))
    claim("live raw txs decoded", CH, "**19/19 non-reserved v1.0 `OP_RETURN` action bytes dynamically decoded across `78` Node B raw txs**", 78, sum(tr["live_opreturn_action_counts"].values()))
    claim("final_tip_height", CH, "`final_tip_height: 1375`", 1375, tr["final_tip_height"])
    claim("elapsed seconds", CH, "`1436.12 s`", 1436.12, tr["elapsed_seconds"])
    claim("rpcwhitelist methods", "README.md", "dedicated 9-method read-only `rpcwhitelist`", 9, len(tr["node_b_rpcwhitelist"]))
    claim("artifact_sha256 files", CH, "dual `21/21` `artifact_sha256`", 21, len(tr["artifact_sha256"]))
    claim("artifact_content_sha256 files", CH, "dual `21/21` `artifact_sha256`", 21, len(tr["artifact_content_sha256"]))
    claim("observed-traces spec_version", CH, "(`111` live verdicts + `4` offline checks", "1.0.0-draft.23", tr["spec_version"])
    a37 = [p for p in adrs if "ADR-037" in p][0]
    t37 = rd(a37)
    m37 = re.search(r"\*\*(\d+)\*\* live cold-observed", t37)
    if m37:
        claim("ADR-037 Decision live verdicts (claimed in ADR) vs observed-traces.json", a37, f"**{m37.group(1)}** live cold-observed", int(m37.group(1)), verdicts)
    m37b = re.search(r"across \*\*(\d+)\*\* Node B raw txs", t37)
    if m37b:
        claim("ADR-037 Decision decoded txs (claimed in ADR) vs observed-traces.json", a37, f"across **{m37b.group(1)}** Node B raw txs", int(m37b.group(1)), sum(tr["live_opreturn_action_counts"].values()))
    # ---- mutation arithmetic (claims are about tools; only internal arithmetic + floor.json consistency checked)
    fl = jl("conformance/floor.json")
    ms = fl["mutation_min_sites"]
    claim("floor verifier sites == CHANGELOG 1410/898/423/1050", CH, "(`1410/1410` `refusal-return`, `898/898` `wrong-code`",
          {"refusal-return": 1410, "wrong-code": 898, "boundary": 423, "logic": 1050}, ms["verifier"])
    claim("floor ref sites == CHANGELOG 504/186/322/249", CH, "(`504/504` `refusal-return`, `186/186` `wrong-code`",
          {"refusal-return": 504, "wrong-code": 186, "boundary": 322, "logic": 249}, ms["ref"])
    claim("floor adapter sites == CHANGELOG 39/63/76 (3 modes)", CH, "(`39/39` `refusal-return`, `63/63` `boundary`, `76/76` `logic`",
          {"refusal-return": 39, "boundary": 63, "logic": 76}, ms["adapter"])
    claim("CHANGELOG total 5,220 = sum of sites", CH, "**`5,220/5,220`", 5220, sum(sum(v.values()) for v in ms.values()), ok=5220 == sum(sum(v.values()) for v in ms.values()))
    claim("README 'ref >= 25.5% enforced in CI' == floor", "README.md", "`>= 25.5%` enforced in CI", 25.5, fl["mutation_min_kill_pct"]["vectors_only"]["ref"]["all"])
    claim("README 'verifier >= 83.0% enforced in CI' == floor", "README.md", "`>= 83.0%` enforced in CI", 83.0, fl["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"])
    claim("floor min_vector_checks == CHANGELOG 432", CH, "**`432` standalone crypto/logic checks**", 432, fl["min_vector_checks"])
    claim("floor min_exec_checks == CHANGELOG 2,930", CH, "**`2,930` live verifier checks**", 2930, fl["min_exec_checks"])
    claim("floor min_schema_checks == CHANGELOG 18,968", CH, "**`18,968` Draft 2020-12 schema checks**", 18968, fl["min_schema_checks"])
    for lab, num, den, pct in [("vo verifier all", 3149, 3781, 83.3), ("vo verifier boundary", 388, 423, 91.7), ("vo verifier logic", 895, 1050, 85.2),
                               ("vo verifier wrong-code", 784, 898, 87.3), ("vo verifier refusal-return", 1082, 1410, 76.7),
                               ("vo ref all", 328, 1261, 26.0), ("vo ref boundary", 100, 322, 31.1), ("vo ref logic", 75, 249, 30.1),
                               ("vo ref refusal-return", 113, 504, 22.4), ("vo ref wrong-code", 40, 186, 21.5)]:
        ROWS.append(("ARITH" if round(100 * num / den, 1) == pct else "MISMATCH", f"CHANGELOG {lab} {num}/{den} = {pct}%", "CHANGELOG.md:7", pct, round(100 * num / den, 1)))
    vo = fl["mutation_min_kill_pct"]["vectors_only"]
    for tgt, modes in (("verifier", {"boundary": 388 / 423, "logic": 895 / 1050, "wrong-code": 784 / 898, "refusal-return": 1082 / 1410, "all": 3149 / 3781}),
                       ("ref", {"boundary": 100 / 322, "logic": 75 / 249, "wrong-code": 40 / 186, "refusal-return": 113 / 504, "all": 328 / 1261})):
        for m, v in modes.items():
            ok = 100 * v >= vo[tgt][m]
            ROWS.append(("ARITH" if ok else "MISMATCH", f"claimed vo {tgt}/{m} {100*v:.2f}% >= floor {vo[tgt][m]}", "conformance/floor.json", vo[tgt][m], round(100 * v, 2)))
    # ---- CONFORMANCE §4.1 attestation field count vs CHANGELOG D23-FIX-17
    conf = rd("CONFORMANCE.md")
    payload = re.search(r"```text\n(\{\"canonical_ndjson_sha256\".*?\})\\n\n```", conf, re.S)
    nfields = len(re.findall(r'"([a-z_0-9]+)":', payload.group(1)))
    claim("CHANGELOG D23-FIX-17 '11-field' attestation vs CONFORMANCE template", CH, "11-field JCS attestation payload", 11, nfields)
    # ---- version labels outside the 41 files (D23-FIX-19/20 claim)
    labels = {}
    for p in ["guides/GUIDE-01-custody-and-signers.md", "README.md", "decisions/README.md"] + drafts + ["profiles/drafts/registry/payment-schemes.json"]:
        t = rd(p)
        labels[p] = sorted(set(re.findall(r"1\.0\.0-draft\.\d+", t[:600])))
    stale = {p: v for p, v in labels.items() if v and v != ["1.0.0-draft.23"]}
    claim("version labels (GUIDE-01, README, decisions/README, 12 drafts + draft registry) are draft.23", CH,
          "Bumped version `1.0.0-draft.22 -> 1.0.0-draft.23`", {}, stale)
    # ---- report
    bad = [r for r in ROWS if r[0] in ("MISMATCH", "NOT-FOUND")]
    print("== Slice G repo_counts_d23: published claims vs repository (v1.0.0-draft.23) ==")
    for st, desc, where, cl, ob in ROWS:
        print(f"{st:9} {desc}  @ {where}  claimed={cl!r}  observed={ob!r}")
    n_claims = sum(1 for r in ROWS if r[0] != "INFO")
    if bad:
        print(f"RESULT: CONFIRMED {len(bad)} of {n_claims} published claims mismatch/not found: " + "; ".join(f"{d} @ {w}" for _, d, w, *_ in bad))
        return 0
    print(f"RESULT: NOT-CONFIRMED all {n_claims} published claims checked hold")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
