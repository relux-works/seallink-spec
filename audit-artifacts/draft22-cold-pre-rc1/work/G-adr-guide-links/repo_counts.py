#!/usr/bin/env python3
"""Slice G: mechanical check of repo-level count/number claims (README.md, CHANGELOG.md draft.22 section,
CONFORMANCE.md, decisions/README.md, guides/GUIDE-01) against the repository content (SealLink v1.0.0-draft.22).

Run from the repo root (read-only):
    <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/repo_counts.py
Parses vectors/security-conformance.json exactly once. Prints one row per claim:
    OK|MISMATCH  <claim>  @ <file:line>  claimed=<..>  observed=<..>
Ends with exactly one line `RESULT: CONFIRMED|NOT-CONFIRMED <reason>`.
Exit 0 if at least one published count claim mismatches the repository, 1 if all hold, 2 on error.
"""
import glob
import gzip
import json
import os
import re
import sys

ROWS = []


def rd(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def jl(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def line_of(path, needle):
    for i, l in enumerate(rd(path).split("\n"), 1):
        if needle in l:
            return i
    return None


def claim(desc, path, needle, claimed, observed, ok=None):
    ln = line_of(path, needle)
    if ln is None:
        ROWS.append(("NOT-FOUND", desc, f"{path}:?", claimed, observed, needle))
        return
    if ok is None:
        ok = claimed == observed
    ROWS.append(("OK" if ok else "MISMATCH", desc, f"{path}:{ln}", claimed, observed, needle))


def main():
    if not os.path.isdir("decisions"):
        print("RESULT: NOT-CONFIRMED error: run from repo root")
        return 2
    adrs = sorted(glob.glob("decisions/ADR-0*.md"))
    regs = sorted(glob.glob("registry/*.json"))
    schemas = sorted(glob.glob("schemas/*.schema.json"))
    cschemas = sorted(glob.glob("conformance/schemas/*.schema.json"))
    specs = sorted(glob.glob("spec/SPEC-0*.md"))
    profs = ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md"]
    normative = specs + schemas + regs + profs + cschemas + ["CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"]
    vec = sorted(glob.glob("vectors/*.json"))
    drafts = sorted(glob.glob("profiles/drafts/PROFILE-*.md"))

    # ---- file counts
    claim("ADR count", "README.md", "Architecture Decision Records (38 ADRs", 38, len(adrs))
    claim("ADR count (index)", "decisions/README.md", "Chapters (38 Decisions)", 38, len(adrs))
    claim("decisions/README rows", "decisions/README.md", "Chapters (38 Decisions)", 38,
          len(re.findall(r"^\| \*\*\[ADR-\d{3}\]", rd("decisions/README.md"), re.M)))
    claim("registry files", "README.md", "exact 10 normative SSOT registries", 10, len(regs))
    claim("schemas in schemas/", "README.md", "17 closed Draft 2020-12 schemas [`15` in `schemas/`", 15, len(schemas))
    claim("conformance schemas", "README.md", "17 closed Draft 2020-12 schemas", 2, len(cschemas))
    claim("total schemas", "README.md", "17 closed Draft 2020-12 schemas", 17, len(schemas) + len(cschemas))
    core_wire = ["common", "name-value", "manifest", "card", "origin", "guardian", "contract", "credential", "grant",
                 "invocation", "log", "profile-mail", "profile-agent", "profile-artifact"]
    claim("14 closed core wire schemas (named)", "README.md", "14 closed core wire schemas", sorted(core_wire),
          sorted(os.path.basename(s)[:-12] for s in schemas if "runner-contract" not in s))
    claim("normative files", "README.md", "across 41 normative files", 41, len(normative))
    claim("normative files (CONFORMANCE)", "CONFORMANCE.md", "41-file normative clean-room reader corpus", 41, len(normative))
    nver = sum(1 for p in normative if p.endswith(".md") and re.search(r"^- \*\*Version:\*\* `", rd(p), re.M))
    claim("Markdown files with '- **Version:**' (dual-digest normalisation)", "CONFORMANCE.md",
          "across the 14 Markdown files", 14, nver)
    claim("vector suites", "CONFORMANCE.md", "100%** of all 9 `vectors/*.json` suites", 9, len(vec))
    claim("exploratory draft profiles", "decisions/README.md", "12 `profiles/drafts/`", 12, len(drafts))

    # ---- registries
    ot = jl("registry/object-types.json")
    types = {t["type"]: t for t in ot["types"]}
    claim("object types", "README.md", "39 canonical `seallink-*/1` types", 39, len(types))
    claim("object types (floor)", "conformance/floor.json", '"min_object_types": 39', 39, len(types))
    lim = {"seallink-tier2-name-history/1": 4194304, "seallink-log-fraud/1": 1048576, "seallink-ticket/1": 1048576,
           "seallink-end/1": 16384, "seallink-log-revocation/1": 16384, "seallink-log-reinstatement/1": 16384,
           "seallink-auth-challenge/1": 16384, "seallink-auth-upgrade/1": 16384, "seallink-member-entry/1": 8192}
    obs = {k: types.get(k, {}).get("max_bytes") for k in lim}
    claim("object-type byte limits (README list)", "README.md", "byte limits (`seallink-tier2-name-history/1` `4194304` B", lim, obs)
    rc = [c["code"] for c in jl("registry/refusal-codes.json")["codes"]]
    claim("refusal codes", "README.md", "90 deterministic refusal codes", 90, len(rc))
    named = ["LOG_COMPROMISED", "LOG_ENTRY_REVOKED", "ACTION_UNSUPPORTED", "GRANT_TARGET_UNAUTHORIZED",
             "TICKET_PROOF_INVALID", "ARTIFACT_POLICY_DENIED"]
    claim("named refusal codes registered", "README.md", "90 deterministic refusal codes (including", [], [c for c in named if c not in rc])
    acts = jl("registry/actions.json")["actions"]
    claim("standard profile actions", "README.md", "7 standard profile actions", 7, len(acts))
    asch = jl("registry/artifact-schemes.json")
    names = [s.get("scheme") or s.get("id") for s in asch.get("schemes", asch.get("artifact_schemes", []))]
    claim("artifact schemes", "README.md", "5 canonical Core artifact hash schemes", 5, len(names))
    kr = jl("registry/key-roles.json")
    roles = kr.get("roles", kr.get("key_roles", []))
    claim("key roles", "README.md", "25 actor-agnostic key roles", 25, len(roles))
    claim("key roles (GUIDE-01)", "guides/GUIDE-01-custody-and-signers.md", "defines 25 distinct protocol roles", 25, len(roles))
    st = jl("registry/service-types.json")
    stl = st.get("standard_types", st.get("service_types", []))
    claim("service types", "README.md", "9 standard service types", 9, len(stl))
    cons = jl("registry/constraints.json")
    preds = cons.get("predicates", [])
    claim("constraint predicates", "README.md", "7 conservative Constraint Algebra predicates", 7, len(preds))
    loc = jl("registry/locator-schemes.json")
    allowed = sorted(s["scheme"] for s in loc["allowed_schemes"])
    claim("allowed locator schemes", "README.md", "Sole SSOT for off-chain `LocatorUri` allowlist",
          sorted(["https", "blossom", "ipfs", "magnet", "nostr", "sftp", "seallink"]), allowed)
    forb = loc.get("forbidden_schemes", [])
    claim("forbidden locator schemes", "README.md", "12 forbidden schemes", 12, len(forb))
    def _find(o, key):
        if isinstance(o, dict):
            if key in o:
                return o[key]
            for v in o.values():
                r = _find(v, key)
                if r is not None:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = _find(v, key)
                if r is not None:
                    return r
        return None
    claim("well_known_max_redirects", "README.md", "`well_known_max_redirects: 0`", 0, _find(loc, "well_known_max_redirects"))
    ca = jl("registry/crypto-algorithms.json")["algorithms"]
    by_status = {}
    for a in ca:
        by_status.setdefault(a["status"], []).append(a["id"])
    claim("reserved_optional_module slots", "README.md", "equal-footing `reserved_optional_module` slots",
          sorted(["ml-dsa-65", "bip340+ml-dsa-65", "gost-r-34.10-2012-256", "sm2", "brainpoolp256r1"]),
          sorted(by_status.get("reserved_optional_module", [])))
    opr = jl("registry/opreturn-actions.json")
    codes = sorted(a["code"].lower() for a in opr["actions"])
    sb = {a["code"].lower(): a.get("script_bytes") for a in opr["actions"]}
    claim("0x0c frame bytes", "README.md", "78-byte self-describing `0x0c`", 78, sb.get("0x0c"))
    claim("0x13 frame bytes", "README.md", "82-byte self-describing `0x13`", 82, sb.get("0x13"))

    # ---- rules
    rules = set()
    for p in specs + profs:
        rules |= set(re.findall(r"SL-[A-Z]+-\d{3}", rd(p)))
    claim("declared SL-* rules (spec + decided profiles)", "README.md", "all 123 declared `SL-*` rules", 123, len(rules))
    inv = set(re.findall(r"SL-[A-Z]+-\d{3}", rd("archive/rule-inventory.md")))
    claim("rule inventory", "README.md", "all 123 declared `SL-*` rules", 123, len(inv))

    # ---- vectors
    mx = jl("vectors/refusal-coverage-matrix.json")
    mmods = {}
    for c in mx["cases"]:
        mmods[c.get("module", "<untagged>")] = mmods.get(c.get("module", "<untagged>"), 0) + 1
    claim("refusal matrix modules", "README.md", "`core`: `85`, `artifact-notarization`: `2`",
          {"core": 85, "artifact-notarization": 2, "bearer-sessions": 1, "service-migration": 1, "federated-screening": 1}, mmods)
    sec = jl("vectors/security-conformance.json")
    cases = sec["cases"]
    smods = {}
    for c in cases:
        smods[c.get("module", "<untagged>")] = smods.get(c.get("module", "<untagged>"), 0) + 1
    claim("security cases", "README.md", "`2715` module-tagged cases", 2715, len(cases))
    claim("security cases by module", "README.md", "`2715` module-tagged cases",
          {"core": 2081, "artifact-notarization": 237, "bearer-sessions": 106, "service-migration": 104,
           "federated-screening": 96, "webauthn-fido2": 91}, smods)
    claim("security total_cases field", "conformance/floor.json", '"min_security_cases": 2715', 2715, sec.get("total_cases"))
    nref = sum(1 for c in cases if c.get("expected_verdict") == "REFUSE")
    claim("security REFUSE cases >= floor", "conformance/floor.json", '"min_security_refuse_cases": 1936', ">=1936", nref, ok=nref >= 1936)
    d22 = sum(1 for c in cases if str(c.get("id", "")).startswith("d22-"))
    claim("D22-FIX-19 new portable security cases", "CHANGELOG.md", "(`67` new portable `security-conformance.json` cases", 67, d22)
    w = jl("vectors/wire-jcs-and-hashes.json")
    claim("rfc9162_consistency_proofs entries", "CHANGELOG.md", "plus `15` `rfc9162_consistency_proofs[]`", 15, len(w.get("rfc9162_consistency_proofs", [])))
    mib = os.path.getsize("vectors/security-conformance.json") / 1048576
    claim("security-conformance.json size", "CHANGELOG.md", "`security-conformance.json` `73.9 MiB < 80 MiB`", "73.9", f"{mib:.1f}")
    led = jl("vectors/ledger-scripts-and-opreturn.json")
    csv_vals = sorted({int(v.get("delay_blocks", -1)) for v in led["bip68_csv_golden"]
                       if isinstance(v, dict)})
    claim("BIP-68 CSV golden values", "README.md", "BIP-68 CSV `CScriptNum` golden vectors (`16/17/127/128/32767/32768/65535`)",
          [16, 17, 127, 128, 32767, 32768, 65535], csv_vals)

    # ---- canonical NDJSON (lead artifact, read-only)
    gz = "audit-artifacts/draft22-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz"
    if os.path.exists(gz):
        with gzip.open(gz, "rb") as fh:
            n = sum(1 for _ in fh)
        claim("canonical NDJSON rows", "README.md", "[`3148` rows", 3148, n)

    # ---- live traces evidence
    tr = jl("conformance/traces-regtest/observed-traces.json")
    verdicts = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v.get("verdicts"), dict))
    offline = sum(len(v.get("offline_supplementary_checks", {})) for k, v in tr.items() if k.startswith("trace_"))
    txs = sum(tr["live_opreturn_action_counts"].values())
    claim("live verdicts", "README.md", "**`110` live cold-observed `Tier1Verifier` verdicts**", 110, verdicts)
    claim("offline checks", "README.md", "**`4` cleanly separated `offline_supplementary_checks`**", 4, offline)
    claim("live action bytes covered", "README.md", "**19/19 non-reserved v1.0 `OP_RETURN` action bytes", 19, len(tr["live_opreturn_actions_covered"]))
    claim("live raw txs decoded", "README.md", "`78` raw txs dynamically decoded from Node B", 78, txs)
    claim("final_tip_height", "README.md", "`final_tip_height: 1374`", 1374, tr["final_tip_height"])
    claim("elapsed seconds", "README.md", "`1447.85 s`", 1447.85, tr["elapsed_seconds"])
    claim("rpcwhitelist methods", "README.md", "dedicated 9-method read-only `rpcwhitelist`", 9, len(tr["node_b_rpcwhitelist"]))
    claim("artifact_sha256 files", "README.md", "21-file `artifact_sha256`", 21, len(tr["artifact_sha256"]))
    claim("observed-traces spec_version", "CHANGELOG.md", "**`110` live verdicts**", "1.0.0-draft.22", tr["spec_version"])
    a37 = [p for p in adrs if "ADR-037" in p][0]
    claim("ADR-037 live verdicts", a37, "(**110** live cold-observed", 110, verdicts)
    claim("ADR-037 decoded txs", a37, "dynamically decoded across **78** Node B raw txs", 78, txs)

    # ---- CONFORMANCE §4.1 attestation field count vs CHANGELOG
    conf = rd("CONFORMANCE.md")
    m = re.search(r"containing all \*\*(\d+)\*\* fields below", conf)
    payload = re.search(r"```text\n(\{\"canonical_ndjson_sha256\".*?\})\\n\n```", conf, re.S)
    nfields = len(re.findall(r'"([a-z_0-9]+)":', payload.group(1))) if payload else None
    claim("CONFORMANCE §4.1 stated field count vs template", "CONFORMANCE.md", "containing all **11** fields below",
          int(m.group(1)) if m else None, nfields)
    claim("CHANGELOG D22-FIX-14 'N-field' attestation spec vs CONFORMANCE §4.1 template", "CHANGELOG.md",
          "`seallink-rc-attestation-v1` 10-field OpenSSH signing spec", 10, nfields)
    ivs = jl("conformance/schemas/independent-verification.schema.json")
    txt = json.dumps(ivs)
    root = ivs["$defs"][ivs["$ref"].split("/")[-1]] if "$ref" in ivs else ivs
    claim("independent-verification.schema.json root object is closed (additionalProperties false)", "CONFORMANCE.md",
          "closed `conformance/schemas/independent-verification.schema.json`", False, root.get("additionalProperties"))

    # ---- report
    bad = [r for r in ROWS if r[0] != "OK"]
    print("== Slice G repo_counts: published count claims vs repository (v1.0.0-draft.22) ==")
    for st_, desc, where, cl, ob, nd in ROWS:
        print(f"{st_:9} {desc}  @ {where}  claimed={cl!r}  observed={ob!r}")
    if bad:
        print(f"RESULT: CONFIRMED {len(bad)} of {len(ROWS)} published count claims mismatch: "
              + "; ".join(f"{d} @ {w}" for _, d, w, *_ in bad))
        return 0
    print(f"RESULT: NOT-CONFIRMED all {len(ROWS)} published count claims hold")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
