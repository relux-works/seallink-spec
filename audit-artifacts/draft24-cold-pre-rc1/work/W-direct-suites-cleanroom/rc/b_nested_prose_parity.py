#!/usr/bin/env python3
"""Task 1/2 (draft.23): recursive prose <-> closed schema <-> vector-usage parity for every nested harness ABI
object RUNNERS §2.2/§3.1/§4 (and PROFILE-artifact for NameHistoryCursor) documents.

Prose member lists are cut from the normative text by exact anchors; every backticked identifier is a member
name. Required/optional split is compared where the prose states one. Usage comes from b_def_usage.json
(schema-guided walk over all vectors; run b_def_usage.py first). Writes b_nested_prose_parity.json.
Clean-room: reads only RUNNERS.md, PROFILE-artifact-v1.md, schemas, b_def_usage.json.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
IDENT = re.compile(r"[a-z_][a-z0-9_]*")


def names(s):
    out = []
    for t in re.findall(r"`([^`]+)`", s):
        t = t.strip()
        m = re.match(r"^([a-z_][a-z0-9_]*) \u2208 ", t)  # `member \u2208 {...}` enumerations
        if m:
            t = m.group(1)
        t = t.rstrip("[]").rstrip("?")
        if IDENT.fullmatch(t):
            out.append(t)
    return out


def between(s, a, b=None):
    i = s.index(a) + len(a)
    j = s.index(b, i) if b else len(s)
    return s[i:j]


def main():
    L = B.runners_lines()
    rc = B.load(B.RC_SCHEMA)
    pa = B.load("schemas/profile-artifact.schema.json")
    D = rc["$defs"]
    u = json.load(open(os.path.join(HERE, "b_def_usage.json"), encoding="utf-8"))
    ln = {k: B.find_line(v, L) for k, v in {
        "core": "  - Core header:", "closures": "    - `closures`:", "nonces": "    - `nonces`:",
        "auth": "    - `auth_nonces`:", "qu": "    - `quotas_used`:", "qw": "    - `quota_watermarks`:",
        "sess": "    - `sessions`:", "mh": "    - `manifest_heads`:", "lh": "    - `log_heads`:",
        "sh": "    - `statement_heads`:", "ma": "    - `migrations_applied`:", "rs": "    - `receipt_store`:",
        "logctx": "- **`LogCtx` (`inputs.log_ctx`):**", "bundle": "- **`Bundle` (`inputs.bundle`):**",
        "grants": "  - `grants`: either a list", "bopt": "  - optional `manifests` (map",
        "ecfg": "  - `name` & `key` (or `pin: NamePin`)", "s31": "### 3.1 `OriginBundle` Key Contract",
        "s32": "### 3.2 `forbid_ward`", "init": "| `init_verifier` |", "stmt": "| `statement` | Security |"}.items()}
    T = {k: L[v - 1] for k, v in ln.items()}
    core = T["core"]
    hdr = between(core, "Core header:", ". **`pos >= 1`")
    ext = re.search(r"`external_witness` \(`\{([^}]*)\}`\)", core).group(1)
    rec = re.search(r"`recovery_epoch_cutoff` \(`\{([^}]*)\}`\)", core).group(1)
    hdr_clean = re.sub(r"\(`\{[^}]*\}`\)", "", hdr)
    hdr_clean = re.sub(r"`c\([^`]*`", "", hdr_clean)
    js_members = [n for n in names(hdr_clean) if n not in ("null", "true", "network", "genesis")] + ["network", "genesis"]
    js_members += [names(T[k].split(":", 1)[0])[0] for k in ("closures", "nonces", "auth", "qu", "qw", "sess", "mh", "lh", "sh", "ma", "rs")]
    drop = {"pinned_network", "pinned_genesis", "chain_scope_null"}
    prose = {}
    req = {}
    prose["JournalSeed"] = sorted(set(js_members) - drop)
    req["JournalSeed"] = ["journal_id"]
    prose["ExternalWitness"] = [x.strip().rstrip("?") for x in ext.split(",")]
    req["ExternalWitness"] = [x.strip() for x in ext.split(",") if not x.strip().endswith("?")]
    prose["recovery_epoch_cutoff"] = [x.strip() for x in rec.split(",")]
    req["recovery_epoch_cutoff"] = prose["recovery_epoch_cutoff"]
    cs = between(T["closures"], "-> `ClosureSeed` (")
    prose["ClosureSeed"] = sorted(set(names(cs)) - {"anyof"})
    a = between(T["auth"], "`AuthNonceSeed` (")
    prose["AuthNonceSeed"] = names(a)
    req["AuthNonceSeed"] = names(between(a, "required", "; optional"))
    q = re.sub(r"\[[^\]]*\]", "", between(T["qu"], "`QuotaUsedEntry` (`{", "}`"))
    prose["QuotaUsedEntry"] = [x.split(":")[0].strip() for x in q.split(",") if x.split(":")[0].strip() and IDENT.fullmatch(x.split(":")[0].strip())]
    req["QuotaUsedEntry"] = prose["QuotaUsedEntry"]
    q = re.sub(r"\[[^\]]*\]", "", between(T["qw"], "`QuotaWatermarkEntry` (`{", "}`"))
    prose["QuotaWatermarkEntry"] = [x.split(":")[0].strip() for x in q.split(",") if IDENT.fullmatch(x.split(":")[0].strip())]
    req["QuotaWatermarkEntry"] = prose["QuotaWatermarkEntry"]
    s = between(T["sess"], "`SessionSeed` (")
    prose["SessionSeed"] = names(s)
    req["SessionSeed"] = names(between(s, "required", "; optional"))
    s = between(T["mh"], "`ManifestHeadSeed` (")
    s2 = re.sub(r"matching `[^`]*` \[`[^`]*`\]", "", s)
    prose["ManifestHeadSeed"] = names(s2)
    req["ManifestHeadSeed"] = names(between(s2, "required", "; optional"))
    s = between(T["lh"], "`LogHeadSeed` (", "; negative corruption")
    prose["LogHeadSeed"] = [n for n in names(s)]
    req["LogHeadSeed"] = names(between(s, "required", "; optional"))
    s = between(T["sh"], "`StatementHeadSeed` (")
    prose["StatementHeadSeed"] = [n for n in names(s) if n not in ("anyof", "role", "device")]
    req["StatementHeadSeed"] = [n for n in names(between(s, "required", ", plus")) if n != "anyof"]
    s = between(T["ma"], "`MigrationAppliedSeed` (")
    prose["MigrationAppliedSeed"] = names(s)
    req["MigrationAppliedSeed"] = names(between(s, "required", "; optional"))
    prose["LogCtx"] = re.findall(r"`([a-z_]+)` \(`", between(T["logctx"], "all sub-objects", ", with `dependentRequired`"))
    prose["Bundle"] = names(T["grants"].split(":")[0]) + [n for n in names(T["bopt"]) if n not in ("txid", "batch_proof", "index_str")]
    e = T["ecfg"]
    apo_defaults = re.search(r"safe defaults ([^)]*)\)", e).group(1)
    prose["ActionProfileOverride(defaults)"] = [x.split("=")[0].strip().strip("`") for x in apo_defaults.split(",")]
    e2 = re.sub(r"\(map `<action> -> ActionProfileOverride`.*?\)", "", e)
    e2 = re.sub(r"\(`\{ \"mailbox:.*?\}`\)", "", e2)
    e2 = re.sub(r"\(`\{ \"station:.*?\}`\)", "", e2)
    prose["ExecutorCfg"] = [n for n in names(e2.replace("`pin: NamePin`", "`pin`")) if n not in ("int", "null", "origin_id")]
    prose["OriginBundle"] = sum((names(L[i - 1].split(":")[0]) for i in range(ln["s31"] + 2, ln["s32"] - 1) if L[i - 1].startswith("- ")), [])
    ig = re.search(r"`initial_guardian_disclosures`: optional map `\{ \"<slot>\": \{([^`]*)\} \}`", "\n".join(L))
    prose["initial_guardian_disclosures[slot]"] = [x.split(":")[0].strip().strip('"').rstrip("?").strip('"') for x in ig.group(1).split(",")]
    pin = re.search(r"`ActorRegistrationPin` `\{([^}]*)\}`", T["init"]).group(1)
    prose["TrustedOriginIssuerPin"] = [x.strip().rstrip("?") for x in pin.split(",")]
    req["TrustedOriginIssuerPin"] = [x.strip() for x in pin.split(",") if not x.strip().endswith("?")]
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read()
    m = re.search(r"`expected_cursor = \{([^}]*)\}`", prof)
    prose["NameHistoryCursor"] = [x.strip() for x in m.group(1).split(",")]
    req["NameHistoryCursor"] = prose["NameHistoryCursor"]
    schema_of = {"JournalSeed": D["JournalSeed"], "ExternalWitness": D["ExternalWitness"],
                 "recovery_epoch_cutoff": D["JournalSeed"]["properties"]["recovery_epoch_cutoff"],
                 "ClosureSeed": D["ClosureSeed"], "AuthNonceSeed": D["AuthNonceSeed"], "QuotaUsedEntry": D["QuotaUsedEntry"],
                 "QuotaWatermarkEntry": D["QuotaWatermarkEntry"], "SessionSeed": D["SessionSeed"],
                 "ManifestHeadSeed": D["ManifestHeadSeed"], "LogHeadSeed": D["LogHeadSeed"],
                 "StatementHeadSeed": D["StatementHeadSeed"], "MigrationAppliedSeed": D["MigrationAppliedSeed"],
                 "LogCtx": D["LogCtx"], "Bundle": D["Bundle"], "ExecutorCfg": D["ExecutorCfg"],
                 "ActionProfileOverride(defaults)": D["ActionProfileOverride"], "OriginBundle": D["OriginBundle"],
                 "initial_guardian_disclosures[slot]": D["OriginBundle"]["properties"]["initial_guardian_disclosures"],
                 "TrustedOriginIssuerPin": D["TrustedOriginIssuerPin"], "NameHistoryCursor": pa["$defs"]["NameHistoryCursor"]}
    usage_key = {k: "runner-contract.schema.json#" + k for k in schema_of}
    usage_key["NameHistoryCursor"] = "profile-artifact.schema.json#NameHistoryCursor"
    usage_key["ActionProfileOverride(defaults)"] = "runner-contract.schema.json#ActionProfileOverride"
    rep = {}
    for k, sch in schema_of.items():
        P = set(prose[k])
        S = set(sch.get("properties", {}))
        used = set(u.get(usage_key[k], {}).get("keys", {}))
        closed = sch.get("additionalProperties") is False
        sreq = set(sch.get("required", []))
        row = {"prose": sorted(P), "schema": sorted(S), "closed": closed, "schema_required": sorted(sreq),
               "prose_not_schema": sorted(P - S), "schema_not_prose": sorted(S - P),
               "schema_never_used": sorted(S - used) if used else "n/a (no instances)", "used": sorted(used)}
        if k in req:
            row["prose_required"] = sorted(req[k])
            row["required_mismatch"] = {"prose_only": sorted(set(req[k]) - sreq), "schema_only": sorted(sreq - set(req[k]))}
        rep[k] = row
        print("== %-36s closed=%-5s prose=%-3d schema=%-3d used=%-3d prose-not-schema=%s schema-not-prose=%s%s"
              % (k, closed, len(P), len(S), len(used), sorted(P - S), sorted(S - P),
                 (" REQ-MISMATCH %s" % row["required_mismatch"]) if k in req and (row["required_mismatch"]["prose_only"] or row["required_mismatch"]["schema_only"]) else ""))
        if used and S - used:
            print("     schema members never used by any vector: %s" % sorted(S - used))
    with open(os.path.join(HERE, "b_nested_prose_parity.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
