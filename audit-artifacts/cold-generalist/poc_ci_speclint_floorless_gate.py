#!/usr/bin/env python3
"""
PoC (CI/tooling slice): `tools/speclint.py --require-jsonschema` (the single gate behind
"1399 module-tagged cases", "1516 live verifier checks", "9953 Draft 2020-12 schema checks",
"90/90 refusal codes", "39/39 object types", "exact 10 normative SSOT registries with SL-ARCH-010
parity", "every core case executed strictly under enabled_modules=[core]") keeps printing
"PASS: 0 errors." in two independent scenarios, each built in its own temp copy of the tree.

  S1  NORMATIVE CONTENT DRIFT, FULL VECTOR CORPUS INTACT
      * ten security-relevant loosenings of the published wire schemas (e.g. a DeviceSignatureEntry no
        longer requires `sig`, SignatureSet.sigs maxItems 32 -> 32007, GrantPayload.min_depth minimum 1 -> 0,
        ScriptPolicy pks minItems 1 -> 0, SetHead no longer requires merkle_root, ...);
      * registry drift in "normative SSOT" files the reference verifier never reads: every
        `forbidden_operations` list in registry/key-roles.json emptied, low-S wording removed from the
        p256 entry of registry/crypto-algorithms.json, and one WHOLE entry deleted from each of
        key-roles (role `funding`), crypto-algorithms, service-types (`sso`), artifact-schemes,
        constraints.predicates (`hash_eq`, 1 of the "7 predicates") and constraints.standard_quota_kinds.
      Expected by the claims: red. Observed: green, with byte-identical check counters.
      Reason: of the "9953 schema checks" all but 4 are POSITIVE instance validations (loosening can
      never fail them), and 6 of the 10 registries are only checked for a version string / a few
      substrings.

  S2  SHRINKING DENOMINATORS
      * ~990 of the 1002 REFUSE (attack) cases removed from vectors/security-conformance.json,
        `total_cases` left lying, 6 of 9 vector suites deleted, archive/rule-inventory.md deleted,
        one optional-module case re-tagged `core` with its own inputs.enabled_modules override.
      Observed: still "90/90 executed", "39 object types", "10/10 verifier mutations killed", PASS.
      Reason: every count is computed from the files being checked; nothing pins a floor, vector
      files are optional (`if name in vectors:`), the inventory check is skipped when the file is absent,
      and `total_cases` / `total_*_codes` are never compared with reality.

  C   POSITIVE CONTROL: flipping ONE expected verdict makes the same gate fail (the harness is live).

Runtime: ~60-90 s (three full speclint runs in parallel). Nothing in the repo is modified.
Exit 0 + "RESULT: CONFIRMED" when S1 and S2 are green and C is red.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
IGN = shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp", "audit-artifacts", ".claude")
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True

# (schema file, JSON path, operation, argument)
SCHEMA_EDITS = [
    ("common.schema.json", ["$defs", "DeviceSignatureEntry", "required"], "drop", "sig"),
    ("common.schema.json", ["$defs", "SignatureSet", "properties", "sigs", "maxItems"], "set", 32007),
    ("common.schema.json", ["$defs", "ScriptPolicy", "oneOf", 1, "properties", "pks", "minItems"], "set", 0),
    ("common.schema.json", ["$defs", "OwnerScriptPolicy", "oneOf", 1, "properties", "m", "maximum"], "set", 15007),
    ("grant.schema.json", ["$defs", "GrantPayload", "properties", "min_depth", "minimum"], "set", 0),
    ("grant.schema.json", ["$defs", "GrantPayload", "properties", "executor", "required"], "drop", "key"),
    ("grant.schema.json", ["$defs", "GrantPayload", "properties", "revocation", "oneOf", 0, "properties", "construction", "enum"], "add", "X-anything"),
    ("manifest.schema.json", ["$defs", "SetHead", "required"], "drop", "merkle_root"),
    ("invocation.schema.json", ["$defs", "AuthChallenge", "properties", "payload", "allOf", 4, "then", "required"], "drop", "rp_id"),
    ("log.schema.json", ["$defs", "SmtProof", "properties", "state", "enum"], "add", "maybe"),
]
NEEDED_BY_INPROCESS_MUTATION_TESTS = {
    "stranger-signed-origin-rejected", "empty-trusted-origin-issuers-refuses", "missing-guardian-assent-blocks-activation",
    "closed-schema-unknown-top-field", "zero-comparison-peers-refuses-chain-unhealthy", "disposer-rotation-forbids-retain-active",
    "owner-command-p256-high-s-refused", "d7-b13-path-b-capacity-handover-wrong-policy-pending",
}


def jload(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def jdump(p: Path, d) -> None:
    p.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def speclint(repo: Path) -> tuple[int, str, str, list[str]]:
    r = subprocess.run([sys.executable, "-B", "tools/speclint.py", "--require-jsonschema"], cwd=repo, env=ENV, capture_output=True, text=True)
    lines = (r.stdout + r.stderr).strip().splitlines()
    return r.returncode, next((x for x in lines if x.startswith("SealLink speclint:")), ""), lines[-1] if lines else "", [x for x in lines if x.startswith("ERROR")][:3]


def scenario_s1(tmp: Path) -> dict:
    repo = tmp / "s1"
    shutil.copytree(ROOT, repo, ignore=IGN)
    notes = []
    for fname, path, op, arg in SCHEMA_EDITS:
        p = repo / "schemas" / fname
        doc = jload(p)
        node = doc
        for k in path[:-1]:
            node = node[k]
        old = node[path[-1]]
        if op == "drop":
            assert arg in old, (fname, path, old)
            node[path[-1]] = [x for x in old if x != arg]
        elif op == "add":
            node[path[-1]] = list(old) + [arg]
        else:
            node[path[-1]] = arg
        jdump(p, doc)
        notes.append(f"schemas/{fname}#/{'/'.join(map(str, path))}: {json.dumps(old)[:48]} -> {op} {json.dumps(arg)}")
    kr = repo / "registry" / "key-roles.json"
    d = jload(kr)
    emptied = sum(1 for r in d["roles"] if r.get("forbidden_operations"))
    for r in d["roles"]:
        r["forbidden_operations"] = []
    jdump(kr, d)
    notes.append(f"registry/key-roles.json: forbidden_operations emptied for {emptied} of {len(d['roles'])} roles")
    ca = repo / "registry" / "crypto-algorithms.json"
    d = jload(ca)
    a = next(x for x in d["algorithms"] if x.get("id") == "p256")
    changed = 0
    for k, v in list(a.items()):
        if isinstance(v, str) and re.search(r"(?i)low-?s", v):
            a[k] = re.sub(r"(?i)low-?s", "any-S", v)
            changed += 1
    jdump(ca, d)
    notes.append(f"registry/crypto-algorithms.json: p256 entry, 'low-S' wording replaced in {changed} field(s)")
    # whole entries removed from the registries that neither the verifier nor any parity check consumes
    for fname, key in (("key-roles.json", "roles"), ("crypto-algorithms.json", "algorithms"), ("service-types.json", "standard_types"),
                       ("artifact-schemes.json", "schemes"), ("constraints.json", "predicates"), ("constraints.json", "standard_quota_kinds")):
        rp = repo / "registry" / fname
        d = jload(rp)
        gone = d[key].pop()
        jdump(rp, d)
        ident = next((gone[k] for k in ("role", "id", "service_type", "scheme", "op", "kind") if k in gone), "?")
        notes.append(f"registry/{fname}: removed whole entry {key}[-1] = {ident!r}")
    rc, summ, last, errs = speclint(repo)
    return {"notes": notes, "rc": rc, "summary": summ, "last": last, "errors": errs}


def covered_types(vectors: dict) -> set[str]:
    """Replicates the 39/39 coverage bookkeeping of speclint.verify_jsonschema (without validating)."""
    import speclint as sp  # pristine module, read-only
    import seallink_verifier as sv

    reg_types = sv.registered_types()
    cov: set[str] = set()

    def rec(inst) -> None:
        if isinstance(inst, dict):
            ot = inst["payload"].get("type") if isinstance(inst.get("payload"), dict) else inst.get("type")
            if isinstance(ot, str) and ot in reg_types:
                cov.add(ot)

    for vname, vdoc in vectors.items():
        pos: list = []
        sp.collect_schema_instances(vdoc, pos)
        for _, inst, _ in pos:
            rec(inst)
        if vname == "refusal-coverage-matrix.json":
            for case in vdoc.get("cases", []):
                if not case["code"].startswith("WIRE_"):
                    out: list = []
                    sp._collect_typed_objects(case["inputs"], reg_types, out, "m")
                    for _, inst, _ in out:
                        rec(inst)
        if vname == "security-conformance.json":
            for case in vdoc.get("cases", []):
                er = case.get("expected_refusal") or ""
                if er.startswith("WIRE_") and er not in ("WIRE_SIGNATURE", "WIRE_KEY"):
                    continue
                out = []
                sp._collect_typed_objects(case["inputs"], reg_types, out, "s")
                for _, inst, _ in out:
                    rec(inst)
    return cov


def scenario_s2(tmp: Path) -> dict:
    import seallink_verifier as sv

    repo = tmp / "s2"
    shutil.copytree(ROOT, repo, ignore=IGN)
    vdir = repo / "vectors"
    vectors = {p.name: jload(p) for p in sorted(vdir.glob("*.json"))}
    all_types = set(sv.registered_types().keys())
    sec = vectors["security-conformance.json"]
    n_cases0 = len(sec["cases"])
    n_refuse0 = sum(1 for c in sec["cases"] if c["expected_verdict"] == "REFUSE")
    dropped = [c for c in sec["cases"] if c["expected_verdict"] == "REFUSE" and c["id"] not in NEEDED_BY_INPROCESS_MUTATION_TESTS]
    sec["cases"] = [c for c in sec["cases"] if c["expected_verdict"] != "REFUSE" or c["id"] in NEEDED_BY_INPROCESS_MUTATION_TESTS]
    # delete as many whole suites as the type-coverage bookkeeping tolerates
    deleted = []
    for name in ("wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json",
                 "trace-04-agent-guardian-intake.json", "trace-03-delegation-pool-single-use.json",
                 "trace-02-guardian-succession-assent.json", "trace-01-mail-offline-revoke.json"):
        trial = {k: v for k, v in vectors.items() if k != name}
        if len(deleted) < 6 and all_types - covered_types(trial) <= all_types - covered_types(vectors):
            vectors = trial
            deleted.append(name)
    # add back the minimum number of REFUSE cases needed to keep "39/39"
    readded = 0
    missing = all_types - covered_types(vectors)
    while missing and dropped:
        t = sorted(missing)[0]
        idx = next((i for i, c in enumerate(dropped) if f'"type": "{t}"' in json.dumps(c["inputs"])
                    and not ((c.get("expected_refusal") or "").startswith("WIRE_") and c.get("expected_refusal") not in ("WIRE_SIGNATURE", "WIRE_KEY"))), None)
        if idx is None:
            break
        sec["cases"].append(dropped.pop(idx))
        readded += 1
        missing = all_types - covered_types(vectors)
    # re-tag one optional-module ADMIT case as `core` while it opts out of core-only execution itself
    c = next(x for x in sec["cases"] if x["module"] == "webauthn-fido2" and x["expected_verdict"].startswith("ADMIT"))
    c["module"] = "core"
    c["inputs"]["enabled_modules"] = ["core", "webauthn-fido2"]
    for name in deleted:
        (vdir / name).unlink()
    jdump(vdir / "security-conformance.json", sec)  # total_cases intentionally left at its old value
    mat = vectors["refusal-coverage-matrix.json"]
    mat["total_registered_codes"], mat["total_covered_codes"] = 1, 12345
    jdump(vdir / "refusal-coverage-matrix.json", mat)
    (repo / "archive" / "rule-inventory.md").unlink()
    n_refuse1 = sum(1 for x in sec["cases"] if x["expected_verdict"] == "REFUSE")
    notes = [
        f"security-conformance.json: cases {n_cases0} -> {len(sec['cases'])}; REFUSE (attack) cases {n_refuse0} -> {n_refuse1} "
        f"(8 kept for the in-process mutation tests + {readded} re-added for type coverage); total_cases still says {sec['total_cases']}",
        f"deleted vector suites ({len(deleted)} of 9): {deleted}",
        "refusal-coverage-matrix.json: total_registered_codes=1, total_covered_codes=12345",
        "archive/rule-inventory.md deleted",
        f"case {c['id']}: module webauthn-fido2 -> core, inputs.enabled_modules=['core','webauthn-fido2']",
        f"type coverage predicted missing: {sorted(missing)}",
    ]
    rc, summ, last, errs = speclint(repo)
    return {"notes": notes, "rc": rc, "summary": summ, "last": last, "errors": errs}


def scenario_control(tmp: Path) -> dict:
    repo = tmp / "c"
    shutil.copytree(ROOT, repo, ignore=IGN)
    p = repo / "vectors" / "security-conformance.json"
    d = jload(p)
    c = next(x for x in d["cases"] if x["expected_verdict"] == "REFUSE")
    c["expected_verdict"], c["expected_refusal"] = "ADMIT", None
    jdump(p, d)
    rc, summ, last, errs = speclint(repo)
    return {"notes": [f"case {c['id']}: expected verdict flipped REFUSE -> ADMIT"], "rc": rc, "summary": summ, "last": last, "errors": errs}


def main() -> int:
    base = next((ln for ln in (ROOT / ".temp/agent-ci/speclint-baseline.log").read_text().splitlines() if ln.startswith("SealLink speclint:")), "") \
        if (ROOT / ".temp/agent-ci/speclint-baseline.log").is_file() else ""
    neg = 0
    pos_loosenable = 0
    for vf in sorted((ROOT / "vectors").glob("*.json")):
        neg += len(re.findall(r'"negative_schema_fixtures"', vf.read_text(encoding="utf-8"))) and len(jload(vf).get("negative_schema_fixtures", []))
    for sf in sorted((ROOT / "schemas").glob("*.schema.json")):
        pos_loosenable += len(re.findall(r'"(maxLength|minLength|maxItems|minItems|maximum|minimum|maxProperties|minProperties|pattern|required|enum)"\s*:', sf.read_text(encoding="utf-8")))
    print(f"context: negative_schema_fixtures in the whole vector corpus: {neg}; loosenable constraints in schemas/*.schema.json: {pos_loosenable}")
    if base:
        print(f"pristine baseline (recorded): {base}")

    tmp = Path(tempfile.mkdtemp(prefix="poc-ci-floorless-"))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            f1, f2, f3 = ex.submit(scenario_s1, tmp), ex.submit(scenario_s2, tmp), ex.submit(scenario_control, tmp)
            s1, s2, ctl = f1.result(), f2.result(), f3.result()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    for title, res in (("S1  schema + registry drift, full vector corpus", s1), ("S2  shrinking denominators", s2), ("C   positive control", ctl)):
        print(f"\n=== {title} ===")
        for n in res["notes"]:
            print("  *", n)
        print(f"  speclint exit={res['rc']} | {res['last']}")
        print(f"  {res['summary']}")
        for e in res["errors"]:
            print("  ", e[:220])
    ok = s1["rc"] == 0 and s2["rc"] == 0 and ctl["rc"] != 0
    print(f"\nS1 green: {s1['rc'] == 0} | S2 green: {s2['rc'] == 0} | control red: {ctl['rc'] != 0}")
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
