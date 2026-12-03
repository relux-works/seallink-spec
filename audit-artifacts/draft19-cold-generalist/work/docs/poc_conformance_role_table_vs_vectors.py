#!/usr/bin/env python3
"""DOCS PoC: CONFORMANCE.md §1 role table cannot be satisfied as written - required specification sections and
required vector suites do not match, and the advertised `role` selection tag does not exist.

Claim
-----
CONFORMANCE.md:11 - an implementation "MUST pass every required specification section, registry invariant, JSON
Schema, and conformance vector listed for that role".
CONFORMANCE.md:16 (Tier 1 Verifier) - Required Specifications: Core Wire + `SPEC-02`, `SPEC-03` (§1-4), `SPEC-04`,
`SPEC-05`, `SPEC-06` (§1-4, §6); Required Vector Suites: "All `vectors/*.json` (including `trace-01` through
`trace-04`, `security-conformance.json`, and `refusal-coverage-matrix.json`)".
CONFORMANCE.md:17 (Effect Executor) adds SPEC-07 (§1, §4) + each supported PROFILE and "profile-specific traces
(`trace-01`, `trace-03`, `trace-04`)" - traces the Tier-1 row already made mandatory.
CONFORMANCE.md:26 - "Vector selection tags (`module` / `role`) ... enabling ... runners to select exact suites by
declared role and enabled modules".

Mechanical facts at the tag:
  * no vector case in any suite carries a `role` selection key (only `module`);
  * `module = "core"` cases - which every Tier-1 Verifier must pass - include the SPEC-03 §5 / §6 entrypoints
    (`auth_challenge`, `auth_upgrade`, `owner_command` runners) and hundreds of `mail/*` / `agent/*` invocations
    (PROFILE-mail-v1 / PROFILE-agent-v1 / SPEC-07 §1), none of which is in the Tier-1 "Required Specifications".
"""
import argparse
import collections
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)

conf = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8").splitlines()


def show(pat: str, before: int = 0, after: int = 330) -> int:
    for n, line in enumerate(conf, 1):
        m = re.search(pat, line)
        if m:
            print(f"  CONFORMANCE.md:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            return n
    return 0


print("== CONFORMANCE.md")
n0 = show(r"MUST pass every required specification section", 60, 90)
n1 = show(r"^\| \*\*Tier 1 Verifier\*\*", 0, 420)
n2 = show(r"^\| \*\*Effect Executor / Provider\*\*", 0, 420)
n3 = show(r"Vector selection tags \(`module` / `role`\)", 5, 60)
tier1_row = conf[n1 - 1]
tier1_specs = tier1_row.split("|")[2]

sec = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]
mat = json.loads((ROOT / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))["cases"]
print("\n== Selection keys present on vector cases")
print(f"  security-conformance.json case keys : {sorted(collections.Counter(k for c in sec for k in c))}")
print(f"  refusal-coverage-matrix.json keys   : {sorted(collections.Counter(k for c in mat for k in c))}")
role_tagged = sum(1 for c in sec + mat if "role" in c)
for f in ("wire-jcs-and-hashes.json", "constraints-and-schemas.json", "ledger-scripts-and-opreturn.json",
          "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
          "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json"):
    top = json.loads((ROOT / "vectors" / f).read_text(encoding="utf-8"))
    print(f"  {f}: top-level 'role' selection tag present = {'role' in top}")
    role_tagged += int("role" in top)

core = [c for c in sec if c["module"] == "core"]
by_runner = collections.Counter(c["runner"] for c in core)
s3 = {r: by_runner[r] for r in ("auth_challenge", "auth_upgrade", "owner_command")}
acts = collections.Counter()
for c in core:
    inv = c["inputs"].get("invocation")
    if isinstance(inv, dict) and isinstance(inv.get("payload"), dict) and isinstance(inv["payload"].get("action"), str):
        acts[inv["payload"]["action"].split("/")[0]] += 1
rules = collections.Counter(r for c in core for r in (c.get("rules") or []) if r.startswith(("SL-SERV", "SL-MAIL", "SL-AGNT")) or r in ("SL-IDEN-010", "SL-IDEN-011"))
mat_core = [(c["code"], c["runner"]) for c in mat if c["module"] == "core" and c["runner"] in ("auth_challenge", "owner_command")]
print(f"\n== `module = core` security cases a Tier-1 Verifier must pass: {len(core)}")
print(f"  Tier-1 Required Specifications cell: {tier1_specs.strip()}")
print(f"  core cases on SPEC-03 §5/§6 entrypoints (RUNNERS.md §4.3): {s3} = {sum(s3.values())}")
print(f"  core refusal-matrix cases on those entrypoints: {mat_core}")
print(f"  core cases whose invocation action is a profile action: {dict(acts)}")
print(f"  core cases tagged with SPEC-03 §5-6 / SPEC-07 / profile rules: {dict(rules)}")

ok = (n0 and n1 and n2 and n3 and role_tagged == 0 and "`SPEC-03` (§1–4)" in tier1_specs and "SPEC-07" not in tier1_specs
      and "PROFILE" not in tier1_specs and sum(s3.values()) > 0 and acts.get("mail", 0) > 0 and acts.get("agent", 0) > 0)
if ok:
    print("CONFIRMED: CONFORMANCE.md requires a Tier-1 Verifier to pass ALL vectors while listing only SPEC-03 §1-4 / SPEC-06 "
          f"§1-4,§6 and no SPEC-07/profiles as required specifications ({sum(s3.values())} core cases exercise SPEC-03 §5-6, "
          f"{acts.get('mail', 0) + acts.get('agent', 0)} core cases exercise mail/agent profile actions), and the `role` vector "
          "selection tag it advertises exists on no vector")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
