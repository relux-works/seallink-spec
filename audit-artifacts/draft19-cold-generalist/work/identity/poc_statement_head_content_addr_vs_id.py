#!/usr/bin/env python3
"""
IDENTITY-05 — `statement-head` anti-rollback watermark: prose says `(seq, statement_content_addr)`,
the closed journal schema and the reference use `statement_id` -> different verdicts for a re-signed
(or differently co-signed) identical payload, and a different journal wire record.

Citations
---------
  * spec/SPEC-03-identity-and-custody.md:102 — "verifiers durably persist monotonic high-water
    `(seq, statement_content_addr)` ... as `JournalEntry(kind = "statement-head")` ...; presenting ... an equal
    `seq == high_water_seq` with a different `statement_content_addr`, MUST refuse `MANIFEST_ROLLBACK`
    (re-presenting identical `(seq, statement_content_addr)` is idempotent)".
  * spec/SPEC-06-grants-and-delegation.md:205 — "`statement-head` entries persist monotonic
    `(seq, statement_content_addr)` anti-rollback watermarks per (issuer_name, issuer_registration,
    statement_kind, subject_scope_key)".
  * schemas/invocation.schema.json:961-973 — closed `statement-head` body: required
    `issuer_name, issuer_registration, statement_kind, scope_key, seq, statement_id`
    (no `statement_content_addr`, `additionalProperties: false`).
  * tools/seallink_verifier.py:11966-11974 — compares `stmt_id = object_id(payload)`; :11980-11987 persists it.
  * decisions/ADR-022-...md:32,37 — still says the seq cache lives "outside `FencedJournal`".
  * vectors/wire-jcs-and-hashes.json `three_hashes_and_signatureset.envelope_2of3_subset_{ab,ac}` — the suite
    itself shows two valid envelopes with one object_id and two content_addrs.

Scenario
--------
`id/alice` pins a 1-of-2 `link.grant` policy `{"p": H}`.  The same `profile-section` payload (seq 1) is
signed once by custodian A, once by custodian B, once by both.  Prose: 2nd/3rd presentation = same seq,
different `statement_content_addr` -> MANIFEST_ROLLBACK.  Reference: ADMIT, zero journal writes.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True

    # schema fact
    inv_schema = json.load(open(os.path.join(REPO, "schemas", "invocation.schema.json")))
    sh = [v for v in inv_schema["$defs"]["JournalEntry"]["oneOf"] if v["properties"]["kind"].get("const") == "statement-head"][0]
    body = sh["properties"]["body"]
    print("schema statement-head body:", sorted(body["properties"]), "additionalProperties =", body.get("additionalProperties"))
    ok &= "statement_id" in body["properties"] and "statement_content_addr" not in body["properties"]
    spec3 = open(os.path.join(REPO, "spec", "SPEC-03-identity-and-custody.md"), encoding="utf-8").read().splitlines()[101]
    ok &= "(seq, statement_content_addr)" in spec3
    print("SPEC-03:102 mentions '(seq, statement_content_addr)':", "(seq, statement_content_addr)" in spec3)

    base = copy.deepcopy(cases["d13-c2-stmt-profile-section-public-admit"])
    inp = base["inputs"]
    sp = inp["statement"]["payload"]
    iss = sp["issuer"]
    ka, kb = rm._kp("poc-grant-custodian-a"), rm._kp("poc-grant-custodian-b")
    pol = {"m": 1, "pks": sorted([ka["xonly"], kb["xonly"]])}
    pin = sl.sha256(sl.jcs_encode(pol)).hex()
    ch = copy.deepcopy(inp["chain"])
    ch["names"][iss["name"]] = sv.make_name_history(iss["name"], iss["registration"], iss["owner_policy"], {"link": {"grant": {"p": pin}}})
    ch = rm.normalize_chain_fixture(ch)
    env_a = sl.sign_envelope(sp, [ka["sk"]], policy_pks=pol["pks"], m=1)
    env_b = sl.sign_envelope(sp, [kb["sk"]], policy_pks=pol["pks"], m=1)
    env_ab = sl.sign_envelope(sp, [ka["sk"], kb["sk"]], policy_pks=pol["pks"], m=1)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    cv = sv.ChainView(ch)
    j = sv.FencedJournal.from_dict({"journal_id": rm._h32("poc-sh-j")}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
    verdicts = []
    for label, env in (("signed by A", env_a), ("signed by B", env_b), ("signed by A+B", env_ab)):
        n0 = len(j.entries)
        r = v.verify_statement(env, cv, journal=j)
        verdicts.append((r.verdict, r.refusal_code, len(j.entries) - n0))
        print(f"  seq={sp['seq']} {label:14s} object_id={sl.object_id(env['payload'])[:12]} content_addr={sl.content_addr(env)[:12]} "
              f"-> {r.verdict} {r.refusal_code} (journal writes: {len(j.entries) - n0})")
    ok &= len({sl.content_addr(e) for e in (env_a, env_b, env_ab)}) == 3
    ok &= verdicts == [("ADMIT", None, 1), ("ADMIT", None, 0), ("ADMIT", None, 0)]
    heads = [e["body"] for e in j.entries if e["kind"] == "statement-head"]
    print("  persisted statement-head body:", json.dumps(heads[0], sort_keys=True)[:260])
    other = sl.sign_envelope({**sp, "body_sha256": rm._h32("poc-other-body")}, [ka["sk"]], policy_pks=pol["pks"], m=1)
    r = v.verify_statement(other, cv, journal=j)
    print(f"  control: equal seq, different payload -> {r.verdict} {r.refusal_code}")
    ok &= r.refusal_code == "MANIFEST_ROLLBACK"

    if ok:
        print("CONFIRMED: equal-seq statements with different statement_content_addr (same payload, other signer subset) are "
              "ADMITted and the journal stores statement_id, while SPEC-03:102 / SPEC-06:205 mandate (seq, statement_content_addr) "
              "and MANIFEST_ROLLBACK")
        return 0
    print("NOT REPRODUCED: reference/schema now agree with the prose")
    return 1


if __name__ == "__main__":
    sys.exit(main())
