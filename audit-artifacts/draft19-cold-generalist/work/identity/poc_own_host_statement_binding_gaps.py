#!/usr/bin/env python3
"""
IDENTITY-10 — own-host control plane (`SL-IDEN-011` / `SL-IDEN-012`, both `decided`) is under-specified and
essentially untested:
  (1) `policy-apply` is "paired with an L2-signed `seallink-statement/1`" but nothing defines the pairing; the
      runner pipeline ADMITs a `policy-apply` whose `arguments.statement_id` / `config_sha256` do not match the
      paired statement, and a statement whose `subject.host_id` names a different host than the command's
      `target_executor` (there is no `expected_host_id` input at all);
  (2) host trust-root rotation / delayed admin override: `override_id` has no derivation, "cancel via an
      owner-authored OP_NAME_UPDATE" has no defined content, `effective_height` has no definition, there is no
      schema for the pin or the pending override, the reference contains no such state machine;
  (3) vectors: 0 for `root-cancel`, 1 (a REFUSE) for `root-rotate`, 0 for `session-terminate`, 0 ADMIT for
      `policy-apply`, 0 owner_command cases with `l2_statement`.

Citations
---------
  * spec/SPEC-03-identity-and-custody.md:193 — "L2 ... may issue `policy-apply` (paired with an L2-signed
    `seallink-statement/1`)"; :110 — `config-section` subject `{host_id, section}` + `body_sha256`.
  * spec/SPEC-03-identity-and-custody.md:196 — trust-root pin, `root-rotate`, "pending delay `D = 1008` blocks",
    `root-cancel` OR "the name's cold `owner_policy` (via an owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE`) MAY
    cancel before `effective_height`"; :99, :115 — `root-cancel` subject `{host_id, override_id: Hex64}`.
  * OPEN-QUESTIONS.md:33 — `OQ-014` `D = 1008` "decided".
  * schemas/invocation.schema.json:357-359 — `policy-apply` arguments `{statement_id, config_sha256}`.
  * vectors/RUNNERS.md:168 — "if `l2_statement` is supplied, chains follow-up `verify_statement(...)`";
    tools/build_security_suite.py:216-230 — command and statement are verified independently.
"""
import argparse
import copy
import json
import os
import re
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


def _walk(o, typ):
    if isinstance(o, dict):
        if o.get("type") == typ:
            yield o
        for v in o.values():
            yield from _walk(v, typ)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v, typ)


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True

    print("== (1) policy-apply <-> statement pairing and host binding ==")
    base = cases["d14-b06-statement-config-section-l2-presence-admit"]
    inp = base["inputs"]
    sk = sl.deterministic_privkey("d14-s2-dev-l2-ok")
    st = inp["statement"]
    sp = st["payload"]
    assert st["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(sk)], "fixture key drifted"
    now = inp["chain"]["now"]
    cmd = sl.sign_envelope(
        {"arguments": {"statement_id": "ab" * 32, "config_sha256": "cd" * 32}, "command": "policy-apply", "exp": now + 300,
         "genesis": sp["genesis"], "iat": now, "level": 2, "network": "main", "nonce": rm._h32("poc-pa-n1"),
         "owner": sp["issuer"]["name"], "target_executor": "id/station-b", "type": "seallink-owner-command/1"},
        [sk],
    )
    case = {"runner": "owner_command", "module": "core",
            "inputs": {"chain": inp["chain"], "command": cmd, "device_proof": inp["device_proof"],
                       "expected_target_executor": "id/station-b", "is_foreign_service": False,
                       "journal": {"journal_id": rm._h32("poc-pa-j")}, "owner_manifest": inp["owner_manifest"],
                       "trust_root_pin": sp["issuer"], "l2_statement": st}}
    got = bss.execute_security_case(case)
    print(f"   command : policy-apply target_executor=id/station-b arguments.statement_id=abab.. config_sha256=cdcd..")
    print(f"   statement: config-section subject={sp['subject']} object_id={sl.object_id(sp)[:12]}.. body_sha256={sp['body_sha256'][:12]}..")
    print(f"   owner_command runner with l2_statement -> {got}")
    ok &= got == ("ADMIT", None)

    print("== (2) trust-root override machinery: where is it defined? ==")
    files = []
    for root in ("spec", "profiles", "schemas", "registry", "vectors/RUNNERS.md", "CONFORMANCE.md", "tools/seallink_verifier.py",
                 "tools/seallink_ref.py", "conformance/schemas"):
        p = os.path.join(REPO, root)
        if os.path.isfile(p):
            files.append(p)
        else:
            for dp, dn, fn in os.walk(p):
                if "drafts" in dp:
                    continue
                files += [os.path.join(dp, f) for f in fn if f.endswith((".md", ".json", ".py"))]
    for term in ("override_id", "effective_height", "pinned_grant_policy", "pending_override", "trust-root-pin", "TrustRootPin"):
        hits = []
        for f in files:
            if os.path.getsize(f) > 5_000_000:
                continue
            for n, line in enumerate(open(f, encoding="utf-8", errors="replace"), 1):
                if term in line:
                    hits.append(f"{os.path.relpath(f, REPO)}:{n}")
        print(f"   {term:22s}: {len(hits)} line(s) {hits[:8]}")
    ver = open(os.path.join(REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    has_delay = bool(re.search(r"\b1008\b", ver))
    print(f"   reference verifier mentions the D=1008 delay anywhere: {has_delay}")
    ok &= not has_delay

    print("== (3) vector coverage ==")
    kinds, cmds, l2 = {}, {}, 0
    for c in cases.values():
        for p in _walk(c["inputs"], "seallink-statement/1"):
            k = (p.get("statement_kind"), c["expected_verdict"])
            kinds[k] = kinds.get(k, 0) + 1
        for p in _walk(c["inputs"], "seallink-owner-command/1"):
            k = (p.get("command"), c["expected_verdict"])
            cmds[k] = cmds.get(k, 0) + 1
        if c["runner"] == "owner_command" and "l2_statement" in c["inputs"]:
            l2 += 1
    for k in ("root-rotate", "root-cancel"):
        print(f"   statement_kind {k:12s}: ADMIT cases={kinds.get((k, 'ADMIT'), 0)} REFUSE cases={kinds.get((k, 'REFUSE'), 0)}")
    for k in ("agent-dispatch", "keyholder-halt", "approve-pii-disclosure", "policy-apply", "session-terminate"):
        print(f"   owner command  {k:24s}: ADMIT cases={cmds.get((k, 'ADMIT'), 0)} REFUSE cases={cmds.get((k, 'REFUSE'), 0)}")
    print(f"   owner_command cases carrying l2_statement: {l2}")
    ok &= (kinds.get(("root-cancel", "ADMIT"), 0) == 0 and kinds.get(("root-cancel", "REFUSE"), 0) == 0
           and kinds.get(("root-rotate", "ADMIT"), 0) == 0 and cmds.get(("policy-apply", "ADMIT"), 0) == 0
           and cmds.get(("session-terminate", "ADMIT"), 0) + cmds.get(("session-terminate", "REFUSE"), 0) == 0 and l2 == 0)

    if ok:
        print("CONFIRMED: policy-apply/statement pairing and host_id binding are neither specified nor verified (mismatched pair "
              "ADMITs), the trust-root override protocol has undefined wire elements and no reference/vectors "
              "(root-cancel: 0 vectors, root-rotate: 0 ADMIT, session-terminate: 0, policy-apply: 0 ADMIT)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
