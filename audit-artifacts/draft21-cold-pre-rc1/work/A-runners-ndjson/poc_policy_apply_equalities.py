#!/usr/bin/env python3
"""PoC A-05: `policy-apply` pairing checks — RUNNERS.md (lines 162 and 209) vs SPEC-03 line 193 vs
schemas/invocation.schema.json OwnerCommand(policy-apply).arguments vs the owner_command vectors.

 RUNNERS: "enforces 3 equalities against paired_statement.payload.body_sha256, paired_statement.payload.seq,
           and expected_config_bytes, refusing MANIFEST_MISMATCH on mismatch"
 SPEC-03: (1) config_stmt.payload.issuer == trust_root_pin            -> NAME_OWNER_MISMATCH
          (2) config_stmt.payload.subject.host_id == cmd.target_executor -> DEVICE_UNAUTHORIZED
          (3) statement_kind == "config-section", object_id(config_stmt.payload) == arguments.statement_id,
              config_stmt.payload.body_sha256 == arguments.config_sha256 (+ SHA256(config_bytes) when supplied)
              -> MANIFEST_MISMATCH
The PoC evaluates both rule sets as predicates over every policy-apply vector (owner_command cases and
multi_step_journal steps) and over one host-mutated copy of the ADMIT case, and checks the closed
`arguments` schema for a `seq` operand. Predicate-level demonstration (signatures are not re-checked).
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import copy
import hashlib
import json
import sys


def jcs(o):
    # all payload values here are ASCII strings / small ints / nested objects -> sorted compact JSON == JCS
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def object_id(p):
    return hashlib.sha256(jcs(p)).hexdigest()


def spec03(inp):
    cmd = inp["command"]["payload"]
    ps = inp.get("paired_statement")
    if not isinstance(ps, dict):
        return "MANIFEST_UNAVAILABLE"
    sp = ps["payload"]
    tr = inp.get("trust_root_pin") or {}
    if {k: sp["issuer"].get(k) for k in ("name", "registration")} != {k: tr.get(k) for k in ("name", "registration")}:
        return "NAME_OWNER_MISMATCH"
    if sp.get("subject", {}).get("host_id") != cmd["target_executor"]:
        return "DEVICE_UNAUTHORIZED"
    a = cmd["arguments"]
    if sp.get("statement_kind") != "config-section" or object_id(sp) != a["statement_id"] or sp.get("body_sha256") != a["config_sha256"]:
        return "MANIFEST_MISMATCH"
    ecb = inp.get("expected_config_bytes")
    if ecb is not None and hashlib.sha256(bytes.fromhex(ecb)).hexdigest() != a["config_sha256"]:
        return "MANIFEST_MISMATCH"
    return None


def runners(inp):
    cmd = inp["command"]["payload"]
    ps = inp.get("paired_statement")
    if not isinstance(ps, dict):
        return "MANIFEST_UNAVAILABLE"
    sp = ps["payload"]
    a = cmd["arguments"]
    # equality 1: body_sha256 (the only operand the command carries is config_sha256)
    if sp.get("body_sha256") != a.get("config_sha256"):
        return "MANIFEST_MISMATCH"
    # equality 2: payload.seq — the closed arguments schema has no seq operand; nothing to compare against
    if "seq" in a and sp.get("seq") != a["seq"]:
        return "MANIFEST_MISMATCH"
    # equality 3: expected_config_bytes (optional input)
    ecb = inp.get("expected_config_bytes")
    if ecb is not None and hashlib.sha256(bytes.fromhex(ecb)).hexdigest() != a["config_sha256"]:
        return "MANIFEST_MISMATCH"
    return None


def main():
    try:
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        sp = open("spec/SPEC-03-identity-and-custody.md", encoding="utf-8").read().splitlines()
        r162, r209, s193 = md[161], md[208], sp[192]
        assert "payload.seq" in r162 and "expected_config_bytes" in r162
        assert "paired_statement.payload.seq" in r209 and "expected_config_bytes" in r209
        assert "object_id(config_stmt.payload) == cmd.payload.arguments.statement_id" in s193
        assert "config_stmt.payload.body_sha256 == cmd.payload.arguments.config_sha256" in s193
        assert "[`DEVICE_UNAUTHORIZED`]" in s193 and "[`NAME_OWNER_MISMATCH`]" in s193
        inv = json.load(open("schemas/invocation.schema.json", encoding="utf-8"))
        pa = [b for b in inv["$defs"]["OwnerCommand"]["properties"]["payload"]["oneOf"]
              if b["properties"].get("command", {}).get("const") == "policy-apply"][0]
        args = pa["properties"]["arguments"]
        sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
        mat = json.load(open("vectors/refusal-coverage-matrix.json", encoding="utf-8"))
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:162 ...%s" % r162[r162.find("`policy-apply` REQUIRES"):r162.find("-> post-auth")].strip())
    print("RUNNERS.md:209 ...%s" % r209[r209.find("`policy-apply` REQUIRES"):].strip()[:330])
    print("SPEC-03:193    ...%s" % s193[s193.find("enforcing all"):s193.find("), `keyholder-halt`")].strip()[:900])
    print("schema OwnerCommand(policy-apply).arguments: properties=%s additionalProperties=%s"
          % (sorted(args["properties"]), args.get("additionalProperties")))
    cases = []
    for suite, doc in (("security", sec), ("matrix", mat)):
        for c in doc["cases"]:
            inp = c["inputs"]
            seqs = [(None, inp)] + [(i, st) for i, st in enumerate(inp.get("steps") or []) if isinstance(st, dict)]
            for i, x in seqs:
                cmdo = x.get("command")
                if isinstance(cmdo, dict) and cmdo.get("payload", {}).get("command") == "policy-apply":
                    exp = (c.get("expected_refusal") if i is None else x.get("want_refusal"))
                    cases.append((c.get("id") or c.get("code"), i, exp, x))
    same = 0
    print("policy-apply vectors: %d" % len(cases))
    for cid, step, exp, x in cases:
        if "paired_statement" not in x and exp not in (None, "MANIFEST_UNAVAILABLE"):
            print("   %-58s step=%s expected=%-20s (refuses before pairing; not discriminating)" % (cid, step, exp))
            same += 1
            continue
        a, b = spec03(x), runners(x)
        same += (a == b)
        print("   %-58s step=%s expected=%-20s SPEC-03 pairing->%-20s RUNNERS pairing->%s" % (cid, step, exp, a, b))
    # discriminating mutation: same body, paired statement bound to another host
    adm = [x for cid, s, e, x in cases if e is None and "paired_statement" in x][0]
    mut = copy.deepcopy(adm)
    mut["paired_statement"]["payload"]["subject"]["host_id"] = "id/station-b"
    print("host-mutated ADMIT case (config-section for id/station-b paired with policy-apply to %s): SPEC-03 -> %s ; RUNNERS -> %s"
          % (mut["command"]["payload"]["target_executor"], spec03(mut), runners(mut)))
    mut2 = copy.deepcopy(adm)
    mut2["paired_statement"]["payload"]["seq"] = 7  # different statement, same body
    print("seq-mutated ADMIT case (same body, seq 7, statement_id now stale): SPEC-03 -> %s ; RUNNERS -> %s" % (spec03(mut2), runners(mut2)))
    no_seq = "seq" not in args["properties"] and args.get("additionalProperties") is False
    discriminating = [cid for cid, s, e, x in cases if "paired_statement" in x and spec03(x) != runners(x)]
    confirmed = no_seq and spec03(mut) == "DEVICE_UNAUTHORIZED" and runners(mut) is None and not discriminating
    if confirmed:
        print("RESULT: CONFIRMED RUNNERS policy-apply equalities (body_sha256/seq/expected_config_bytes -> MANIFEST_MISMATCH) contradict SPEC-03:193 (issuer->NAME_OWNER_MISMATCH, host_id->DEVICE_UNAUTHORIZED, statement_id/body->MANIFEST_MISMATCH); no `seq` operand exists; 0/%d vectors discriminate" % len(cases))
        return 0
    print("RESULT: NOT-CONFIRMED readings agree or vectors discriminate: %s" % discriminating)
    return 1


if __name__ == "__main__":
    sys.exit(main())
