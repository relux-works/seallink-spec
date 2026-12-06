#!/usr/bin/env python3
"""PoC B: policy-apply pairing checks — SPEC-03:193 / RUNNERS §3.3+§4.3 vs discriminating negative vectors.

SPEC-03:193 and RUNNERS (draft.22) agree on the checks:
  (1) paired.payload.issuer == trust_root_pin                     -> NAME_OWNER_MISMATCH
  (2) paired.payload.subject.host_id == cmd.payload.target_executor -> DEVICE_UNAUTHORIZED
  (3a) paired.payload.statement_kind == "config-section"          -> MANIFEST_MISMATCH
  (3b) object_id(paired.payload) == cmd.payload.arguments.statement_id -> MANIFEST_MISMATCH
  (3c) paired.payload.body_sha256 == arguments.config_sha256       -> MANIFEST_MISMATCH
  (3d) SHA256(config bytes / UTF8(expected_config_bytes)) == arguments.config_sha256 -> MANIFEST_MISMATCH
  (4) paired statement omitted                                     -> MANIFEST_UNAVAILABLE
A vector discriminates check X iff exactly X fails at predicate level and the vector pins X's code.
Predicate level only (signatures are not re-verified); object_id = SHA256(JCS(payload)) per SPEC-01 SL-WIRE-011.
CONFIRMED iff at least one normative check has no discriminating vector.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

CODES = {"1": "NAME_OWNER_MISMATCH", "2": "DEVICE_UNAUTHORIZED", "3a": "MANIFEST_MISMATCH", "3b": "MANIFEST_MISMATCH",
         "3c": "MANIFEST_MISMATCH", "3d": "MANIFEST_MISMATCH", "4": "MANIFEST_UNAVAILABLE"}


def failing(inp):
    cmd = inp["command"]["payload"]
    a = cmd.get("arguments", {})
    ps = inp.get("paired_statement")
    if not isinstance(ps, dict):
        return ["4"]
    p = ps["payload"]
    f = []
    if p.get("issuer") != inp.get("trust_root_pin"):
        f.append("1")
    if p.get("subject", {}).get("host_id") != cmd.get("target_executor"):
        f.append("2")
    if p.get("statement_kind") != "config-section":
        f.append("3a")
    if B.object_id(p) != a.get("statement_id"):
        f.append("3b")
    if p.get("body_sha256") != a.get("config_sha256"):
        f.append("3c")
    ecb = inp.get("expected_config_bytes")
    if ecb is not None and hashlib.sha256(ecb.encode("utf-8")).hexdigest() != a.get("config_sha256"):
        f.append("3d")
    return f


def main():
    try:
        s03 = open("spec/SPEC-03-identity-and-custody.md", encoding="utf-8").read().splitlines()
        L = B.runners_lines()
        l193 = s03[192]
        assert "(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`]" in l193
        assert "`object_id(config_stmt.payload) == cmd.payload.arguments.statement_id`" in l193
        assert "`SHA256(config_bytes) == cmd.payload.arguments.config_sha256`" in l193
        l213 = L[B.find_line("| `owner_command` | Both |", L) - 1]
        assert "optional `SHA256(UTF8(expected_config_bytes)) == arguments.config_sha256` -> `MANIFEST_MISMATCH`" in l213
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    print("SPEC-03:193 ...enforcing all three exact equalities: (1) issuer==trust_root_pin [NAME_OWNER_MISMATCH], (2) "
          "subject.host_id==target_executor [DEVICE_UNAUTHORIZED], (3) statement_kind==config-section, object_id(config_stmt.payload)"
          "==arguments.statement_id, AND body_sha256==arguments.config_sha256 -- plus SHA256(config_bytes)==config_sha256 ... MANIFEST_MISMATCH")
    vecs = []
    for suite, cases in (("security", sec), ("matrix", mat)):
        for c in cases:
            inp = c["inputs"]
            seq = [(None, inp)] + [(i, s) for i, s in enumerate(inp.get("steps") or []) if isinstance(s, dict)]
            for i, x in seq:
                cmd = x.get("command")
                if isinstance(cmd, dict) and cmd.get("payload", {}).get("command") == "policy-apply":
                    exp = c["expected_refusal"] if i is None else x.get("want_refusal")
                    vecs.append((c.get("id") or c.get("code"), i, exp, x))
    disc = {k: [] for k in CODES}
    print("policy-apply vectors: %d" % len(vecs))
    for cid, step, exp, x in vecs:
        f = failing(x)
        tag = ""
        if len(f) == 1 and exp == CODES[f[0]]:
            disc[f[0]].append(cid)
            tag = "discriminates (%s)" % f[0]
        elif not f and exp is None:
            tag = "positive control"
        else:
            tag = "refuses before pairing / not discriminating"
        print("  %-60s step=%s expected=%-22s failing=%-10s %s" % (cid, step, exp, f, tag))
    used_ecb = sum(1 for _, _, _, x in vecs if "expected_config_bytes" in x)
    used_psdp = sum(1 for _, _, _, x in vecs if "paired_statement_device_proof" in x)
    print("vectors supplying expected_config_bytes: %d ; paired_statement_device_proof: %d" % (used_ecb, used_psdp))
    for k in CODES:
        print("  check (%s) -> %-22s discriminating vectors: %s" % (k, CODES[k], disc[k] or "NONE"))
    missing = [k for k in CODES if not disc[k]]
    if missing:
        print("RESULT: CONFIRMED %d/%d normative policy-apply checks have no discriminating vector: %s (draft.22 adds negatives only "
              "for (1),(2),(3c))" % (len(missing), len(CODES), ["(%s)" % m for m in missing]))
        return 0
    print("RESULT: NOT-CONFIRMED every check has a discriminating vector")
    return 1


if __name__ == "__main__":
    sys.exit(main())
