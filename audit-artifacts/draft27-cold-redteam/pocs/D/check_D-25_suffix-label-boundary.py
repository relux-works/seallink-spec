#!/usr/bin/env python3
"""D-25 quick check (Class III): `suffix` on mail/send `to` and mail/read `sender_domain` has no label
boundary; SingleAddrSpec local part allows `%` / `!` routing characters.

Observed (informational), end-to-end through the unmodified reference:
  * `to {suffix: "corp.com"}` admits `x@evilcorp.com`;
  * `sender_domain {suffix: "bank.com"}` admits a message whose server-observed sender_domain is `evilbank.com`;
  * `to {suffix: "@corp.com"}` admits `bob%evil.com@corp.com` and `evil.com!bob@corp.com` (schema-valid).
All three are exactly the normative registry semantics (registry/constraints.json suffix.match_rule
`arg.endswith(operand)`, "Exact code-point suffix match") and the normative SingleAddrSpec pattern, so a
clean-room implementation behaves identically: grant-authoring footgun / spec-guidance issue, not a
reference defect. With `@corp.com`, the SMTP envelope domain is still corp.com; any %/! relaying is the
allowed destination's own relay policy.

Defences confirmed:
  (1) label-safe operands: `@corp.com` refuses x@evilcorp.com; `.bank.com` refuses evilbank.com;
  (2) SingleAddrSpec refuses uppercase domains, multiple '@', quoted local parts (WIRE_MEMBER).

Exit 1 = defence confirmed (Class III), 0 = defence NOT confirmed (review), 2 = harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
TGT = "mailbox:id/alice:work"


def send(where: dict | None, to: str):
    fx = U.base_inv_fx()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    cap = {"action": "mail/send", "target": TGT,
           "quotas": [{"kind": "seallink/count", "max": "10", "resource": TGT, "unit": "messages", "window": "term"}]}
    if where is not None:
        cap["where"] = where
    gp["capabilities"] = [cap]
    U.reanchor_grant(fx, gp)
    body = b"Subject: q4\r\n\r\nnumbers attached"
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["action"] = "mail/send"
    ip["arguments"] = {"to": to, "subject": "q4", "body_sha256": sl.sha256(body).hex(), "size_bytes": str(len(body))}
    U.resign_invocation(fx, ip)
    fx.pop("actual_message_meta", None)
    inp = U.normalize_inputs(fx)
    v = U.verifier()
    j = U.journal(v, inp["journal"])
    r = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"], raw_body_bytes=body)
    return r.verdict, r.refusal_code


def read(where: dict, observed_sender_domain: str):
    fx = U.base_inv_fx()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{"action": "mail/read", "target": TGT, "where": where}]
    U.reanchor_grant(fx, gp)
    inp = U.normalize_inputs(fx)
    v = U.verifier()
    j = U.journal(v, inp["journal"])
    r = v.verify_invocation(inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
                            actual_message_meta={"folder": "Invoices", "sender_domain": observed_sender_domain, "size_bytes": "100"})
    return r.verdict, r.refusal_code


def main() -> int:
    lines, ok = [], True

    def chk(label, got, want, info=False):
        nonlocal ok
        good = got == want
        if not info:
            ok &= good
        lines.append(f"  [{'PASS' if good else 'FAIL'}]{' (info)' if info else ''} {label}: got={got} want={want}")

    S1, S2 = {"to": {"suffix": "corp.com"}}, {"to": {"suffix": "@corp.com"}}
    chk("to suffix 'corp.com': bob@corp.com admitted", send(S1, "bob@corp.com"), ("ADMIT", None))
    chk("to suffix 'corp.com': x@evilcorp.com admitted (code-point suffix)", send(S1, "x@evilcorp.com"), ("ADMIT", None), info=True)
    chk("reference == registry match_rule `arg.endswith(operand)`", sl.match_predicate(S1["to"], "x@evilcorp.com"), "x@evilcorp.com".endswith("corp.com"))
    chk("[defence 1] to suffix '@corp.com': x@evilcorp.com refused", send(S2, "x@evilcorp.com"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk("to suffix '@corp.com': bob%evil.com@corp.com admitted (schema allows '%')", send(S2, "bob%evil.com@corp.com"), ("ADMIT", None), info=True)
    chk("to suffix '@corp.com': evil.com!bob@corp.com admitted (schema allows '!')", send(S2, "evil.com!bob@corp.com"), ("ADMIT", None), info=True)
    for bad in ("Bob@CORP.com", "a@b@corp.com", '"a@evil"@corp.com'):
        chk(f"[defence 2] SingleAddrSpec refuses {bad!r}", send(S2, bad), ("REFUSE", "WIRE_MEMBER"))
    chk("sender_domain suffix 'bank.com': observed evilbank.com admitted", read({"sender_domain": {"suffix": "bank.com"}}, "evilbank.com"), ("ADMIT", None), info=True)
    chk("[defence 1] sender_domain suffix '.bank.com': observed evilbank.com refused",
        read({"sender_domain": {"suffix": ".bank.com"}}, "evilbank.com"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    chk("[defence 1] sender_domain eq 'bank.com': observed evilbank.com refused",
        read({"sender_domain": {"eq": "bank.com"}}, "evilbank.com"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))

    print("== D-25")
    for ln in lines:
        print(ln)
    print("  - spec: registry/constraints.json:40-46 (suffix: exact code-point, 'lowercase DNS domains, single addr-spec'),"
          " spec/SPEC-01-wire-and-crypto.md:181, schemas/profile-mail.schema.json:13-19 (SingleAddrSpec), profiles/PROFILE-mail-v1.md:77,80")
    print("  - code: tools/seallink_ref.py:3388-3389 (suffix endswith), tools/seallink_verifier.py:20131-20143 (mail/read where on server-observed sender_domain)")
    if ok:
        print("RESULT D-25: CLASS III (defended) — NOT REPRODUCED")
        return 1
    print("RESULT D-25: DEFENCE NOT CONFIRMED — REVIEW")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
