#!/usr/bin/env python3
"""P1-06 PoC: the closed `seallink-journal-entry/1` kind="nonce" body admits scope in {invocation, auth, assent,
owner-command, session-open} but carries no grant_id; the corpus gives semantics only to "auth" (SPEC-03:190) and
"owner-command" (SPEC-03:202, SPEC-07:75). The reference silently treats ("invocation", n) as consumed for EVERY grant
(seallink_verifier.py invocation replay check) although SPEC-06:84 scopes invocation nonces per (leaf_grant_id, nonce)
"so one grant's nonce cannot brick an unrelated grant", and never consults "assent"/"session-open" nonce entries.
Probe: canonical ADMIT invocation S3:90 + one persisted nonce{scope:"invocation"} entry for a DIFFERENT invocation_id
(no grant named) -> reference INVOKE_REPLAY; same entry with scope "auth" -> ADMIT.
Usage: poc_nonce_entry_scope_semantics_unstated.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1common as P  # noqa: E402


def main() -> None:
    inv = json.loads((P.ROOT / "schemas/invocation.schema.json").read_text())
    body = next(a for a in inv["$defs"]["JournalEntry"]["oneOf"] if a["properties"]["kind"].get("const") == "nonce")["properties"]["body"]
    print(f"  schemas/invocation.schema.json JournalEntry kind=nonce body: required={body['required']} scope.enum={body['properties']['scope']['enum']} additionalProperties={body['additionalProperties']}")
    P.quote("spec/SPEC-06-grants-and-delegation.md", "Nonce deduplication is scoped per **`(leaf_grant_id, nonce)`**", 60)
    P.quote("spec/SPEC-06-grants-and-delegation.md", "appends **ONE single atomic `reservation` journal entry** binding", 60)
    P.quote("spec/SPEC-03-identity-and-custody.md", "append the auth `nonce` entry (`scope: \"auth\"`)", 0)
    P.quote("spec/SPEC-03-identity-and-custody.md", "and `nonce` (`scope: \"owner-command\"`)", 0)
    src = (P.ROOT / "tools/seallink_verifier.py").read_text().split("\n")
    for needle in ('scope_k = body["grant_id"] if "grant_id" in body else body["scope"]',
                   'or (("invocation", inv_p["nonce"]) in journal.nonces and journal.nonces[("invocation", inv_p["nonce"])] != inv_id)',
                   'if (grant_id, sp["nonce"]) in journal.nonces or sp["nonce"] in journal.nonces:'):
        n, l = P.text_line("tools/seallink_verifier.py", needle)
        print(f"  seallink_verifier.py:{n}: {l.strip()}")
    readers = {s: [i for i, l in enumerate(src, 1) if f'("{s}", ' in l and i < 21000] for s in ("assent", "session-open")}
    print(f"  non-test reference lines reading ('assent', n) / ('session-open', n): {readers}")
    c = P.case_at("S3", 90, "d7-b01-control-owner-mailbox-admit")
    p = c["inputs"]["invocation"]["payload"]
    res = {}
    for scope in (None, "invocation", "auth"):
        cc = copy.deepcopy(c)
        if scope:
            cc["inputs"]["journal"]["initial_entries"] = [{"kind": "nonce", "body": {"scope": scope, "nonce": p["nonce"],
                                                           "invocation_id": "ab" * 32, "expires_at": p["exp"]}}]
        res[scope] = P.run_case(cc)
        print(f"  S3:90 invocation (leaf {p['proof_path'][-1]['grant_id'][:12]}..) + persisted nonce entry scope={scope!s:10s} -> {res[scope]}")
    ok = res[None] == ("ADMIT", None) and res["invocation"] == ("REFUSE", "INVOKE_REPLAY") and res["auth"] == ("ADMIT", None) \
        and not readers["assent"] and not readers["session-open"]
    P.finish(ok, "schema-valid nonce{scope:'invocation'} (no grant) is applied by the reference to every grant; 'assent'/'session-open' "
                 "entries are never consulted; the corpus states neither rule")


P.guard(main)
