#!/usr/bin/env python3
"""P1-01 PoC: JournalSeed.nonces — RUNNERS.md says {"<scope>": Hex64 nonce}; the reference reads the KEY as a bare,
scope-less nonce and ignores the value. Rows S1:1212 / S1:1216 encode the replayed nonce in the key position, so they
REFUSE only under the reference's unstated reading; under the text the seed records nothing for scope "auth" and the
request is a fresh, unused auth nonce (ADMIT), which is what the Rust clean-room emits.

Single-field probes through the reference (only journal.nonces / one journal field changes per probe):
  published {nonce: digest}                  -> REFUSE AUTH_CHALLENGE_INVALID (matches vector)
  {"auth": nonce}  (RUNNERS:103 literal; the Rust report's proposed fix) -> reference ADMIT  (verdict flips)
  nonces removed                              -> ADMIT  (= how a text-literal verifier reads the published seed)
  initial_entries [nonce{scope:"auth"}]       -> REFUSE (schema-typed encoding, unambiguous under every reading)
Same contradiction on owner_command (S1:15) and invocation (S3:90): RUNNERS-literal seeds are ignored -> replay ADMIT.
Usage: poc_nonce_seed_key_semantics.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1common as P  # noqa: E402


def main() -> None:
    print("== Normative text")
    P.quote("vectors/RUNNERS.md", '`nonces`: map `{ "<scope>": Hex64 }`', 140)
    P.quote("vectors/RUNNERS.md", '`auth_nonces`: map keyed strictly by **bare `Hex64` nonce**', 60)
    P.quote("spec/SPEC-03-identity-and-custody.md", "stored nonce exists and unused with exact `purpose`", 120)
    P.quote("spec/SPEC-03-identity-and-custody.md", "append the auth `nonce` entry (`scope: \"auth\"`)", 40)
    P.quote("spec/SPEC-06-grants-and-delegation.md", "Nonce deduplication is scoped per **`(leaf_grant_id, nonce)`**", 120)
    rc = json.loads((P.ROOT / "schemas/runner-contract.schema.json").read_text())
    nschema = rc["$defs"]["JournalSeed"]["properties"]["nonces"]
    print(f"  schemas/runner-contract.schema.json JournalSeed.nonces = {json.dumps(nschema)}  (no propertyNames: key may be a scope OR a nonce)")
    print("== Reference (tools/seallink_verifier.py)")
    for needle in ('for k, v in cfg.get("nonces", {}).items():', 'j.nonces[k] = v',
                   'self.nonces[(scope_k, body["nonce"])] = body["invocation_id"]',
                   'or ("auth", nonce) in journal.nonces', 'or nonce in journal.nonces',
                   'if ("owner-command", p["nonce"]) in journal.nonces or p["nonce"] in journal.nonces:',
                   'or (inv_p["nonce"] in journal.nonces and journal.nonces[inv_p["nonce"]] != inv_id)'):
        n, l = P.text_line("tools/seallink_verifier.py", needle)
        print(f"  seallink_verifier.py:{n}: {l.strip()}")
    print("  -> seed keys are stored as bare strings; live entries as (scope, nonce) tuples; auth/owner/invocation/session")
    print("     checks look up the BARE nonce as a key (scope-less, matched in every scope); the seed value is never read")
    print("     except as the invocation_id idempotency comparator. A RUNNERS-literal {\"auth\": n} key is never matched.")

    rows = {}
    ok = True
    print("== Disputed rows: published vs single-field variants")
    for line, cid, kind in ((1212, "d25m-d-ac-nonce-in-journal-nonces-refuse", "challenge"),
                            (1216, "d25m-d-au-nonce-in-journal-refuse", "upgrade")):
        c = P.case_at("S1", line, cid)
        j0 = c["inputs"]["journal"]
        pl = c["inputs"][kind]["payload"]
        n = pl["nonce"]
        (k0, v0), = j0["nonces"].items()
        print(f"S1:{line} {cid}: expected {c['expected_verdict']}/{c['expected_refusal']}")
        print(f"   request nonce {n[:16]}..; journal.nonces = {{{k0[:16]}..: {v0[:16]}..}} (key==request nonce: {k0 == n}; value==nonce: {v0 == n});"
              f" auth_nonces[nonce].used = {j0['auth_nonces'][n].get('used')}")

        def variant(label, mut):
            cc = copy.deepcopy(c)
            mut(cc["inputs"]["journal"])
            r = P.run_case(cc)
            print(f"   {label:68s} -> {r}")
            return r

        def ie(scope):
            def m(j):
                j.pop("nonces")
                j["initial_entries"] = [{"kind": "nonce", "body": {"scope": scope, "nonce": n, "invocation_id": "cd" * 32,
                                                                   "expires_at": pl["expires_at"]}}]
            return m

        r = {
            "pub": variant("published {nonce: digest}", lambda j: None),
            "auth": variant('{"auth": nonce}            [RUNNERS:103 literal = Rust fix]', lambda j: j.__setitem__("nonces", {"auth": n})),
            "none": variant("nonces removed             [text-literal view of published seed]", lambda j: j.pop("nonces")),
            "val": variant("{<other 64-hex scope>: nonce}  [nonce as value, other scope]", lambda j: j.__setitem__("nonces", {"ab" * 32: n})),
            "oc": variant('{"owner-command": nonce}   [nonce spent in another scope]', lambda j: j.__setitem__("nonces", {"owner-command": n})),
            "used": variant("auth_nonces[n].used=true, nonces removed", lambda j: (j.pop("nonces"), j["auth_nonces"][n].__setitem__("used", True))),
            "ie_auth": variant('initial_entries [nonce{scope:"auth"}], nonces removed', ie("auth")),
            "ie_inv": variant('initial_entries [nonce{scope:"invocation"}] (other scope)', ie("invocation")),
        }
        rows[line] = r
        ok &= r["pub"] == ("REFUSE", "AUTH_CHALLENGE_INVALID") and r["auth"] == ("ADMIT", None) and r["none"] == ("ADMIT", None) \
            and r["ie_auth"] == ("REFUSE", "AUTH_CHALLENGE_INVALID")

    print("== Same seed contradiction on other nonce consumers (no canonical row seeds these; outcome-changing)")
    c = P.case_at("S1", 15, "owner-command-ed25519-admit")
    n = c["inputs"]["command"]["payload"]["nonce"]
    for label, seed in (('owner_command S1:15 published', None), ('  nonces={"owner-command": nonce} [RUNNERS literal]', {"owner-command": n}),
                        ('  nonces={nonce: <hex64>}        [reference reading]', {n: "ab" * 32})):
        cc = copy.deepcopy(c)
        if seed is not None:
            cc["inputs"]["journal"]["nonces"] = seed
        r = P.run_case(cc)
        print(f"   {label:68s} -> {r}")
        if "RUNNERS literal" in label:
            ok &= r == ("ADMIT", None)
    import seallink_ref as sl
    c = P.case_at("S3", 90, "d7-b01-control-owner-mailbox-admit")
    p = c["inputs"]["invocation"]["payload"]
    n, leaf, iid = p["nonce"], p["proof_path"][-1]["grant_id"], sl.object_id(p)
    for label, seed in (("invocation S3:90 published", None), ("  nonces={leaf_grant_id: nonce} [RUNNERS literal]", {leaf: n}),
                        ("  nonces={nonce: <other inv id>} [reference reading]", {n: "ab" * 32}),
                        ("  nonces={nonce: <this inv id>}  [reference reading, idempotent]", {n: iid})):
        cc = copy.deepcopy(c)
        if seed is not None:
            cc["inputs"]["journal"]["nonces"] = seed
        r = P.run_case(cc)
        print(f"   {label:68s} -> {r}")
        if "RUNNERS literal" in label:
            ok &= r == ("ADMIT", None)
    print("== Seeded-`nonces` census (all 3 shards): rows that seed journal.nonces")
    census = []
    for tag in ("S1", "S2", "S3"):
        for line, cc in P.all_cases(tag):
            j = cc.get("inputs", {}).get("journal")
            if isinstance(j, dict) and j.get("nonces"):
                census.append(f"{tag}:{line} {cc['id']} ({cc['runner']}, {cc['expected_verdict']}/{cc['expected_refusal']})")
    for s in census:
        print("   " + s)
    P.finish(ok, "S1:1212/S1:1216 REFUSE only because the reference reads JournalSeed.nonces KEYS as scope-less bare nonces; "
                 "with the RUNNERS:103 encoding {\"auth\": nonce} the reference ADMITs both (and owner_command/invocation replays), "
                 f"so the text and the reference disagree on the only {len(census)} rows that seed `nonces`")


P.guard(main)
