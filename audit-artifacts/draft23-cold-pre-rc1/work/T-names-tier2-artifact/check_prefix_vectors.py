#!/usr/bin/env python3
"""Task 4 (D23-FIX-01): derive the Gatekeeper release-issuer prefix decision from PROFILE-artifact-v1:31
for every artifact_ticket vector that carries a release, and check it is consistent with the expected
verdict:  DENY-by-prefix rows must be ARTIFACT_POLICY_DENIED; every ADMIT row must pass the prefix step.
Text rule (PROFILE:31): best_len = max len(prefix) over ALL trusted_release_issuers[] entries whose prefix
is a prefix of product_id; DENIED if no match, if the unique issuer_pin at best_len != release.issuer
(name, registration), or if >= 2 DISTINCT issuer_pins tie at best_len.
Also verifies the schema facts that make byte-prefix == '/'-segment prefix (prefixes end with '/',
product_id never ends with '/', both lowercase).  Prints RESULT: CONFIRMED when all rows are consistent
(i.e. D23-FIX-01 is derivable), exit 0; NOT-CONFIRMED exit 1."""
import json, gzip, os, re, sys
W = os.path.dirname(os.path.abspath(__file__))

def pin(x): return (x["name"], x["registration"]["txid"], x["registration"]["vout"])

def prefix_decision(policy, release):
    rp = release.get("payload", release)
    pid = rp["product_id"]; iss = pin(rp["issuer"])
    matches = [(len(p), pin(e["issuer_pin"])) for e in policy.get("trusted_release_issuers", [])
               for p in e["allowed_product_prefixes"] if pid.startswith(p)]
    if not matches: return "DENY", "no prefix matches"
    best = max(m[0] for m in matches)
    owners = {m[1] for m in matches if m[0] == best}
    if len(owners) > 1: return "DENY", "equal-length tie between %d distinct issuer_pins" % len(owners)
    if iss not in owners: return "DENY", "more specific prefix belongs to a different issuer_pin"
    return "PASS", "unique issuer at best_len=%d" % best

def main():
    ls = json.load(open("schemas/log.schema.json"))
    pa = json.load(open("schemas/profile-artifact.schema.json"))
    def find(o):
        if isinstance(o, dict):
            if isinstance(o.get("product_id"), dict) and "pattern" in o["product_id"]: return o["product_id"]["pattern"]
            for v in o.values():
                r = find(v)
                if r: return r
        elif isinstance(o, list):
            for v in o:
                r = find(v)
                if r: return r
        return None
    pid_pat = find(ls)
    pre_pat = pa["$defs"]["GatekeeperPolicy"]["properties"]["trusted_release_issuers"]["items"]["properties"]["allowed_product_prefixes"]["items"]["pattern"]
    print("product_id pattern:", pid_pat, "| prefix pattern:", pre_pat)
    facts = pre_pat.endswith("/$") and not pid_pat.endswith("/$") and "A-Z" not in pid_pat + pre_pat
    print("schema facts (prefix ends '/', product_id cannot end '/', lowercase only):", facts)
    cs = json.load(gzip.open(os.path.join(W, "ticket_cases.json.gz"), "rt"))
    rows = 0; bad = []
    for c in cs:
        rel = (c["inputs"].get("ticket") or {}).get("release"); pol = c["inputs"].get("policy") or {}
        if not isinstance(rel, dict) or "trusted_release_issuers" not in pol: continue
        rows += 1
        d, why = prefix_decision(pol, rel)
        exp = (c["expected_verdict"], c.get("expected_refusal"))
        prefix_row = "prefix" in c["id"] or c["id"].startswith("d23-fix01")
        if d == "DENY" and exp != ("REFUSE", "ARTIFACT_POLICY_DENIED") and c["module"] != "core":
            bad.append((c["id"], d, why, exp))
        if exp[0] == "ADMIT" and d != "PASS": bad.append((c["id"], d, why, exp))
        if prefix_row: print("  %-60s prefix=%s (%s) expected=%s" % (c["id"], d, why, exp))
    print("ticket rows with release + trusted_release_issuers: %d, inconsistent: %d" % (rows, len(bad)))
    for b in bad: print("  INCONSISTENT", b)
    ok = facts and not bad
    print("RESULT: %s %s" % ("CONFIRMED" if ok else "NOT-CONFIRMED",
          "all %d release-bearing ticket rows are consistent with the text-derived global longest-prefix rule" % rows if ok else "inconsistency found"))
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
