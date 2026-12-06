#!/usr/bin/env python3
"""PoC T-04: the D23-FIX-01 global longest-prefix rule is defined per issuer_pin, not per policy entry;
duplicate issuer_pins in trusted_release_issuers[] are not forbidden (unlike trusted_notaries[]), so when
one pin appears in two entries with different log_id pinning, which entry's log_id governs the release
is undefined and the lifecycle-downgrade guard becomes order/reading dependent.

Anchors (verbatim fragments checked below):
  PROFILE:29 "`trusted_notaries[]` MUST NOT contain duplicate `(name, registration)` entries (`ARTIFACT_POLICY_DENIED`)"
  PROFILE:31 "accepting `release.issuer` ONLY when it matches the unique `issuer_pin` pinned at `best_len`"
  PROFILE:31 "**when a policy entry pins `log_id`, it authorizes ONLY `log_tracked` releases anchored in that `log_id`"
  PROFILE:31 "Release issuers without a pinned `log_id` authorize `eternal` `0x09` releases only"
  schema GatekeeperPolicy.trusted_release_issuers: no uniqueness constraint on issuer_pin
Scenario (operator-legitimate config): issuer X delegated 'org.example/critical/' with log_id L (log-tracked, revocable)
and 'org.example/' without log_id (legacy eternal releases); X publishes an ETERNAL release for
'org.example/critical/app' (bypassing log L revocations).
Readings: R1 'entry whose prefix matched at best_len' -> E_crit pins L -> DENIED;
          R2 'first policy entry whose issuer_pin == release.issuer' -> order dependent;
          R3 'any entry of that pin authorizes' -> E_broad authorizes eternal -> ADMIT.
CONFIRMED iff anchors hold, the schema has no pin uniqueness, 0 vectors carry duplicate pins, and readings diverge.
"""
import os, sys, json, gzip
W = os.path.dirname(os.path.abspath(__file__))
try:
    prof = open("profiles/PROFILE-artifact-v1.md").read().split("\n")
    frags = [(29, "`trusted_notaries[]` MUST NOT contain duplicate `(name, registration)` entries (`ARTIFACT_POLICY_DENIED`)"),
             (31, "accepting `release.issuer` ONLY when it matches the unique `issuer_pin` pinned at `best_len`"),
             (31, "**when a policy entry pins `log_id`, it authorizes ONLY `log_tracked` releases anchored in that `log_id`"),
             (31, "Release issuers without a pinned `log_id` authorize `eternal` `0x09` releases only")]
    aok = True
    for n, f in frags:
        ok = f in prof[n - 1]; aok &= ok; print("anchor PROFILE-artifact-v1.md:%d %s %s" % (n, "OK" if ok else "MISSING", f[:90]))
    nodup_rule_for_issuers = not any("trusted_release_issuers" in l and "duplicate" in l and "MUST NOT" in l for l in prof)
    sch = json.load(open("schemas/profile-artifact.schema.json"))["$defs"]["GatekeeperPolicy"]["properties"]["trusted_release_issuers"]
    no_unique = "uniqueItems" not in sch
    print("text forbids duplicate release issuer pins:", not nodup_rule_for_issuers, "| schema uniqueItems on trusted_release_issuers:", not no_unique)
    cs = json.load(gzip.open(os.path.join(W, "ticket_cases.json.gz"), "rt"))
    dup_vectors = sum(1 for c in cs if len({(e["issuer_pin"]["name"], e["issuer_pin"]["registration"]["txid"]) for e in (c["inputs"].get("policy") or {}).get("trusted_release_issuers", [])})
                      != len((c["inputs"].get("policy") or {}).get("trusted_release_issuers", [])))
    print("ticket vectors with duplicate release issuer pins:", dup_vectors)
    X = {"name": "id/x-rel", "registration": {"txid": "11" * 32, "vout": 0}}
    E_crit = {"issuer_pin": X, "allowed_product_prefixes": ["org.example/critical/"], "log_id": "aa" * 32}
    E_broad = {"issuer_pin": X, "allowed_product_prefixes": ["org.example/"]}
    release = {"issuer": X, "product_id": "org.example/critical/app", "lifecycle": "eternal"}
    def lifecycle_ok(entry, rel):
        return rel["lifecycle"] == "log_tracked" if "log_id" in entry else rel["lifecycle"] == "eternal"
    def decide(entries, reading):
        pid = release["product_id"]
        m = [(len(p), e) for e in entries for p in e["allowed_product_prefixes"] if pid.startswith(p)]
        best = max(l for l, _ in m)
        pins = {json.dumps(e["issuer_pin"], sort_keys=True) for l, e in m if l == best}
        if len(pins) != 1 or json.dumps(release["issuer"], sort_keys=True) not in pins: return "DENIED(prefix)"
        if reading == "R1": ent = [e for l, e in m if l == best]
        elif reading == "R2": ent = [next(e for e in entries if e["issuer_pin"] == release["issuer"])]
        else: ent = [e for e in entries if e["issuer_pin"] == release["issuer"]]
        if reading == "R3": return "ADMIT" if any(lifecycle_ok(e, release) for e in ent) else "ARTIFACT_POLICY_DENIED"
        return "ADMIT" if all(lifecycle_ok(e, release) for e in ent) else "ARTIFACT_POLICY_DENIED"
    res = {}
    for order, entries in (("crit-first", [E_crit, E_broad]), ("broad-first", [E_broad, E_crit])):
        for rd in ("R1", "R2", "R3"):
            res[(order, rd)] = decide(entries, rd)
            print("  %-11s %s -> %s" % (order, rd, res[(order, rd)]))
    outcomes = set(res.values())
    conf = aok and nodup_rule_for_issuers and no_unique and dup_vectors == 0 and outcomes == {"ADMIT", "ARTIFACT_POLICY_DENIED"}
    print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED",
          "duplicate release issuer pins are allowed and unvectored; an ETERNAL release under a log_id-pinned sub-prefix is ADMIT or ARTIFACT_POLICY_DENIED depending on entry order/reading (lifecycle-downgrade guard)"
          if conf else "no divergence"))
    sys.exit(0 if conf else 1)
except Exception as e:
    import traceback; traceback.print_exc(); print("RESULT: NOT-CONFIRMED error %r" % (e,)); sys.exit(2)
