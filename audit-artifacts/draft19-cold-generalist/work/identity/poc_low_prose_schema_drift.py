#!/usr/bin/env python3
"""
IDENTITY-15 (LOW, collected) — small prose <-> schema <-> registry <-> reference <-> ADR drifts in the identity /
services slice.  Each item is checked mechanically.

  L1  `transport-binding` scope key: spec/SPEC-03-identity-and-custody.md:95 defines an "else `{"transport"}`"
      branch for a missing `endpoint`, but schemas/manifest.schema.json:343 makes `endpoint` REQUIRED (dead branch).
  L2  `MigrationExportBundle`: spec/SPEC-07-services-and-portability.md:36 enumerates the closed bundle as
      `inventory`, `source_journal_pos`, `source_journal_commitment`, optional `fencing_statement`;
      schemas/invocation.schema.json:1017-1018 additionally allow `holder_assent` and `dest_accept_stmt`
      (and tools/seallink_verifier.py:15272 / :15374 read them from the bundle).
  L3  magnet SSRF parameters: spec/SPEC-03-identity-and-custody.md:168 forbids `tr=`, `ws=`, `xs=`, `as=`, `x.pe=`;
      registry/locator-schemes.json (magnet description + notes) and tools/seallink_ref.py:4452 also forbid `mt=`.
  L4  export filter: spec/SPEC-07-services-and-portability.md:30 says "collapsing `.`/`..`"; the reference refuses any
      `..` segment (tools/seallink_verifier.py:88-89).  The MUST-refuse blocklist both over-blocks ordinary holder
      data (a mail folder named `Keys`, Apple Keynote `*.key`) and under-blocks obvious key files (`id_rsa`,
      `wallet.dat`, `server.pem.bak`).
  L5  ADR drift: decisions/ADR-022-...md:32,37 still say statement `seq` anti-rollback lives outside `FencedJournal`
      (SPEC-03:102 + schema: `statement-head` journal entry); decisions/ADR-018-...md:1,17 call the top-level `nostr`
      member `link.nostr` (schemas/name-value.schema.json: `link` has no `nostr`).
  L6  `verify_auth_upgrade` ADMIT returns no `registration` / `owner_policy` (tools/seallink_verifier.py:4441-4443),
      although spec/SPEC-03-identity-and-custody.md:179 requires accounts to keep their
      `(name, registration, owner_policy)` binding (auth-challenge returns all three, :4222-4224).
  L7  schemas/card.schema.json:15,57 (+ required `seq`, `replaces`) define `operator`, `seq`, `replaces`;
      spec/SPEC-03-identity-and-custody.md:91 does not mention them.
  L8  `seallink-card/1` verification: registry/object-types.json says `auth_mechanism = manifest_sha256_pin`, but no
      vector pins a card through `manifest.sets.card`, the reference has no card-pin verifier, and the only card rule
      that is exercised (`origin_bundle.card` kind/name vs origin -> ORIGIN_UNVERIFIED, tools/seallink_verifier.py:
      5103-5112, :6565; vectors `branch-origin-card-kind-mismatch`, `d8-mk-origin-card-name-mismatch`, `d8-mk-origin-card-non-dict`) uses a bundle
      key that vectors/RUNNERS.md:87-97 ("exact canonical field names") does not list.
  L9  spec/SPEC-03-identity-and-custody.md:151 — "Revocation independence: Validated seal spends MUST be processed and
      journaled even if `seallink-manifest/1` is unavailable."  With the manifest withheld, the reference refuses
      MANIFEST_UNAVAILABLE before the presented entry's (spent) seal is evaluated and journals nothing
      (tools/seallink_verifier.py:4194-4196 precede :4198-4213); no vector covers the rule.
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

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def _read(rel: str) -> str:
    return open(os.path.join(REPO, rel), encoding="utf-8").read()


def main() -> int:
    res = {}
    spec3 = _read("spec/SPEC-03-identity-and-custody.md").splitlines()
    spec7 = _read("spec/SPEC-07-services-and-portability.md").splitlines()
    man = json.loads(_read("schemas/manifest.schema.json"))
    inv = json.loads(_read("schemas/invocation.schema.json"))

    # L1
    req = man["$defs"]["TransportBindingSubject"]["required"]
    res["L1"] = "endpoint" in req and "else `{\"transport\": s.transport}`" in spec3[94]
    print(f"L1 TransportBindingSubject.required={req}; SPEC-03:95 has an 'endpoint absent' branch: {'else' in spec3[94]}")

    # L2
    props = sorted(inv["$defs"]["MigrationExportBundle"]["properties"])
    prose_lists = all(k in spec7[35] for k in ("`inventory`", "`source_journal_pos`", "`source_journal_commitment`", "optional `fencing_statement`"))
    res["L2"] = {"holder_assent", "dest_accept_stmt"} <= set(props) and prose_lists and "holder_assent" not in spec7[35].split("carrying a canonical")[0]
    print(f"L2 MigrationExportBundle schema properties={props}; SPEC-07:36 closed list mentions holder_assent/dest_accept_stmt: "
          f"{'holder_assent' in spec7[35].split('carrying a canonical')[0]}")

    # L3
    uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&mt=https://example.org/list"
    prose_has_mt = "`mt=`" in spec3[167]
    res["L3"] = (not sl.validate_locator_uri(uri)) and not prose_has_mt
    print(f"L3 validate_locator_uri({uri[:48]}...&mt=...) = {sl.validate_locator_uri(uri)}; SPEC-03:168 lists `mt=`: {prose_has_mt}")

    # L4
    def forb(path: str, mt: str = "application/octet-stream") -> bool:
        return sv._is_forbidden_export_item({"path": path, "media_type": mt, "sha256": "0" * 64, "size_bytes": "1"})

    rows = [("docs\\..\\notes.txt", "text/plain"), ("Keys/msg-2026-001.eml", "message/rfc822"),
            ("Secrets/msg-2026-002.eml", "message/rfc822"), ("slides/q3-review.key", "application/vnd.apple.keynote"),
            ("backup/id_rsa", "application/octet-stream"), ("backup/wallet.dat", "application/octet-stream"),
            ("backup/server.pem.bak", "application/octet-stream")]
    out = {p: forb(p, m) for p, m in rows}
    for p, f in out.items():
        print(f"L4 export item {p!r:34} -> {'REFUSED (SERVICE_MIGRATION_INVALID)' if f else 'accepted'}")
    res["L4"] = (out["docs\\..\\notes.txt"] and out["Keys/msg-2026-001.eml"] and out["slides/q3-review.key"]
                 and not out["backup/id_rsa"] and not out["backup/wallet.dat"] and not out["backup/server.pem.bak"]
                 and "collapsing" in spec7[29])

    # L5
    adr22 = _read([os.path.join("decisions", f) for f in os.listdir(os.path.join(REPO, "decisions")) if f.startswith("ADR-022")][0])
    adr18 = _read([os.path.join("decisions", f) for f in os.listdir(os.path.join(REPO, "decisions")) if f.startswith("ADR-018")][0])
    nv = json.loads(_read("schemas/name-value.schema.json"))
    res["L5"] = ("outside `FencedJournal`" in adr22 and "link.nostr" in adr18 and "nostr" not in nv["properties"]["link"]["properties"]
                 and "nostr" in nv["properties"])
    print(f"L5 ADR-022 says seq cache is outside FencedJournal: {'outside `FencedJournal`' in adr22}; ADR-018 says `link.nostr`: "
          f"{'link.nostr' in adr18}; schema link members={sorted(nv['properties']['link']['properties'])}")

    # L6
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    i = copy.deepcopy(cases["d7-bnd-auth-upgrade-exact-120s-now-eq-iat-admit"]["inputs"])
    j = sv.FencedJournal.from_dict(i["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis))
    r = v.verify_auth_upgrade(i["upgrade"], i["expected_service_id"], i["expected_provisional_auth_pubkey"], sv.ChainView(i["chain"]), j,
                              i["manifests"], auth_proof=i["auth_proof"])
    i2 = copy.deepcopy(cases["d13-c2-auth-salted-bip340-audience-admit"]["inputs"])
    j2 = sv.FencedJournal.from_dict(i2["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis))
    r2 = v.verify_auth_challenge(i2["challenge"], sv.ChainView(i2["chain"]), j2, i2["service_id"], i2.get("manifests", {}),
                                 auth_proof=i2.get("auth_proof"), expected_audience=i2.get("expected_audience"))
    print(f"L6 auth-upgrade ADMIT details keys={sorted(r.details)}; named auth-challenge ADMIT details keys={sorted(r2.details)}")
    res["L6"] = r.verdict == "ADMIT" and "registration" not in r.details and r2.verdict == "ADMIT" and "registration" in r2.details

    # L7
    card = json.loads(_read("schemas/card.schema.json"))
    res["L7"] = ("operator" in card["properties"] and "replaces" in card["required"] and "seq" in card["required"]
                 and "`operator`" not in spec3[90] and "`replaces`" not in spec3[90])
    print(f"L7 card schema has operator/seq/replaces: True; SPEC-03:91 mentions `operator`/`replaces`: "
          f"{'`operator`' in spec3[90] or '`replaces`' in spec3[90]}")

    # L8
    runners_md = _read("vectors/RUNNERS.md")
    with_ob_card = [c["id"] for c in cases.values() if isinstance(c["inputs"].get("origin_bundle"), dict) and "card" in c["inputs"]["origin_bundle"]]
    with_card_pin = 0
    for c in cases.values():
        txt = json.dumps(c["inputs"])
        if '"card": {"seq"' in txt or '"card": {"sha256"' in txt:
            with_card_pin += 1
    res["L8"] = ("card" not in runners_md) and len(with_ob_card) >= 2 and with_card_pin == 0 and not hasattr(sv.Tier1Verifier, "verify_card")
    print(f"L8 RUNNERS.md mentions 'card': {'card' in runners_md}; vectors using origin_bundle.card: {with_ob_card}; "
          f"vectors with a manifest.sets.card pin: {with_card_pin}; reference has verify_card: {hasattr(sv.Tier1Verifier, 'verify_card')}")

    # L9
    sc = cases["d13-c2-auth-proof-spent-seal-refuse"]["inputs"]

    def spent_seal_run(withhold: bool) -> tuple:
        ch9 = copy.deepcopy(sc["chain"])
        mans = {} if withhold else copy.deepcopy(sc.get("manifests", {}))
        if withhold:
            ch9.get("manifests", {}).clear()
        j9 = sv.FencedJournal.from_dict(copy.deepcopy(sc["journal"]), default_chain_scope=(v.pinned_network, v.pinned_genesis))
        r9 = v.verify_auth_challenge(sc["challenge"], sv.ChainView(ch9), j9, sc["service_id"], mans, auth_proof=sc.get("auth_proof"),
                                     expected_audience=sc.get("expected_audience"))
        return r9.refusal_code, len(j9.closures)

    with_m, without_m = spent_seal_run(False), spent_seal_run(True)
    print(f"L9 spent AuthEntry seal: manifest available -> (refusal, journaled closures) = {with_m}; manifest withheld -> {without_m}")
    res["L9"] = with_m == ("SEAL_SPENT", 1) and without_m == ("MANIFEST_UNAVAILABLE", 0)

    print("summary:", res)
    if all(res.values()):
        print("CONFIRMED: 9/9 low-severity prose/schema/registry/ADR/vector drifts reproduce (L1-L9)")
        return 0
    print("NOT REPRODUCED: " + ", ".join(k for k, v_ in res.items() if not v_))
    return 1


if __name__ == "__main__":
    sys.exit(main())
