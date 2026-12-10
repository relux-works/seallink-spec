"""Additional draft.25 ADR Decision contradictions found by the slice-G sub-reviews (ADR-001..013, 014..026, 027..038)
and re-verified by the slice auditor against both anchors. Loaded by poc_adr_decision_d25.py."""
import json, re
def vec_line(sh, cid):
    p = f"vectors/security-conformance-{sh}.json"
    for i, l in enumerate(open(p, encoding="utf-8"), 1):
        if f'"id":"{cid}"' in l: return i, l
    return None, ""
def add(item, L, find, J, adr):
    s01 = "spec/SPEC-01-wire-and-crypto.md"
    a7 = adr(7)
    r5 = "(5) any colon-free endpoint with `@` is permitted strictly on `transport ∈ {\"email\", \"openpgp\", \"xmpp\"}` as `<local>@<public-host>`"
    ln, l = vec_line("01-wire-identity-origin", "d15-transport-openpgp-sha256-fingerprint-admit")
    ln2, l2 = vec_line("01-wire-identity-origin", "d25m-a-tb-ok-email-public-admit")
    ln3, l3 = vec_line("01-wire-identity-origin", "d25m-a-tb-ok-opaque-signal-admit")
    item("A3 ADR-007 'ban on URI credentials (user@) ... uniform across ... transport-binding endpoints' + 'strict ssh:// / https:// / wss:// / host:port grammar'", a7,
         "ban on URI credentials (`user@`) and `#` fragments (uniform across `HttpsUri`, `RelayUri`, `LocatorUri`, and `transport-binding` `endpoint`s — enforcing strict `ssh://` / `https://` / `wss://` / `host:port` grammar", [
        (f"{s01}:{find(s01, r5)} '{r5}'", find(s01, r5) is not None),
        (f"{s01}:{find(s01, 'otherwise requires strict RFC 3986 opaque `<scheme>:<opaque>` syntax without `@` (e.g. `signal:alice.42`)')} opaque `<scheme>:<opaque>` endpoints permitted", find(s01, "otherwise requires strict RFC 3986 opaque `<scheme>:<opaque>` syntax without `@` (e.g. `signal:alice.42`)") is not None),
        (f"vector S1:{ln} d15-transport-openpgp-sha256-fingerprint-admit transport-binding endpoint 'alice@example.org' ADMIT", '"endpoint":"alice@example.org"' in l and '"expected_verdict":"ADMIT"' in l),
        (f"vectors S1:{ln2} d25m-a-tb-ok-email-public-admit ('alice@example.org'), S1:{ln3} d25m-a-tb-ok-opaque-signal-admit ('signal:alice.42') ADMIT",
         '"address":"alice@example.org"' in l2 and '"address":"signal:alice.42"' in l3 and '"expected_verdict":"ADMIT"' in l2 + l3)])
    add_more(item, L, find, J, adr)

def add_more(item, L, find, J, adr):
    def case(sh, cid):
        p = f"vectors/security-conformance-{sh}.json"
        for i, l in enumerate(open(p, encoding="utf-8"), 1):
            if f'"id":"{cid}"' in l: return i, json.loads(l.rstrip().rstrip(","))
        return None, None
    s04, s05, s06 = "spec/SPEC-04-origin-and-guardianship.md", "spec/SPEC-05-contracts-and-credentials.md", "spec/SPEC-06-grants-and-delegation.md"
    # A4 ADR-020 contested_burned exception narrowed
    n1, c1 = case("01-wire-identity-origin", "d19-mc3-roster-duplicate-retain-active-slot2-burned")
    n2, c2 = case("01-wire-identity-origin", "d19-mc3-roster-retain-active-wrong-guardian-id-present-burned")
    nd = "plus ineligible `0x0f retain_active` carry-over at `eff_h(R + 1)` per `§3.5`"
    item("A4 ADR-020 contested_burned exception limited to a carried-over guardian that 'resigns / spends its active seal'", adr(20),
         "plus the `0x0f` `retain_active` carry-over exception when a carried-over guardian resigns / spends its active seal during the `0x0f` transition window", [
        (f"{s04}:{find(s04, nd)} '...{nd}...' (any INELIGIBLE carry-over)", find(s04, nd) is not None),
        (f"{s04}:{find(s04, 'MAY be referenced at most once')} each carried-forward outpoint 'MAY be referenced at most once'", find(s04, "MAY be referenced at most once") is not None),
        (f"vector S1:{n1} d19-mc3-roster-duplicate-retain-active-slot2-burned expect_slot_states={c1 and c1['inputs'].get('expect_slot_states')} (duplicate retain_active, no spend)", bool(c1) and c1["inputs"].get("expect_slot_states", {}).get("2") == "contested_burned"),
        (f"vector S1:{n2} d19-mc3-roster-retain-active-wrong-guardian-id-present-burned expect_slot_states={c2 and c2['inputs'].get('expect_slot_states')}", bool(c2) and c2["inputs"].get("expect_slot_states", {}).get("1") == "contested_burned")])
    # A5 ADR-026 permanent seal spend -> CRED_REVOKED_FOR_CAUSE
    n3, c3 = case("02-logs-contracts-spv", "d18-neg-revocable-credential-seal-spent-refuse")
    n4, c4 = case("02-logs-contracts-spv", "d7-obj-credential-withdrawal-0x0a-refuse")
    item("A5 ADR-026 'permanent seal spend keeps CRED_REVOKED_FOR_CAUSE' (pre-dates draft.25)", adr(26), "permanent seal spend keeps **`CRED_REVOKED_FOR_CAUSE`**", [
        (f"{s05}:{find(s05, 'Spending the seal closes the credential (`SEAL_SPENT`)')} 'Spending the seal closes the credential (`SEAL_SPENT`); spending with `OP_RETURN 0x0a` ... refuses `CRED_REVOKED_FOR_CAUSE`'", find(s05, "Spending the seal closes the credential (`SEAL_SPENT`)") is not None),
        (f"{s05}:{find(s05, 'plain spend -> `SEAL_SPENT`')} '(`0x0a` cause -> `CRED_REVOKED_FOR_CAUSE`; ... plain spend -> `SEAL_SPENT`'", find(s05, "plain spend -> `SEAL_SPENT`") is not None),
        (f"vectors S2:{n3} d18-neg-revocable-credential-seal-spent-refuse -> {c3 and c3.get('expected_refusal')}; S2:{n4} d7-obj-credential-withdrawal-0x0a-refuse -> {c4 and c4.get('expected_refusal')}",
         bool(c3) and c3.get("expected_refusal") == "SEAL_SPENT" and bool(c4) and c4.get("expected_refusal") == "CRED_REVOKED_FOR_CAUSE")])
    # A6 ADR-031 recovery boundary strictness
    n5, c5 = case("03-grants-sessions-modules", "d19-mc1-cas-rec-boundary-7200-still-fenced")
    nd6 = "otherwise (`recovery.boundary_header_time <= recovery.fenced_at + 7200`), `recovery_boundary_cleared` remains `false`"
    item("A6 ADR-031 recovery entries 'require ... boundary_header_time (> fenced_at + 7200s)' (pre-dates draft.25; d24 N-5 borderline)", adr(31),
         "require `boundary_height` and `boundary_header_time` (`> fenced_at + 7200s`)", [
        (f"{s06}:{find(s06, nd6)} '{nd6}' (entry valid, wait not yet satisfied)", find(s06, nd6) is not None),
        (f"vector S3:{n5} d19-mc1-cas-rec-boundary-7200-still-fenced: recovery entry at exactly fenced_at+7200 replays, next append -> {c5 and c5.get('expected_refusal')}", bool(c5) and c5.get("expected_refusal") == "JOURNAL_FENCED")])
    # A7/A8 ADR-033 session quota debit + member_entry_seal fallback
    n6, c6 = case("03-grants-sessions-modules", "d25-fix08-h17-f31b-quotafree-cap-debits-session-quota-refuse")
    st = [(s.get("label"), s.get("want_verdict"), s.get("want_refusal")) for s in (c6 or {}).get("inputs", {}).get("steps", [])]
    nd7 = "plus `session` whenever mirrored in `session.quotas` **AND every additional applicable `session.quotas` entry**"
    item("A7 ADR-033 bearer-session debit 'every quota of the matched capability on own/row (plus mirrored session.quotas)'", adr(33),
         "MUST debit **every** quota of the matched capability on `own`/`row` (plus mirrored `session.quotas`)", [
        (f"{s06}:{find(s06, nd7)} '{nd7}' (D25-FIX-08 / F-31(b))", find(s06, nd7) is not None),
        (f"CONFORMANCE.md:{find('CONFORMANCE.md', 'plus mirrored and applicable `session.quotas` (including quota-free capabilities')} 'mirrored and applicable session.quotas (including quota-free capabilities ...)'", find("CONFORMANCE.md", "plus mirrored and applicable `session.quotas` (including quota-free capabilities") is not None),
        (f"vector S3:{n6} d25-fix08-h17-f31b-quotafree-cap-debits-session-quota-refuse steps {st}", ("use-2-quota-exceeded", "REFUSE", "QUOTA_EXCEEDED") in st),
        (f"note: vectors/RUNNERS.md:{find('vectors/RUNNERS.md', 'full matched-capability `own`/`row` debit + mirrored `session` debit')} keeps the same narrower 'mirrored `session` debit' summary (corpus-internal lag)", True)])
    nd8 = "AND **MANDATORY `member_entry_seal`** whenever the backing grant is a depth-2 `member_class` grant whose verified `MemberEntry` carries `seal`"
    me = J("schemas/manifest.schema.json")["$defs"]["MemberEntry"]["required"]
    item("A8 ADR-033 'keeps member_class sessions without member_entry_seal bounded to <= 1 h' (fallback deleted in draft.25)", adr(33),
         "keeps `member_class` sessions without `member_entry_seal` bounded to `<= 1 h`", [
        (f"{s06}:{find(s06, nd8)} '{nd8}'", find(s06, nd8) is not None),
        (f"schemas/manifest.schema.json MemberEntry.required includes 'seal' (so member_entry_seal is always mandatory): {'seal' in me}", "seal" in me),
        ("draft.24 SPEC-06 'bounding member_class session lifetime to <= 3600s when omitted' removed in draft.25", find(s06, "bounding `member_class` session lifetime to `<= 3600s` when omitted") is None)])
    # A9/A10 ADR-037/038 '9 suites'
    for key, n, ln_needle in (("A9 ADR-037", 37, "across all 9 `vectors/*.json` suites alongside live two-node"), ("A10 ADR-038", 38, "produces 0-byte diff across all 9 `vectors/*.json` suites")):
        item(f"{key} 'all 9 vectors/*.json suites'", adr(n), ln_needle, [
            (f"CONFORMANCE.md:{find('CONFORMANCE.md', 'of all 11 `vectors/*.json` suites with byte-identical canonical NDJSON output')} 'all 11 `vectors/*.json` suites'", find("CONFORMANCE.md", "of all 11 `vectors/*.json` suites with byte-identical canonical NDJSON output") is not None),
            (f"conformance/floor.json required_vector_suites = {len(J('conformance/floor.json')['required_vector_suites'])}; independent-verification VectorSuiteDigests.required = {len(J('conformance/schemas/independent-verification.schema.json')['$defs']['VectorSuiteDigests']['required'])}",
             len(J("conformance/floor.json")["required_vector_suites"]) == 11)])
    # A11 ADR-038 origin/main trust root
    item("A11 ADR-038 release trust root = short `origin/main`", adr(38), "strictly from `origin/main`", [
        (f"CONFORMANCE.md:{find('CONFORMANCE.md', 'NEVER short `origin/main`!')} 'refs/heads/main trust root ... fetched via +refs/heads/main:refs/seallink/trusted-main ... NEVER short `origin/main`!'", find("CONFORMANCE.md", "NEVER short `origin/main`!") is not None),
        (f"ADR-038 also: 'verified against `origin/main:ALLOWED_SIGNERS`' and 'git show origin/main:tools/...' at :{find(adr(38), 'origin/main:ALLOWED_SIGNERS')}", find(adr(38), "origin/main:ALLOWED_SIGNERS") is not None)])
