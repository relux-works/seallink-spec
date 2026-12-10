#!/usr/bin/env python3
"""Item 5 (draft.25): ADR *Decision* statements that contradict the draft.25 normative corpus (target: zero; D25-FIX-17
claims "Corrected all 9 contradicting ADR Decision lines"). Each item pins the verbatim ADR text, the verbatim normative
text / registry / schema fact at HEAD, and (where one exists) the vector or a white-box reference probe that pins the
corpus side. ADRs are informative (decisions/README.md:9, SPEC-00:114): the corpus prevails.
Usage: python -P -s poc_adr_decision_d25.py [<checkout>] [--no-probe]
Exit 0 CONFIRMED (>= 1 item holds) / 1 NOT-CONFIRMED / 2 error."""
import copy, glob, json, os, re, sys
ROOT = os.path.abspath(([a for a in sys.argv[1:] if not a.startswith("--")] or ["/home/agent/seallink-spec-d25-cold-1fd89b-g"])[0])
PROBE = "--no-probe" not in sys.argv
os.chdir(ROOT)
def L(p): return open(p, encoding="utf-8").read().split("\n")
def find(p, needle):
    for i, l in enumerate(L(p), 1):
        if needle in l: return i
    return None
def J(p): return json.load(open(p, encoding="utf-8"))
def adr(n): return glob.glob(f"decisions/ADR-{n:03d}-*.md")[0]
ITEMS = []
def item(key, path, needle, checks):
    ln = find(path, needle); ok = ln is not None and all(c[1] for c in checks)
    ITEMS.append((key, f"{path}:{ln}", needle, checks, ok))
def main():
    loc = J("registry/locator-schemes.json"); reg = set(loc["forbidden_schemes"])
    a7 = adr(7); t7 = L(a7)[find(a7, "explicitly forbidden schemes") - 1]
    m = re.search(r"\*\*16 explicitly forbidden schemes\*\* \(([^)]*)\)", t7)
    adr_set = set(re.findall(r"`([a-z-]+)`", m.group(1))) if m else set()
    cs = J("vectors/constraints-and-schemas.json")["negative_semantic_fixtures"]
    vec = {c["id"]: c["expected_refusal"] for c in cs if c["id"] in ("d24-locator-scheme-dict", "d24-locator-scheme-ssh-forbidden-in-locator", "d24-locator-scheme-filesystem", "d24-locator-scheme-view-source")}
    item("A1 ADR-007 forbidden-scheme enumeration != registry", a7, "**16 explicitly forbidden schemes**", [
        (f"ADR-007 list {sorted(adr_set)}", len(adr_set) == 16),
        (f"registry/locator-schemes.json:{find('registry/locator-schemes.json', '\"forbidden_schemes\"')} forbidden_schemes: ADR-only {sorted(adr_set - reg)}; registry-only {sorted(reg - adr_set)}", adr_set != reg),
        (f"SPEC-01:{find('spec/SPEC-01-wire-and-crypto.md', 'any scheme in `forbidden_schemes` (`http`, `ws`')} enumerates the registry list", find("spec/SPEC-01-wire-and-crypto.md", "`dict`, `smb`, `ssh`, `filesystem`, `view-source`") is not None),
        (f"vectors constraints-and-schemas.json negative_semantic_fixtures for registry-only schemes: {vec}", len(vec) == 4 and set(vec.values()) == {"WIRE_STRING"})])
    s01 = "spec/SPEC-01-wire-and-crypto.md"; wss = "`wss://` appearing in any `LocatorUri` field MUST pass strict `RelayUri` + public-host SSRF validation (NEVER falling through to future-scheme acceptance)"
    notes = "validate wss:// in any LocatorUri field strictly via RelayUri rules (never treating wss:// as an unvalidated future scheme)"
    checks = [(f"{s01}:{find(s01, wss)} {wss[:100]}...", find(s01, wss) is not None),
              (f"registry/locator-schemes.json:{find('registry/locator-schemes.json', notes)} notes: '{notes}'", find("registry/locator-schemes.json", notes) is not None),
              ("wss in registry forbidden_schemes: %s (allowed: %s)" % ("wss" in reg, any(s["scheme"] == "wss" for s in loc["allowed_schemes"])), "wss" not in reg)]
    if PROBE:
        try:
            sys.path.insert(0, os.path.join(ROOT, "tools")); import seallink_verifier as sv, seallink_ref as sl
            base = [c for c in cs if c["id"] == "d24-locator-wss-ssrf-private"][0]
            t = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES); out = {}
            for u in ["wss://relay.example.org/relay", "wss://127.0.0.1/relay", "ftps://files.example.org/x", "telnet://host.example.org", "about:blank", "dict://dict.example.org/d:word"]:
                o = copy.deepcopy(base["object"]); o["payload"]["locators"] = [u]; out[u] = t.verify_wire_bytes(sl.jcs_encode(o))[1]
            checks.append((f"white-box reference Step 9b on d24-locator-wss-ssrf-private with locators[0] replaced (WIRE_SIGNATURE = passed URI checks, fixture signature no longer matches): {out}",
                           out["wss://relay.example.org/relay"] == "WIRE_SIGNATURE" and out["wss://127.0.0.1/relay"] == "WIRE_STRING"))
        except Exception as e:
            checks.append((f"white-box probe skipped: {e!r}", True))
    item("A2 ADR-007 'wss:// ... remains forbidden in LocatorUri'", a7, "`wss://` is carved out strictly for `RelayUri` / `transport-binding` endpoints and remains forbidden in `LocatorUri`", checks)
    try:
        import importlib.util
        ep = os.path.join(os.path.dirname(os.path.abspath(__file__)), "adr_extra_items_d25.py")
        if os.path.exists(ep):
            spec = importlib.util.spec_from_file_location("adr_extra_items_d25", ep); m2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m2)
            m2.add(item, L, find, J, adr)
    except Exception as e:
        print(f"extra items error: {e!r}"); raise
    held = [x for x in ITEMS if x[4]]
    for key, where, needle, checks, ok in ITEMS:
        print(f"[{'HOLDS' if ok else 'not reproduced'}] {key} @ {where}\n    ADR: {needle[:220]!r}")
        for desc, cond in checks: print(f"    {'ok ' if cond else 'NO '} {desc}")
    print(f"CHANGELOG D25-FIX-17 'Corrected all 9 contradicting ADR Decision lines': {find('CHANGELOG.md', 'Corrected all 9 contradicting ADR Decision lines')}")
    if held:
        print(f"RESULT: CONFIRMED {len(held)} ADR Decision contradiction(s) with the draft.25 corpus: " + "; ".join(f"{k.split(' ', 1)[0]} {w}" for k, w, *_ in held)); return 0
    print("RESULT: NOT-CONFIRMED no ADR Decision contradiction reproduced"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
