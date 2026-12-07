#!/usr/bin/env python3
"""G-01 PoC: ADR *Decision* statements that contradict the draft.24 normative corpus / vectors (target: zero;
D24-FIX-17 claims 'Fixed all contradicting ADR Decision lines'). Each item pins (a) the verbatim ADR text,
(b) the verbatim normative text or registry/schema/vector fact at HEAD, (c) the draft.23 state of the normative
side via `git show 945e99c:`. Clean-room: only ADRs, corpus files, vectors. Deterministic, offline.
Exit 0 CONFIRMED (>=1 item holds) / 1 NOT-CONFIRMED / 2 error."""
import json, re, subprocess, sys
def L(p, rev=None):
    t = subprocess.run(["git", "show", f"{rev}:{p}"], capture_output=True, text=True).stdout if rev else open(p, encoding="utf-8").read()
    return t.split("\n")
def find(p, needle, rev=None):
    for i, l in enumerate(L(p, rev), 1):
        if needle in l: return i
    return None
def vec_case(path, cid):
    for line in open(path, encoding="utf-8"):
        if f'"id":"{cid}"' in line or f'"id": "{cid}"' in line:
            m = re.search(r'"expected_refusal":\s*("?[A-Z_]*"?|null)', line); v = re.search(r'"expected_verdict":\s*"([A-Z_]+)"', line)
            return (v.group(1) if v else None), (m.group(1).strip('"') if m else None)
    return None, None
def jcase(path, cid):
    d = json.load(open(path, encoding="utf-8")); hit = []
    def w(o):
        if isinstance(o, dict):
            if o.get("id") == cid: hit.append(o)
            for v in o.values(): w(v)
        elif isinstance(o, list):
            for v in o: w(v)
    w(d); return hit[0] if hit else None
ITEMS = []
def item(key, adr, adr_needle, checks):
    ln = find(adr, adr_needle); ok = ln is not None and all(c[1] for c in checks)
    ITEMS.append((key, f"{adr}:{ln}", adr_needle, checks, ok))
def main():
    A007 = "decisions/ADR-007-availability-only-transport-and-ssrf-safe-locators.md"
    A023 = "decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md"
    A026 = "decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md"
    A027 = "decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md"
    loc = json.load(open("registry/locator-schemes.json")); loc23 = json.loads("\n".join(L("registry/locator-schemes.json", "945e99c")))
    item("D1 forbidden-scheme count", A007, "12 explicitly forbidden schemes", [
        (f"registry/locator-schemes.json forbidden_schemes = {len(loc['forbidden_schemes'])} (draft.23: {len(loc23['forbidden_schemes'])}; added {sorted(set(loc['forbidden_schemes']) - set(loc23['forbidden_schemes']))})", len(loc["forbidden_schemes"]) != 12)])
    s01 = "spec/SPEC-01-wire-and-crypto.md"; wss = "`wss://` appearing in any `LocatorUri` field MUST pass strict `RelayUri` + public-host SSRF validation (NEVER falling through to future-scheme acceptance)"
    c = jcase("vectors/constraints-and-schemas.json", "d24-locator-wss-ssrf-private")
    item("D2 'unrecognized non-forbidden schemes pass' vs wss:// LocatorUri rule", A007, "unrecognized non-forbidden RFC 3986 schemes pass wire validation without auto-fetch", [
        (f"{s01}:{find(s01, wss)} {wss[:90]}...", find(s01, wss) is not None),
        (f"wss in allowed_schemes={any(s['scheme']=='wss' for s in loc['allowed_schemes'])}, in forbidden={'wss' in loc['forbidden_schemes']}", (not any(s['scheme'] == 'wss' for s in loc['allowed_schemes'])) and 'wss' not in loc['forbidden_schemes']),
        (f"vector constraints-and-schemas.json d24-locator-wss-ssrf-private expects {c and c.get('expected_refusal')}", bool(c) and c.get("expected_refusal") == "WIRE_STRING"),
        (f"draft.23 SPEC-01 had the LocatorUri wss rule: {find(s01, wss, '945e99c') is not None}", find(s01, wss, "945e99c") is None)])
    s02 = "spec/SPEC-02-ledger-and-names.md"; prec = "NEVER refusing `CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID` even when `h_c < registration_height <= current_h_seg`"
    v, r = vec_case("vectors/security-conformance.json", "d24-fix07-f13-0x0b-hc-lt-regh-post-break-inert-admit")
    common = [(f"{s02}:{find(s02, prec)} '...{prec}'", find(s02, prec) is not None),
              (f"vector security-conformance.json d24-fix07-f13-0x0b-hc-lt-regh-post-break-inert-admit -> {v} {r}", v == "ADMIT")]
    item("D3 0x0b height bounds without post-break inertness precedence", A023,
         "Verifiers accept `0x0b` strictly when **`registration_height <= h_c <= confirmed_height`**; out-of-range `0x0b` frames refuse forward-only (`CHAIN_FRAME_INVALID`; Tier-2 `TICKET_PROOF_INVALID`)", common)
    item("D4 Tier-2 cursor '0x0b enforces registration_height <= h_c <= update_height'", A027, "so `0x0b` enforces `registration_height <= h_c <= update_height`", common)
    tea = json.load(open("schemas/log.schema.json"))["$defs"]["TrustedEpochAnchor"]["required"]
    tea23 = json.loads("\n".join(L("schemas/log.schema.json", "945e99c")))["$defs"]["TrustedEpochAnchor"]["required"]
    s05 = "spec/SPEC-05-contracts-and-credentials.md"; req = "closed `TrustedEpochAnchor` schema (including required `checkpoints_root` and `log_root_height`)"
    item("D5 TrustedEpochAnchor '10 required closed fields'", A026, "carrying the 10 required closed fields (`log_id`, `root_log_id`, `seq`, `terminal`, `issuer_name`, `issuer_registration`, `genesis_seal_outpoint`, `checkpoint_state_id`, `checkpoint_txid`, `denials_root`)", [
        (f"schemas/log.schema.json TrustedEpochAnchor.required = {len(tea)} (draft.23: {len(tea23)}; added {sorted(set(tea) - set(tea23))})", len(tea) == 12 and len(tea23) == 10),
        (f"{s05}:{find(s05, req)} '{req}'", find(s05, req) is not None)])
    EXTRA = []
    try:
        import importlib.util, os
        extra_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "adr_extra_items.py")
        if os.path.exists(extra_path):
            spec = importlib.util.spec_from_file_location("adr_extra_items", extra_path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
            m.add(item, L, find, vec_case, jcase)
    except Exception as e:
        print(f"extra items error: {e}"); raise
    held = [x for x in ITEMS if x[4]]
    for key, where, needle, checks, ok in ITEMS:
        print(f"[{'HOLDS' if ok else 'not reproduced'}] {key} @ {where}\n    ADR: {needle[:200]!r}")
        for desc, cond in checks: print(f"    {'ok ' if cond else 'NO '} {desc}")
    ch = "\n".join(L("CHANGELOG.md"))
    print(f"CHANGELOG D24-FIX-17 'Fixed all contradicting ADR *Decision* lines': {'Fixed all contradicting ADR *Decision* lines' in ch}")
    if held:
        print(f"RESULT: CONFIRMED {len(held)} ADR Decision-section contradiction(s) with the draft.24 corpus: " + "; ".join(f"{k.split(' ',1)[0]} {w}" for k, w, *_ in held))
        return 0
    print("RESULT: NOT-CONFIRMED no ADR Decision contradiction reproduced"); return 1
if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        import traceback; traceback.print_exc(); print(f"RESULT: NOT-CONFIRMED error: {e}"); sys.exit(2)
