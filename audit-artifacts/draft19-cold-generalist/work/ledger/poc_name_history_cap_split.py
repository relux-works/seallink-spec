#!/usr/bin/env python3
"""
LEDGER-03 — `max_name_history_entries = 16384` is declared a "normative consensus parameter" but is not a
consensus rule: Tier-2 does not enforce it, its counting rule is undefined, prose calls it both "NOT an
operator-divergent constructor knob" and "configurable", and the published runner uses a different default.

CITATIONS
  * spec/SPEC-02-ledger-and-names.md:38   "max_name_history_entries (normative consensus parameter = 16384 ... NOT an
                                            operator-divergent constructor knob!)"
  * spec/SPEC-02-ledger-and-names.md:312  "Verifiers MUST enforce a configurable maximum step bound when walking a
                                            name's update chain"
  * spec/SPEC-03-identity-and-custody.md:44 "walks the name's confirmed update chain back to issuer.registration
                                            (bounded by consensus profile.max_name_history_entries = 16384 ...)"
                                            -> no statement of WHAT is counted (whole lineage? entries up to at_height?)
  * tools/seallink_verifier.py:2964       `len(updates) > self.max_history_steps` on the WHOLE lineage, before the
                                            at_height target is selected -> retroactive for every historical lookup
  * tools/seallink_verifier.py:1719,1766  `max_history_steps` constructor knob
  * tools/seallink_verifier.py:10821-11238 verify_tier2_name_history_page: no reference to the cap at all;
    schemas/profile-artifact.schema.json  `NameHistoryCursor` carries no entry counter, so the paginated Tier-2 walk
                                            cannot enforce it across pages
  * vectors/RUNNERS.md:40                 default "Max name-history walk entries | profile.max_name_history_entries | 16384"
  * vectors/RUNNERS.md:155                `name_resolve` optional input `max_history_steps` (no default stated there)
  * tools/build_security_suite.py:76      `max_history_steps=inp.get("max_history_steps", 4096)`  (published runner)
  * vectors/security-conformance.json     largest published lineage has 13 updates; only cap vector uses the cap 2

SCENARIO
  1. Tier-1 default verifier: lineage with 16384 entries ADMITs, 16385 entries refuses NAME_HISTORY_UNAVAILABLE —
     including a historical lookup at the height of the 2nd entry (16383 later updates retroactively kill it).
  2. Same LedgerBindingProfile cap (lowered to 2 only to keep the Tier-2 fixture small): Tier-1 refuses a 3-entry
     lineage, Tier-2 SPV page verification of the same 3-entry lineage ADMITs.
  3. A 4097-entry lineage: ADMIT with the verifier built from RUNNERS.md defaults, NAME_HISTORY_UNAVAILABLE through
     the published runner `execute_security_case` (default 4096).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_draft11_suite as bd11  # noqa: E402
import build_draft13_suite as bd13  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
h32 = lambda s: sl.sha256(("ledger-poc:" + s).encode()).hex()  # noqa: E731


def base_chain(tip: int, network: str = "main") -> dict:
    th, now = h32(f"tip-{tip}"), 1795220700
    return {"network": network, "genesis": GEN_MAIN, "tip_height": tip, "tip_hash": th, "tip_header_time": now - 10, "tip_median_time_past": now - 3000,
            "tip_first_sight": now - 5, "now": now, "clock_watermark": now - 1000, "clock_source": "operational_persisted", "in_ibd": False,
            "txindex": True, "node_reachable": True, "best_header_height": tip,
            "observation_bracket": {"consistent": True, "start": {"hash": th, "height": tip}, "end": {"hash": th, "height": tip}},
            "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip, "hash_at_tip": th}],
            "blocks": {th: tip}, "block_times": {}, "txs": {}, "names": {}, "name_registrations": {}}


PK = sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:cap"))
POL = {"kind": "key", "pk": PK}
NAME = "id/cap"
REG = {"txid": h32("cap-reg"), "vout": 0}


def lineage_chain(n_updates: int, tip: int = 730000) -> dict:
    ch = base_chain(tip)
    rec = sv.make_name_history(NAME, REG, POL, {}, first_height=700000, update_height=700001,
                               extra_updates=[{"txid": h32(f"cap-u{i}"), "confirmed_height": 700002 + i, "value": {}} for i in range(n_updates - 2)])
    assert len(rec["updates"]) == n_updates
    for u in rec["updates"]:
        u["block_hash"] = h32(f"blk-{u['confirmed_height']}")
        ch["blocks"][u["block_hash"]] = u["confirmed_height"]
    ch["names"][NAME] = rec
    return ch


def main() -> int:
    ok = True

    # ---- 0. static facts -------------------------------------------------------------------------------------
    spec02 = (ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text().splitlines()
    runner_src = (ROOT / "tools" / "build_security_suite.py").read_text().splitlines()
    runners_md = (ROOT / "vectors" / "RUNNERS.md").read_text().splitlines()
    l38 = "NOT an operator-divergent constructor knob" in spec02[37]
    l312 = "configurable maximum step bound" in spec02[311]
    l76 = re.search(r'max_history_steps=inp\.get\("max_history_steps", (\d+)\)', runner_src[75])
    l42 = "Max name-history walk entries" in runners_md[39] and "`profile.max_name_history_entries`" in runners_md[39] and "`16384`" in runners_md[39]
    cursor_props = sorted(json.loads((ROOT / "schemas" / "profile-artifact.schema.json").read_text())["$defs"]["NameHistoryCursor"]["properties"])
    vsrc = (ROOT / "tools" / "seallink_verifier.py").read_text().splitlines()
    t2_body = "\n".join(vsrc[10820:11238])
    t2_mentions = [w for w in ("max_history_steps", "max_name_history_entries") if w in t2_body]
    print("[0] SPEC-02:38  says 'NOT an operator-divergent constructor knob':", l38)
    print("[0] SPEC-02:312 says 'configurable maximum step bound':", l312)
    print("[0] RUNNERS.md:40 default = profile.max_name_history_entries 16384:", l42, "| build_security_suite.py:76 runner default =", l76.group(1) if l76 else None)
    print("[0] Tier-2 NameHistoryCursor properties:", cursor_props, "| cap referenced inside verify_tier2_name_history_page:", t2_mentions or "nowhere")
    ok &= l38 and l312 and l42 and bool(l76) and l76.group(1) == "4096" and not t2_mentions and not any("count" in p for p in cursor_props)

    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]
    longest = max((len(l.get("updates") or []) for c in cases for l in ((c["inputs"].get("chain") or {}).get("names") or {}).values() if isinstance(l, dict)), default=0)
    capped = [(c["id"], c["inputs"]["max_history_steps"]) for c in cases if "max_history_steps" in c["inputs"]]
    print(f"[0] longest lineage in the {len(cases)} published security cases: {longest} updates; cases that set the cap: {capped}")
    ok &= longest < 4096

    # ---- 1. Tier-1 at the cap: retroactive for historical lookups ----------------------------------------------
    v = sv.Tier1Verifier()
    print(f"[1] Tier1Verifier() default max_history_steps = {v.max_history_steps}")
    res1 = {}
    for n in (16384, 16385):
        t0 = time.time()
        cv = sv.ChainView(lineage_chain(n))
        assert v.check_chain_observation(cv) is None
        _, e_live = v.resolve_name(NAME, cv, expected_owner_policy=POL, expected_registration=REG)
        _, e_hist = v.resolve_name(NAME, cv, expected_owner_policy=POL, expected_registration=REG, at_height=700001)
        res1[n] = (e_live, e_hist)
        print(f"    len(updates)={n}: live -> {e_live or 'ADMIT'}; historical at_height=700001 (state after the 2nd entry) -> {e_hist or 'ADMIT'}   [{time.time() - t0:.1f}s]")
    ok &= res1[16384] == (None, None) and res1[16385] == ("NAME_HISTORY_UNAVAILABLE", "NAME_HISTORY_UNAVAILABLE")

    # ---- 2. Tier-1 vs Tier-2 under the same profile cap ---------------------------------------------------------
    prof = sv.LedgerBindingProfile(network="regtest", is_regtest=True, name_expiry_blocks=30, voluntary_rebind_max_delay_blocks=35000, max_name_history_entries=2)
    v2 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=GEN_MAIN, enabled_modules=["core", "artifact-notarization"], extra_binding_profiles={"regtest": prof})
    sk = sl.deterministic_privkey("ledger-poc:t2cap")
    pol_t2 = {"kind": "key", "pk": sl.compressed_pubkey(sk)}
    name_t2 = "id/t2-cap"
    pair, hdr0, reg_t2 = bd11._build_same_block_chained_spv_pair("lp-cap", pol_t2, sk, name_t2, "{}", "{}", block_height=750010, high_s_second=False)
    pr3, hdr1 = bd11._build_synthetic_spv_proof("lp-cap3", pol_t2, [sk], name_t2, "{}", block_height=750011, block_time=1795220600,
                                                prev_raw_override=bytes.fromhex(pair[1]["tx_hex"]), prev_block_hash_le=sl.dsha256(hdr0))
    page = bd13._mk_t2_page(name_t2, [pair[0], pair[1], pr3], registration=reg_t2,
                            headers=[{"header_hex": hdr0.hex(), "height": 750010}, {"header_hex": hdr1.hex(), "height": 750011}], has_more=False)
    r_t2 = v2.verify_tier2_name_history_page(page, pol_t2)
    ch = base_chain(750011, network="regtest")
    rec = sv.make_name_history(name_t2, reg_t2, pol_t2, {}, first_height=750010, update_height=750010, extra_updates=[{"txid": h32("t2cap-u3"), "confirmed_height": 750011, "value": {}}])
    bh0 = h32("t2cap-b0")
    ch["blocks"][bh0] = 750010
    for u in rec["updates"]:
        u["block_hash"] = bh0 if u["confirmed_height"] == 750010 else ch["tip_hash"]
    ch["names"][name_t2] = rec
    cv2 = sv.ChainView(ch)
    assert v2.check_chain_observation(cv2) is None
    _, e_t1 = v2.resolve_name(name_t2, cv2, expected_owner_policy=pol_t2, expected_registration=reg_t2)
    print(f"[2] same verifier, LedgerBindingProfile.max_name_history_entries = {v2.binding_profile.max_name_history_entries}, lineage of 3 entries:")
    print(f"    Tier-1 resolve_name -> {e_t1 or 'ADMIT'} | Tier-2 verify_tier2_name_history_page -> {r_t2.verdict} {r_t2.refusal_code or ''} (verified_updates={len((r_t2.details or {}).get('verified_updates', []))})")
    ok &= e_t1 == "NAME_HISTORY_UNAVAILABLE" and r_t2.verdict == "ADMIT"

    # ---- 3. RUNNERS.md default (16384) vs published runner default (4096) ---------------------------------------
    ch3 = lineage_chain(4097)
    cv3 = sv.ChainView(ch3)
    _, e_doc = sv.Tier1Verifier().resolve_name(NAME, cv3)
    case = {"id": "poc-4097", "runner": "name_resolve", "module": "core", "inputs": {"chain": ch3, "name": NAME}}
    r_run = bss.execute_security_case(case)
    print(f"[3] 4097-entry lineage: verifier with RUNNERS.md §2 defaults -> {e_doc or 'ADMIT'} | published runner execute_security_case -> {r_run}")
    ok &= e_doc is None and r_run == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")

    if ok:
        print("CONFIRMED: the 'consensus' name-history cap is enforced only by Tier-1 (retroactively, over the whole lineage), ignored by Tier-2 SPV (Tier-1 REFUSE vs Tier-2 ADMIT on the same lineage), described as both non-configurable and configurable, and the published runner default (4096) contradicts RUNNERS.md (16384)")
        return 0
    print("NOT REPRODUCED: at least one sub-check failed (see lines above)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
