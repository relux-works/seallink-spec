#!/usr/bin/env python3
"""PC-19 (aliases S2-H10, C2): the Tier-2 post-registration header-only bridge cannot be consumed.

Class: II. Two normative texts contradict each other. The reference follows PROFILE:68, so the
       PROFILE:59/61 bridge is dead code.
Severity: MEDIUM. Liveness only: fail-closed, no forgery, Tier-1 fallback exists. On mainnet,
       Tier-2 cannot prove any name whose latest update is more than about 1,600 AuxPoW headers
       (one 4 MiB page, PROFILE:59) behind the tip.

Claim
  PROFILE-artifact-v1 justifies header-only bridge pages because mainnet AuxPoW headers fit only
  about 1,600 per 4 MiB page while name expiry spans 36,000 blocks. The post-registration bridge mode
  (expected_cursor != null, updates == [], has_more) verifies a header run and "preserves
  next_cursor == expected_cursor". Its verified next_header_checkpoint serves "multi-page mainnet SPV
  sync".
  PROFILE:68, however, requires that if the cursor precedes the first header, that header MUST be the
  cursor's immediate successor, "even with a trusted checkpoint". The bridge never advances the cursor
  (the cursor height is the last *update*). So the page after a bridge has two options:
    * start at the bridge checkpoint, which is refused with TICKET_PROOF_INVALID; or
    * restart at cursor+1 and re-send every bridged header, which defeats the bridge.
  The reference implements PROFILE:68 literally.

  Part 1 uses real mined nc28.0 regtest AuxPoW data from conformance/traces-regtest/trace-07:
    page_1 (official)                 -> ADMIT, cursor@830, next_header_checkpoint@830
    bridge (headers 830..832, no upd)  -> ADMIT, next_cursor == cursor@830 (PROFILE:61), checkpoint@832
    page_3 = official page_2 update@832, seeded at the bridge checkpoint@832 -> REFUSE TICKET_PROOF_INVALID
    control: official page_2 (restart at cursor, headers 830..832) with the same cursor -> ADMIT
  Part 2 uses the official bridge vector d14-b08-tier2-post-fu-bridging-before-expiry-admit:
    bridge -> ADMIT; a terminal continuation seeded at its checkpoint -> REFUSE TICKET_PROOF_INVALID;
    control A: the same continuation restarted at cursor+1 -> ADMIT;
    control B (isolation probe): the identical bridge-seeded page with only the cursor linkage point
    moved to the bridge tip's parent -> ADMIT. The refusal therefore comes solely from the
    cursor-linkage rule.

Spec anchors
  profiles/PROFILE-artifact-v1.md:59  (bridge rationale: ~1600 headers per 4 MiB vs 36000-block expiry)
  profiles/PROFILE-artifact-v1.md:61  (post-registration bridge "preserves next_cursor == expected_cursor")
  profiles/PROFILE-artifact-v1.md:68  ("If the cursor precedes the first header, that header MUST be its
                                       immediate successor ... even with a trusted checkpoint")
  schemas/profile-artifact.schema.json:250-252 (next_header_checkpoint "for header-only bridging pages
                                       (updates=[]) and multi-page mainnet SPV sync under the 4 MiB page cap")
Code anchors
  tools/seallink_verifier.py:17526-17533 (cursor linkage: immediate successor, else header at cursor height)
  tools/seallink_verifier.py:17366-17372 (computed next_header_checkpoint at headers[-1])
  tools/seallink_verifier.py:17853-17866 (bridge next_cursor must equal the unchanged cursor)
  tools/seallink_verifier.py:17929-17948 (returned next_cursor keeps height/last_block_hash of the last update)

Proposed minimal fix
  Choose one rule and state it normatively.
  (a) Carry a verifier-computed bridge anchor in NameHistoryCursor, e.g.
      `bridge_tip = {height, block_hash}`, set by a verified post-registration bridge page. Then accept a
      continuation whose trusted_checkpoint/headers[0] equals that anchor, in addition to the
      immediate-successor rule. This keeps the S2-H04(a) splice closed: the anchor is
      verifier-computed and linked to last_block_hash.
  (b) Otherwise delete the post-registration bridge mode (PROFILE:61) and the "multi-page mainnet SPV
      sync" wording, and state that Tier-2 requires a Tier-1 fallback when the update-to-tip gap
      exceeds one page.
"""

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_verifier as sv  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import nc_rpc_adapter as nca  # noqa: E402,F401

ID = "PC-19"
VEC = ROOT / "vectors" / "security-conformance-02-logs-contracts-spv.json"
TRACE7 = ROOT / "conformance" / "traces-regtest" / "trace-07-tier2-spv-fixture.json"
BRIDGE_CASE = "d14-b08-tier2-post-fu-bridging-before-expiry-admit"
SCHEMA = "schemas/profile-artifact.schema.json#/$defs/"


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    sys.exit(1)


def schema_ok(defname: str, obj: object) -> None:
    err = sv.validate_against_schema(SCHEMA + defname, obj, require_jsonschema=True)
    if err is not None:
        fail(f"constructed {defname} is not schema-valid ({err})")


def verify(page: dict, eop: dict, **kw):
    """Strict-schema Tier-2 verification through the public API (inputs pre-validated against the schemas)."""
    schema_ok("Tier2NameHistoryPage", page)
    if kw.get("trusted_checkpoint") is not None:
        schema_ok("TrustedHeaderCheckpoint", kw["trusted_checkpoint"])
    if kw.get("expected_cursor") is not None:
        schema_ok("NameHistoryCursor", kw["expected_cursor"])
    v = sv.Tier1Verifier(
        pinned_network=page["network"],
        pinned_genesis=page["genesis"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=["core", "artifact-notarization"],
    )
    return v.verify_tier2_name_history_page(page, eop, **kw)


def part1_trace07() -> bool:
    t = json.loads(TRACE7.read_text(encoding="utf-8"))
    eop, tc = t["expected_final_owner_policy"], t["trusted_checkpoint"]
    hdr = {h["height"]: h for h in t["full_page"]["headers"]}
    for h in t["page_2"]["headers"]:
        hdr.setdefault(h["height"], h)

    r1 = verify(t["page_1"], eop, trusted_checkpoint=tc)
    if r1.verdict != "ADMIT":
        fail(f"trace-07 page_1 no longer admits ({r1.refusal_code})")
    nc1, nhc1 = r1.details["next_cursor"], r1.details["next_header_checkpoint"]
    print(f"[t7 page_1] ADMIT  cursor@{nc1['height']}  next_header_checkpoint@{nhc1['height']}")
    rec2 = verify(t["page_2"], eop, trusted_checkpoint=nhc1, expected_cursor=nc1)
    print(f"[t7 page_2 as recorded] {rec2.verdict} {rec2.refusal_code}")
    if rec2.verdict != "ADMIT":
        fail("trace-07 recorded 2-page flow no longer admits")

    # Bridge: post-registration header-only continuation over the next mined headers 830..832.
    bridge = copy.deepcopy(t["page_2"])
    bridge["updates"] = []
    bridge["has_more"] = True
    bridge["headers"] = [copy.deepcopy(hdr[h]) for h in (830, 831, 832)]
    bridge["next_cursor"] = copy.deepcopy(nc1)  # PROFILE:61: the bridge preserves the cursor
    rb = verify(bridge, eop, trusted_checkpoint=nhc1, expected_cursor=nc1)
    print(f"[t7 bridge 830..832] {rb.verdict} {rb.refusal_code}")
    if rb.verdict != "ADMIT":
        fail("bridge page over real mined headers did not admit")
    ncb, nhcb = rb.details["next_cursor"], rb.details["next_header_checkpoint"]
    if ncb != nc1 or nhcb["height"] != 832:
        fail("bridge did not preserve the cursor / emit checkpoint at its tip")
    print(f"[t7 bridge] next_cursor == cursor@{ncb['height']} (PROFILE:61), next_header_checkpoint@{nhcb['height']}")

    # Page 3: the genuine next update (official page_2 update@832) seeded at the bridge checkpoint.
    p3 = copy.deepcopy(t["page_2"])
    p3["headers"] = [copy.deepcopy(hdr[832])]
    r3 = verify(p3, eop, trusted_checkpoint=nhcb, expected_cursor=ncb)
    print(f"[t7 page_3 (update@832) seeded at bridge checkpoint] {r3.verdict} {r3.refusal_code}")
    # Control: identical update, cursor and owner; headers restarted at the cursor (bridge headers re-sent).
    rc = verify(t["page_2"], eop, trusted_checkpoint=nhc1, expected_cursor=ncb)
    print(f"[t7 control: same update, headers re-sent from cursor] {rc.verdict} {rc.refusal_code}")
    return (r3.verdict, r3.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID") and rc.verdict == "ADMIT"


def part2_official_bridge_vector() -> bool:
    cases = {c["id"]: c for c in json.loads(VEC.read_text(encoding="utf-8"))["cases"]}
    case = cases.get(BRIDGE_CASE)
    if case is None or case["runner"] != "tier2_name_history":
        fail(f"vector {BRIDGE_CASE} missing")
    inp = copy.deepcopy(case["inputs"])
    bridge, eop, tc0, cur = inp["page"], inp["expected_owner_policy"], inp["trusted_checkpoint"], inp["expected_cursor"]
    hs = [h["height"] for h in bridge["headers"]]
    r2 = verify(bridge, eop, trusted_checkpoint=tc0, expected_cursor=cur)
    if r2.verdict != "ADMIT":
        fail("official bridge vector no longer admits")
    nc2, nhc2 = r2.details["next_cursor"], r2.details["next_header_checkpoint"]
    if nc2 != cur or nhc2["height"] != hs[-1]:
        fail("official bridge did not preserve cursor / checkpoint at tip")
    print(f"[vec bridge {hs[0]}..{hs[-1]}] ADMIT, next_cursor == cursor@{nc2['height']}, checkpoint@{nhc2['height']}")

    p3 = copy.deepcopy(bridge)
    p3["headers"] = [copy.deepcopy(bridge["headers"][-1])]
    p3["has_more"] = False
    p3.pop("next_cursor", None)
    r3 = verify(p3, eop, trusted_checkpoint=nhc2, expected_cursor=nc2)
    print(f"[vec page_3 terminal, seeded at bridge checkpoint] {r3.verdict} {r3.refusal_code}")

    p3a = copy.deepcopy(bridge)
    p3a["has_more"] = False
    p3a.pop("next_cursor", None)
    ra = verify(p3a, eop, trusted_checkpoint=tc0, expected_cursor=nc2)
    print(f"[vec control A: restart at cursor+1, {len(p3a['headers'])} headers re-sent] {ra.verdict} {ra.refusal_code}")

    # Isolation probe: identical bridge-seeded page. Only the cursor linkage point moves to the bridge
    # tip's parent (height and hash). Everything else is unchanged.
    parent_hash = bytes.fromhex(bridge["headers"][-1]["header_hex"])[4:36][::-1].hex()
    cur_b = copy.deepcopy(nc2)
    cur_b["height"] = hs[-1] - 1
    cur_b["last_block_hash"] = parent_hash
    p3b = copy.deepcopy(p3)
    p3b["cursor_height"] = cur_b["height"]
    rb = verify(p3b, eop, trusted_checkpoint=nhc2, expected_cursor=cur_b)
    print(f"[vec control B: identical page, linkage at bridge-tip parent] {rb.verdict} {rb.refusal_code}")
    return ((r3.verdict, r3.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID")
            and ra.verdict == "ADMIT" and rb.verdict == "ADMIT")


def main() -> None:
    if not sv.jsonschema_available():
        fail("jsonschema unavailable (strict Draft 2020-12 validation required)")
    ok1 = part1_trace07()
    ok2 = part2_official_bridge_vector()
    if not (ok1 and ok2):
        fail(f"part1={ok1} part2={ok2}")
    print("[conclusion] The PROFILE:61 bridge output (unchanged cursor plus a checkpoint at the bridge tip) "
          "cannot seed the next page under PROFILE:68. Only a restart at the cursor, which re-sends the bridged "
          "headers, is accepted.")
    print(f"RESULT: CONFIRMED {ID}")
    sys.exit(0)


if __name__ == "__main__":
    main()
