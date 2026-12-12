#!/usr/bin/env python3
"""PC-13 (aliases S2-H19, C5): Tier-2 `entries_seen` lower bound, `1 <= entries_seen` vs a historical cursor with `entries_seen == 0`.

Class: II. The normative texts contradict each other. The reference and the schema follow PROFILE:68.
       A literal PROFILE:53 implementation refuses earlier, with a different code.
Severity: LOW. Both readings end in a refusal. Only the stage and the refusal code differ:
       TICKET_PROOF_INVALID on page 1 vs NAME_HISTORY_UNAVAILABLE on the terminal page. The two codes
       differ in registry retryability, so callers can diverge (retry vs give up). No admission difference.

Claim
  PROFILE:53 says the cumulative entries_seen carried across pages in NameHistoryCursor "MUST satisfy
  1 <= entries_seen <= 16,384". PROFILE:68 says "A historical cursor has entries_seen == 0 exactly when
  registration follows at_height", and NameHistoryCursor.entries_seen has "minimum": 0.
  For a multi-page historical query with at_height below the registration height, the reference:
    * ADMITs page 1 and returns a next_cursor with entries_seen == 0, which violates PROFILE:53;
    * refuses only on the terminal page, with NAME_HISTORY_UNAVAILABLE (the PROFILE:68 path).
  A clean-room verifier applying PROFILE:53 refuses the page-1 cursor with TICKET_PROOF_INVALID
  (PROFILE:68: cursor defects -> TICKET_PROOF_INVALID).
  Controls on the same entry point:
    (1) at_height == registration height gives page-1 next_cursor.entries_seen == 1, and page 2 ADMITs;
    (2) the same entries_seen == 0 cursor in live mode (at_height=None) is refused TICKET_PROOF_INVALID,
        so the reference enforces ">= 1" except in the PROFILE:68 historical case.

Spec anchors
  profiles/PROFILE-artifact-v1.md:53 ("MUST satisfy 1 <= entries_seen <= 16,384")
  profiles/PROFILE-artifact-v1.md:68 ("A historical cursor has entries_seen == 0 exactly when registration
                                      follows at_height"; cursor defects -> TICKET_PROOF_INVALID)
  schemas/profile-artifact.schema.json:173 (NameHistoryCursor.entries_seen "minimum": 0)
Code anchors
  tools/seallink_verifier.py:17499-17501 (entries_seen == 0 <=> at_height < registration_height)
  tools/seallink_verifier.py:17722-17723 (post-at_height updates do not increment entries_seen)
  tools/seallink_verifier.py:17769-17770 (terminal: at_height < reg_h -> NAME_HISTORY_UNAVAILABLE)

Proposed minimal fix
  Make PROFILE:53 read "0 <= entries_seen <= 16,384, with entries_seen == 0 permitted only for a
  historical cursor whose registration follows at_height (PROFILE:68)". Alternatively, refuse a
  historical query with at_height < registration_height on page 1 in both PROFILE and code, and pick
  one refusal code.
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

ID = "PC-13"
VEC = ROOT / "vectors" / "security-conformance-02-logs-contracts-spv.json"
CASE = "d25m-b-t2-at-height-before-reg-refuse"  # FIRSTUPDATE@101, NAME_UPDATE@102, @103; headers 100..103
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
    schema_ok("Tier2NameHistoryPage", page)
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


def split_pages(full: dict, eop: dict, at_height: int) -> tuple[dict, dict]:
    """Split the official single page into page 1 (FIRSTUPDATE, has_more) and page 2 (the rest).

    Page 1 carries the next_cursor that the verifier itself must compute (the presenter may not spoof it).
    """
    u0 = full["updates"][0]
    reg_h = u0["block_height"]
    seen = at_height >= reg_h
    nc = {
        "name": full["name"],
        "registration": copy.deepcopy(full["registration"]),
        "txid": full["registration"]["txid"],
        "vout": full["registration"]["vout"],
        "height": reg_h,
        "owner_policy": copy.deepcopy(eop),
        "registration_height": reg_h,
        "h_seg": reg_h,
        "last_block_hash": u0["block_hash"],
        "last_tx_index": u0["tx_index"],
        "entries_seen": 1 if seen else 0,
        "writer_verified": True,              # self-funded FIRSTUPDATE is owner-authored
        "tip_value_validated": bool(seen),    # post-at_height values are never validated
        "custody_broken": False,
    }
    if seen:
        nc["at_height_snapshot"] = {
            "at_height": at_height, "custody_broken": False, "height": reg_h,
            "owner_policy": copy.deepcopy(eop), "tip_value_validated": True, "writer_verified": True,
        }
    p1 = copy.deepcopy(full)
    p1["updates"] = [copy.deepcopy(u0)]
    p1["has_more"] = True
    p1["next_cursor"] = nc
    p2 = copy.deepcopy(full)
    p2["updates"] = copy.deepcopy(full["updates"][1:])
    p2["has_more"] = False
    p2["cursor_height"] = nc["height"]
    p2["cursor_txid"] = nc["txid"]
    p2["cursor_vout"] = nc["vout"]
    return p1, p2


def main() -> None:
    if not sv.jsonschema_available():
        fail("jsonschema unavailable (strict Draft 2020-12 validation required)")
    cases = {c["id"]: c for c in json.loads(VEC.read_text(encoding="utf-8"))["cases"]}
    case = cases.get(CASE)
    if case is None or case["runner"] != "tier2_name_history":
        fail(f"vector {CASE} missing")
    inp = copy.deepcopy(case["inputs"])
    full, eop = inp["page"], inp["expected_owner_policy"]
    base = {"trusted_checkpoint": inp["trusted_checkpoint"], "current_time": inp["current_time"]}
    reg_h = full["updates"][0]["block_height"]
    print(f"[setup] registration (FIRSTUPDATE) height={reg_h}; updates at {[u['block_height'] for u in full['updates']]}")

    # Defect: historical query with at_height below the registration height, split across two pages.
    ah = reg_h - 1
    p1, p2 = split_pages(full, eop, ah)
    r1 = verify(p1, eop, at_height=ah, **base)
    es1 = (r1.details or {}).get("next_cursor", {}).get("entries_seen") if r1.verdict == "ADMIT" else None
    print(f"[defect page1 at_height={ah}] {r1.verdict} {r1.refusal_code}; returned next_cursor.entries_seen={es1}")
    if r1.verdict != "ADMIT" or es1 != 0:
        fail("page 1 did not ADMIT with a verifier-computed entries_seen == 0 cursor")
    nc1 = r1.details["next_cursor"]
    schema_ok("NameHistoryCursor", nc1)  # schema minimum 0 accepts it (sides with PROFILE:68)
    profile53_violated = not (1 <= nc1["entries_seen"] <= 16384)
    r2 = verify(p2, eop, at_height=ah, expected_cursor=nc1, **base)
    print(f"[defect page2 at_height={ah}] {r2.verdict} {r2.refusal_code}")
    defect = profile53_violated and r2.verdict == "REFUSE" and r2.refusal_code == "NAME_HISTORY_UNAVAILABLE"

    # Control 1: at_height == registration height -> entries_seen 1, both pages ADMIT.
    c1p1, c1p2 = split_pages(full, eop, reg_h)
    c1r1 = verify(c1p1, eop, at_height=reg_h, **base)
    c1es = (c1r1.details or {}).get("next_cursor", {}).get("entries_seen") if c1r1.verdict == "ADMIT" else None
    c1r2 = verify(c1p2, eop, at_height=reg_h, expected_cursor=c1r1.details["next_cursor"], **base) if c1r1.verdict == "ADMIT" else None
    print(f"[control1 at_height={reg_h}] page1 {c1r1.verdict} entries_seen={c1es}; page2 "
          f"{c1r2.verdict if c1r2 else None} {c1r2.refusal_code if c1r2 else None}")
    control1 = c1r1.verdict == "ADMIT" and c1es == 1 and c1r2 is not None and c1r2.verdict == "ADMIT"

    # Control 2: the same entries_seen == 0 cursor in a live query is refused as a cursor defect.
    c2 = verify(p2, eop, at_height=None, expected_cursor=nc1, **base)
    print(f"[control2 live, same entries_seen=0 cursor] {c2.verdict} {c2.refusal_code}")
    control2 = c2.verdict == "REFUSE" and c2.refusal_code == "TICKET_PROOF_INVALID"

    if not defect:
        fail("reference did not follow the PROFILE:68 path (entries_seen==0 cursor, terminal NAME_HISTORY_UNAVAILABLE)")
    if not (control1 and control2):
        fail("controls failed")
    print("[conclusion] reference ADMITs a page-1 cursor with entries_seen=0 (PROFILE:53 says MUST be >= 1, "
          "i.e. TICKET_PROOF_INVALID on page 1) and refuses only at the terminal page with NAME_HISTORY_UNAVAILABLE.")
    print(f"RESULT: CONFIRMED {ID}")
    sys.exit(0)


if __name__ == "__main__":
    main()
