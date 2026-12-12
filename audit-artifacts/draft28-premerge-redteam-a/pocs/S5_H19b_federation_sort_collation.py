#!/usr/bin/env python3
"""S5-H19b -- federation metering "sort by the tuple" has no collation; implementations diverge on journal bytes.

ID:        S5-H19b (S5-H19 sub-item b)
Class:     II (clean-room divergence: unspecified collation; the reference picks code-point/UTF-8 order)
Severity:  LOW (determinism of journal bytes / head commitment only; verdicts are unaffected)

Claim
-----
SPEC-07:77 (D28-FORK-9) says only "Combine repeated four-tuple keys by minimum ceiling, then sort by the
tuple".  It does not name a collation.  Elsewhere the normative corpus uses two different ones: SPEC-06:110
(R8.5) orders quota keys "by their four UTF-8 fields", while SPEC-01:22 (RFC 8785 object keys) and
SPEC-01:173 (`in`/`not_in` operands) use UTF-16 code-unit order.  The reference sorts Python strings
(code-point order == UTF-8 byte order; tools/seallink_verifier.py:24345 `ordered = sorted(ceilings)`).
For a schema-valid screening grant whose quota resources mix a supplementary-plane character (e.g. U+1F600,
UTF-16 D83D DE00) with a BMP character in U+E000..U+FFFF (e.g. U+FF01), the two collations order the lines
oppositely.  A clean-room implementation that follows the SPEC-01 UTF-16 convention (or a JS/Java/C#
string sort) therefore writes a different synthetic `reservation`/`settlement` pair and reaches a different
journal head commitment for the same decision; ASCII-only resources do not diverge.

Spec anchors
------------
spec/SPEC-07-services-and-portability.md:77   ("then sort by the tuple" -- no collation)
spec/SPEC-07-services-and-portability.md:79-82 (batches of 64 sorted lines become the journal entries)
spec/SPEC-06-grants-and-delegation.md:110     (R8.5: "Order keys lexicographically by their four UTF-8 fields")
spec/SPEC-01-wire-and-crypto.md:22,173        (UTF-16 code-unit ordering for JCS keys and in/not_in arrays)

Code anchors
------------
tools/seallink_verifier.py:24345        (`ordered = sorted(ceilings)` -- Python code-point order)
tools/seallink_verifier.py:24346-24392  (lines appended in that order to the synthetic reservation and settlement)

Minimal fix
-----------
SPEC-07:77: "then sort by the tuple, comparing each of the four fields as UTF-8 byte strings (equivalently
Unicode code points), exactly as in SPEC-06 §3 item 4"; add a vector with a non-BMP vs U+E000..U+FFFF
resource pair and an `expect_head_commitment`.

Method
------
Public APIs only.  Starts from vector `d26m-s10-fed-dup-equal-max-admit` (Phase-1 screening, module
`federated-screening`), replaces the grant's quotas, re-signs with the deterministic fixture issuer key
(re-derived via the public `seallink_ref.deterministic_privkey`) and re-anchors the 0x01 issuance commitment
as the vector builder does, then runs `Tier1Verifier.verify_federation_disclosure` with strict schemas.
The alternative implementation is modelled by appending the same two entries with the lines in UTF-16
order to a fresh `FencedJournal` (public `append`).  Control: ASCII-only resources.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S5-H19b"
G = bss.GENESIS_MAIN
BASE_ID = "d26m-s10-fed-dup-equal-max-admit"
ISSUER_SK = sl.deterministic_privkey("matrix:alice-grant")  # deterministic fixture issuer link.grant key


def load_base() -> dict:
    cases = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))["cases"]
    return next(c for c in cases if c["id"] == BASE_ID)


def utf16_key(line: dict) -> tuple:
    return tuple(line[f].encode("utf-16-be") for f in ("quota_kind", "resource", "unit", "window"))


def codepoint_key(line: dict) -> tuple:
    return tuple(line[f] for f in ("quota_kind", "resource", "unit", "window"))


def run(base: dict, resources: list[str]) -> dict:
    inp = copy.deepcopy(base["inputs"])
    gp = copy.deepcopy(inp["grant"]["payload"])
    cap = copy.deepcopy(gp["capabilities"][0])
    cap["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": r, "unit": "queries", "window": "term"} for r in resources]
    gp["capabilities"] = [cap]
    env = sl.sign_envelope(gp, [ISSUER_SK])
    gid = sl.object_id(gp)
    itx = inp["peer_ctx"]["issuance_txid"]
    prep = {"genesis": G, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
    inp["chain"]["txs"][itx]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True,
                         enabled_modules=["core", "federated-screening"])
    j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=("main", G), enabled_modules=v.enabled_modules)
    res = v.verify_federation_disclosure(inp["policy"], inp["peer_ctx"], env, chain=sv.ChainView(inp["chain"]), journal=j)
    out = {"verdict": (res.verdict, res.refusal_code), "kinds": [e["kind"] for e in j.entries]}
    if res.verdict != "ADMIT" or out["kinds"] != ["reservation", "settlement"]:
        return out
    ref_lines = j.entries[0]["body"]["reservations"]
    out["ref_order"] = [ln["resource"] for ln in ref_lines]
    out["ref_is_codepoint_sorted"] = ref_lines == sorted(ref_lines, key=codepoint_key)
    out["utf16_order"] = [ln["resource"] for ln in sorted(ref_lines, key=utf16_key)]
    # Model a clean-room implementation that sorts the tuple by UTF-16 code units: same two entries,
    # same synthetic nonce / invocation_id / marker (they do not depend on order), lines re-ordered.
    alt = sv.FencedJournal(j.journal_id, chain_scope=("main", G), enabled_modules=v.enabled_modules)
    for e in j.entries:
        body = copy.deepcopy(e["body"])
        field = "reservations" if e["kind"] == "reservation" else "settlements"
        body[field] = sorted(body[field], key=utf16_key)
        alt.append(e["kind"], body)
    out["ref_head"] = j.commitment
    out["alt_head"] = alt.commitment
    return out


def main() -> int:
    base = load_base()
    defect = run(base, ["pool:\U0001F600", "pool:！"])
    control = run(base, ["pool:b", "pool:a"])
    print("defect :", json.dumps(defect, ensure_ascii=True, sort_keys=True))
    print("control:", json.dumps(control, ensure_ascii=True, sort_keys=True))
    spec07 = (ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8").splitlines()
    spec06 = (ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8").splitlines()
    spec01 = (ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8").splitlines()
    text_ok = (
        "then sort by the tuple" in spec07[76]
        and "UTF-8" not in spec07[76] and "UTF-16" not in spec07[76] and "code point" not in spec07[76]
        and "Order keys lexicographically by their four UTF-8 fields" in spec06[109]
        and "sorted by UTF-16 code units" in spec01[21]
        and "ascending UTF-16 code-unit order" in spec01[172]
    )
    defect_ok = (
        defect.get("verdict") == ("ADMIT", None)
        and defect.get("ref_is_codepoint_sorted") is True
        and defect.get("ref_order") == ["pool:！", "pool:\U0001F600"]
        and defect.get("utf16_order") == ["pool:\U0001F600", "pool:！"]
        and defect.get("ref_head") != defect.get("alt_head")
    )
    control_ok = (
        control.get("verdict") == ("ADMIT", None)
        and control.get("ref_order") == control.get("utf16_order") == ["pool:a", "pool:b"]
        and control.get("ref_head") == control.get("alt_head")
    )
    print(f"text_ok={text_ok} defect_asserted={defect_ok} control_asserted={control_ok}")
    if text_ok and defect_ok and control_ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
