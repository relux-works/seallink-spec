#!/usr/bin/env python3
"""PoC L-01: one non-authoritative / empty historical name value permanently bricks grant issuance.

SPEC-02 §2.1: an OP_0 (empty) name value "is treated as equivalent to the empty JSON object {}".
SPEC-02 §3.3(4): a registrar-funded OP_NAME_FIRSTUPDATE is NOT owner-authored; its value simply does not
                 take effect until the owner signs its own SIGHASH_ALL update.
SPEC-03 SL-IDEN-004: "Every historical update MUST parse cleanly under the exact Namecoin prefix grammar and
                 520-byte JCS rules ... and MUST pass writer verification against the pinned owner_policy".

Reference behaviour (tools/seallink_verifier.py resolve_role_policy, called with recent_block_height for every
root grant): it runs the strict _parse_update_value() over EVERY confirmed update of the lineage, before and
regardless of the grant's recent_block and regardless of authorship.  resolve_name() itself skips
non-owner-authored and empty values ("so non-owner/registrar/seller transfers never poison history").

We take the shipped ADMIT vector `d7-b01-control-owner-mailbox-admit` (issuer id/alice: FIRSTUPDATE@748000,
self-update@749000, grant recent_block@749990) and change ONLY the value pushed in updates[0] (h=748000,
i.e. strictly before recent_block; updates[1]@749000 restores the identical link.grant):
  A) owner-authored OP_0 empty value            (legal per SPEC-02 §2.1 -> {} -> expected ADMIT)
  B) registrar-funded FIRSTUPDATE, non-JSON value (not owner-authored per SPEC-02 §3.3(4) -> expected ADMIT
                                                 under SPEC-02; REFUSE under a literal SL-IDEN-004 reading)
  C) same as B but the registrar writes a JSON value that is valid JCS but violates name-value.schema
The real reference verifier is driven through build_security_suite.execute_security_case.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

CASE_ID = "d7-b01-control-owner-mailbox-admit"


def load_case() -> dict:
    d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    for c in d["cases"]:
        if c["id"] == CASE_ID:
            return c
    raise SystemExit(f"NOT REPRODUCED (baseline case {CASE_ID} missing)")


def with_fu_value(case: dict, value: bytes, *, self_funded: bool) -> dict:
    c2 = copy.deepcopy(case)
    lin = c2["inputs"]["chain"]["names"]["id/alice"]
    fu = lin["updates"][0]
    parsed = sl.parse_name_output(bytes.fromhex(fu["output_script_hex"]))
    trailing = bytes.fromhex(parsed["trailing_script_pubkey"])
    # Namecoin CNameScript: an empty value is pushed as OP_0; encode_name_output uses minimal pushes.
    if value == b"":
        spk = (bytes([sl.OP_NAME_FIRSTUPDATE]) + sl._push_data(b"id/alice") + sl._push_data(bytes.fromhex(parsed["rand"]))
               + b"\x00" + bytes([sl.OP_2DROP, sl.OP_2DROP]) + trailing)
    else:
        spk = sl.encode_name_output("NAME_FIRSTUPDATE", trailing, name=b"id/alice",
                                    rand=bytes.fromhex(parsed["rand"]), value=value)
    p2 = sl.parse_name_output(spk)
    assert p2["value"] == value.decode() and p2["trailing_script_pubkey"] == parsed["trailing_script_pubkey"]
    fu["output_script_hex"] = spk.hex()
    fu["firstupdate_self_funded"] = self_funded
    return c2


def main() -> int:
    base = load_case()
    lin = base["inputs"]["chain"]["names"]["id/alice"]
    rb = base["inputs"]["bundle"]["grants"][0]["payload"]["recent_block"]
    print(f"baseline {CASE_ID}: id/alice updates at heights "
          f"{[u['confirmed_height'] for u in lin['updates']]}, grant recent_block height = "
          f"{base['inputs']['chain']['blocks'][rb]}")
    v0 = bss.execute_security_case(copy.deepcopy(base))
    print("control (unmodified)                                  ->", v0)

    va = bss.execute_security_case(with_fu_value(base, b"", self_funded=True))
    print("A owner-authored OP_0 value at h=748000 (SPEC-02 '{}') ->", va)

    vb = bss.execute_security_case(with_fu_value(base, b"registrar-garbage", self_funded=False))
    print("B registrar-funded FU, non-JSON value at h=748000    ->", vb)

    vc = bss.execute_security_case(with_fu_value(base, b'{"link":{"bogus":"x"}}', self_funded=False))
    print("C registrar-funded FU, schema-invalid JSON value     ->", vc)

    # Same lineage resolved directly: resolve_name() ADMITS (it skips non-owner / empty values) — internal split.
    import seallink_verifier as sv
    v = sv.Tier1Verifier(pinned_network="main", require_jsonschema=True)
    cb = with_fu_value(base, b"registrar-garbage", self_funded=False)
    chain = sv.ChainView(cb["inputs"]["chain"])
    rec, err = v.resolve_name("id/alice", chain)
    print("resolve_name(id/alice) on lineage B                  ->", "OK" if rec else err,
          "| value_obj has link.grant:", bool(rec and rec["_value_obj"].get("link", {}).get("grant")))
    rp, rerr = v.resolve_role_policy(rec, "grant", None, recent_block_height=749990)
    print("resolve_role_policy(..., recent_block_height=749990) ->", rerr)

    # D) OP_0 empty value on the TIP update (owner-authored self-update): SPEC-02 §2.1 says this is '{}'
    #    (owner_policy resolves, no link/m).  Tier-2 (verify_tier2_name_history_page) skips validation for
    #    value == "" (seallink_verifier.py `if pu["value"] != "" and spv_res["owner_authored"]`).
    cd = copy.deepcopy(base)
    tip_u = cd["inputs"]["chain"]["names"]["id/alice"]["updates"][-1]
    pt = sl.parse_name_output(bytes.fromhex(tip_u["output_script_hex"]))
    tip_u["output_script_hex"] = (bytes([sl.OP_NAME_UPDATE]) + sl._push_data(b"id/alice") + b"\x00"
                                  + bytes([sl.OP_2DROP, sl.OP_DROP]) + bytes.fromhex(pt["trailing_script_pubkey"])).hex()
    assert sl.parse_name_output(bytes.fromhex(tip_u["output_script_hex"]))["value"] == ""
    rec_d, err_d = v.resolve_name("id/alice", sv.ChainView(cd["inputs"]["chain"]), require_writer=True)
    print("D resolve_name(id/alice) with OP_0 value on tip update ->", "OK {}" if rec_d else err_d)

    ok = (v0 == ("ADMIT", None) and va == ("REFUSE", "NAME_VALUE_INVALID")
          and vb == ("REFUSE", "NAME_VALUE_INVALID") and vc == ("REFUSE", "NAME_VALUE_INVALID")
          and rec is not None and rerr == "NAME_VALUE_INVALID" and err_d == "NAME_VALUE_INVALID")
    if ok:
        print("CONFIRMED: a single empty (OP_0) or non-owner-authored historical name value before recent_block "
              "makes every later grant of that registration refuse NAME_VALUE_INVALID (SPEC-02 §2.1/§3.3 vs "
              "SPEC-03 SL-IDEN-004 vs reference)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
