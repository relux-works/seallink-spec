#!/usr/bin/env python3
"""
PoC 11 [MEDIUM]: Restricted JCS (`SL-WIRE-002`, `SL-WIRE-005`, `SPEC-01 §7`) Bugs:
  1. `SL-WIRE-005` `\\n` Bypass on Untyped `name-value` Objects:
     SPEC-01 §1 SL-WIRE-005 mandates: "Untyped objects (including name-value objects,
     which lack a root type) have NO \\n exception."
     Because `name-value.schema.json` allows unknown owner-defined members and
     `_parse_update_value()` calls `sl.jcs_validate(raw_b, max_bytes=520)` without
     disabling type-based LF allowlists, an on-chain name value containing
     `"type":"seallink-card/1","role":"line1\\nline2"` fools `_extract_root_type()`
     and is ACCEPTED by `Tier1Verifier.resolve_name()` with a literal newline!
  2. Signed-Envelope vs. Payload LF Path Confusion (`ALLOW_LF_BY_TYPE`, seallink_ref.py:178-182):
     `ALLOW_LF_BY_TYPE["seallink-grant/1"]` permits BOTH `("payload", "terms_text")` AND
     `("terms_text",)`. Thus an envelope `{"payload":{"type":"seallink-grant/1"},"terms_text":"a\\nb"}`
     bypasses Step 4d (`WIRE_STRING`) and fails at Step 8 (`WIRE_MEMBER`), breaking
     SPEC-01 §7 deterministic refusal ordering!
  3. `_extract_root_type()` (seallink_ref.py:191-200) vs. `verify_wire_bytes()` (seallink_verifier.py:1384-1389)
     Priority Divergence: `_extract_root_type` prioritizes top-level `type` over `payload.type`,
     whereas `verify_wire_bytes` prioritizes `payload.type` whenever `"payload" in obj`.
  4. Step 2 Lexical Depth vs. BOM / Non-Object Root & Key-Position Number Misclassification:
     - `b"\\xef\\xbb\\xbf" + b"{"*17 + b"}"*17` (UTF-8 BOM) returns `WIRE_SIZE` instead of `WIRE_JSON`.
     - `b"["*17 + b"]"*17` (non-object root) returns `WIRE_SIZE` instead of `WIRE_JSON`.
     - `b"{+1:2}"` and `b"{.5:2}"` (invalid object keys) return `WIRE_NUMBER` while `b"{1:2}"` returns `WIRE_JSON`.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"poc11:{label}".encode()).hex()


def main() -> None:
    fx = rm._base_invocation_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)

    # 1. SL-WIRE-005 bypass: newline injected into untyped Namecoin name-value!
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc11-own"))}
    gr_pk = sl.xonly_pubkey(sl.deterministic_privkey("poc11-gr"))
    reg = {"txid": _h32("reg"), "vout": 0}
    nv_with_lf = {
        "link": {"grant": gr_pk},
        "role": "line1\nline2",
        "type": "seallink-card/1",
    }
    chain_raw["names"]["id/lf-bypass"] = sv.make_name_history(
        "id/lf-bypass", reg, own_pol, nv_with_lf, first_height=748000, update_height=749000
    )
    nrec, nerr = verifier.resolve_name("id/lf-bypass", sv.ChainView(chain_raw))
    print(f"[1] resolve_name('id/lf-bypass') with \\n in name-value.role: err={nerr}, role={nrec['_value_obj']['role']!r}")
    assert nerr is None and nrec is not None and "\n" in nrec["_value_obj"]["role"]

    # Control: same name-value WITHOUT spoofing "type":"seallink-card/1" is properly refused!
    nv_no_spoof = {"link": {"grant": gr_pk}, "role": "line1\nline2"}
    raw_no_spoof = b'{"link":{"grant":"' + gr_pk.encode() + b'"},"role":"line1\\nline2"}'
    ok_ctrl, err_ctrl = sl.jcs_validate(raw_no_spoof, max_bytes=520)
    print(f"    Control without spoofed 'type': ok={ok_ctrl}, err={err_ctrl}")
    assert (ok_ctrl, err_ctrl) == (False, "WIRE_STRING")

    # 2. Envelope with \n at top-level ("terms_text",) bypasses Step 4d WIRE_STRING -> Step 8 WIRE_MEMBER!
    env_bad_lf = b'{"payload":{"type":"seallink-grant/1"},"terms_text":"a\\nb"}'
    ok_e, err_e = verifier.verify_wire_bytes(env_bad_lf)
    print(f"[2] Envelope with \\n at top-level 'terms_text': ok={ok_e}, err={err_e} (expected Step 4d WIRE_STRING)")
    assert (ok_e, err_e) == (False, "WIRE_MEMBER")

    # 3. _extract_root_type vs verify_wire_bytes type priority divergence
    dual_obj = {"payload": {"terms_text": "a\nb", "type": "seallink-grant/1"}, "type": "seallink-card/1"}
    ext_t = sl._extract_root_type(dual_obj)
    # verify_wire_bytes checks `"payload" in obj` first -> "seallink-grant/1", while _extract_root_type picks "seallink-card/1"
    raw_dual = b'{"payload":{"terms_text":"a\\nb","type":"seallink-grant/1"},"type":"seallink-card/1"}'
    ok_d, err_d = verifier.verify_wire_bytes(raw_dual)
    print(f"[3] Dual-type object: _extract_root_type={ext_t!r} (rejects payload.terms_text \\n as {err_d}), while Step 6 reads payload.type='seallink-grant/1'")
    assert ext_t == "seallink-card/1" and err_d == "WIRE_STRING"

    # 4. Step 2 BOM / non-object root depth precedence & key-position number misclassification
    bom_deep = b"\xef\xbb\xbf" + b"{" * 17 + b"}" * 17
    arr_deep = b"[" * 17 + b"]" * 17
    key_plus = b"{+1:2}"
    key_dot = b"{.5:2}"
    key_int = b"{1:2}"
    r_bom = sl.jcs_validate(bom_deep)
    r_arr = sl.jcs_validate(arr_deep)
    r_kp = sl.jcs_validate(key_plus)
    r_kd = sl.jcs_validate(key_dot)
    r_ki = sl.jcs_validate(key_int)
    print(f"[4] Step 2 differentials: BOM+depth17={r_bom[1]}, arr+depth17={r_arr[1]}, {{+1:2}}={r_kp[1]}, {{.5:2}}={r_kd[1]}, {{1:2}}={r_ki[1]}")
    assert r_bom == (False, "WIRE_SIZE") and r_arr == (False, "WIRE_SIZE")
    assert r_kp == (False, "WIRE_NUMBER") and r_kd == (False, "WIRE_NUMBER") and r_ki == (False, "WIRE_JSON")

    print("\nCONFIRMED MEDIUM: JCS SL-WIRE-005 name-value LF bypass, envelope/payload path confusion, and Step 2 differentials!")


if __name__ == "__main__":
    main()
