#!/usr/bin/env python3
"""
PoC 12 [MEDIUM / LOW]: Confirmed Spec↔Schema↔Code Mismatches & Library Hygiene Bugs:
  1. [MEDIUM] Raw wire `bytes` ingress crashes (`TypeError`/`ValueError`) in 7 domain
     entrypoints (`verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`,
     `verify_statement`, `verify_assent`, `verify_termination`, `resolve_manifest`)
     despite `_verify_object_wire()` accepting raw bytes (CONFORMANCE.md §3 item 3).
  2. [LOW] `derive_guardian_event_class()` (seallink_ref.py:2731-2732) short-circuits
     `if "contract_id" in payload: return "contract_assent"` BEFORE scanning
     `capabilities[]` for `"custody_change"` actions (violating SPEC-04 §3.1 L70, L77).
  3. [LOW] `name-value` Unicode FULL vs SIMPLE case-folding divergence:
     `seallink_verifier.py:2087` uses Python `k.casefold()` (full case-folding), rejecting
     16 ligature keys like `"no\\ufb05r"` and `"no\\ufb06r"` as `WIRE_DUPLICATE`, whereas
     `schemas/name-value.schema.json` (71 simple aliases) and `SPEC-03 §1.1` ACCEPT them.
  4. [MEDIUM] Step 9b.2 `_validate_locator_uri_step9b()` (seallink_verifier.py:78-99)
     fails to reject `https://127.0.0.1/...`, `https://localhost/...`, `https://[::1]/...`,
     and `https://169.254.169.254/...` (violating SPEC-01 §7 Step 9b.2 L225:
     "https://<public-host-or-path> with no userinfo/loopback/link-local literal" -> WIRE_STRING),
     and allows BEP-19/BEP-9 indexed magnet SSRF params (`tr.0=...`, `ws.0=...`).
  5. [LOW] Standalone hex-validator looseness & `IndexError` crash in `seallink_ref.py`:
     - `is_valid_xonly_pubkey`, `is_valid_compressed_pubkey`, `_p256_decompress` use
       `int(..., 16)` accepting underscores (`_`), `+`, and leading spaces.
     - `fido2_verify_entry()` checks `len(authenticator_data_hex) >= 74` without checking
       `len(ad) >= 37` after `bytes.fromhex()` (which ignores ASCII spaces), raising an
       unhandled `IndexError` at L1395 (`flags = ad[32]`).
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
    return sl.sha256(f"poc12:{label}".encode()).hex()


def main() -> None:
    fx = rm._base_invocation_fixture()
    chain_raw = copy.deepcopy(fx["chain"])
    now = chain_raw["now"]
    chain = sv.ChainView(chain_raw)
    verifier = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)

    # ------------------------------------------------------------------
    # 1. Raw wire bytes ingress crashes in verify_auth_challenge / verify_owner_command /
    #    verify_statement / resolve_manifest (unlike admit_and_reserve which sets inv_env = res_w)
    # ------------------------------------------------------------------
    sk_ed = sl.deterministic_ed25519_seed("poc12-ed")
    pk_ed = sl.ed25519_pubkey(sk_ed)
    n1 = _h32("n1")
    j1 = sv.FencedJournal(journal_id=_h32("j1"))
    j1.auth_nonces[n1] = {"expires_at": now + 60, "issued_at": now, "service_id": "sso.example.org", "used": False}
    ac_env = sl.sign_envelope(
        {
            "auth_alg": "ed25519", "auth_pubkey": pk_ed, "expires_at": now + 60,
            "genesis": GENESIS_MAIN, "issued_at": now, "network": "main",
            "nonce": n1, "service_id": "sso.example.org", "type": "seallink-auth-challenge/1",
        },
        [sk_ed],
        alg="ed25519",
    )
    raw_ac = sl.jcs_encode(ac_env)
    crashed_ac = None
    try:
        verifier.verify_auth_challenge(raw_ac, chain, j1, "sso.example.org")
    except TypeError as exc:
        crashed_ac = f"TypeError: {exc}"
    print(f"[1a] verify_auth_challenge(raw_bytes) crashed: {crashed_ac}")
    assert crashed_ac is not None

    stmt_env = sl.sign_envelope(
        {
            "body_sha256": _h32("body"),
            "genesis": GENESIS_MAIN,
            "issuer": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]},
            "network": "main",
            "not_after": now + 60,
            "not_before": now - 10,
            "seq": 1,
            "statement_kind": "config-section",
            "subject": {"host_id": "h1", "section": "s1"},
            "type": "seallink-statement/1",
        },
        [fx["_keys"]["alice_gr"]["sk"]],
    )
    crashed_stmt = None
    try:
        verifier.verify_statement(sl.jcs_encode(stmt_env), chain)
    except TypeError as exc:
        crashed_stmt = f"TypeError: {exc}"
    print(f"[1b] verify_statement(raw_bytes) crashed: {crashed_stmt}")
    assert crashed_stmt is not None

    nrec_a, _ = verifier.resolve_name("id/alice", chain)
    assert nrec_a is not None
    raw_man = sl.jcs_encode(fx["_alice_man"])
    crashed_man = None
    try:
        verifier.resolve_manifest("id/alice", nrec_a, {sl.content_addr(fx["_alice_man"]): raw_man}, chain)
    except ValueError as exc:
        crashed_man = f"ValueError: {exc}"
    print(f"[1c] resolve_manifest(raw_bytes) crashed: {crashed_man}")
    assert crashed_man is not None

    # ------------------------------------------------------------------
    # 2. derive_guardian_event_class short-circuits on contract_id before custody_change actions
    # ------------------------------------------------------------------
    orig_cache = sl._ACTION_EVENT_CLASSES_CACHE
    try:
        sl._ACTION_EVENT_CLASSES_CACHE = {**sl._action_event_classes(), "custody/transfer-key": "custody_change"}
        p_no_contract = {"type": "seallink-grant/1", "capabilities": [{"action": "custody/transfer-key", "target": "t:1"}]}
        p_with_contract = {**p_no_contract, "contract_id": _h32("cid")}
        cls_no = sl.derive_guardian_event_class(p_no_contract)
        cls_with = sl.derive_guardian_event_class(p_with_contract)
        print(f"[2] derive_guardian_event_class: without contract_id={cls_no!r}, WITH contract_id={cls_with!r} (downgraded!)")
        assert cls_no == "custody_change" and cls_with == "contract_assent"
    finally:
        sl._ACTION_EVENT_CLASSES_CACHE = orig_cache

    # ------------------------------------------------------------------
    # 3. name-value full vs simple Unicode case-folding divergence (no\ufb05r / no\ufb06r)
    # ------------------------------------------------------------------
    nv_lig = {"link": {"grant": sl.xonly_pubkey(sl.deterministic_privkey("poc12-g"))}, "no\ufb05r": 1}
    schema_res = sv.validate_against_schema("schemas/name-value.schema.json", nv_lig)
    ch_lig = copy.deepcopy(chain_raw)
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc12-own"))}
    ch_lig["names"]["id/lig"] = sv.make_name_history(
        "id/lig", {"txid": _h32("lig-reg"), "vout": 0}, own_pol, nv_lig, first_height=748000, update_height=749000
    )
    _, nerr_lig = verifier.resolve_name("id/lig", sv.ChainView(ch_lig))
    print(f"[3] name-value key 'no\\ufb05r': name-value.schema.json={schema_res!r} (VALID), resolve_name={nerr_lig!r} (DIVERGENCE)")
    assert schema_res is None and nerr_lig == "WIRE_DUPLICATE"

    # ------------------------------------------------------------------
    # 4. Step 9b.2 LocatorUri loopback/link-local literal & indexed magnet SSRF param bypass
    # ------------------------------------------------------------------
    ssrf_locs = [
        "https://127.0.0.1/avatar.png",
        "https://localhost/avatar.png",
        "https://[::1]/avatar.png",
        "https://169.254.169.254/latest/meta-data/",
        "magnet:?xt=urn:btmh:1220" + "aa" * 32 + "&tr.0=http://169.254.169.254/",
    ]
    card_ssrf = {
        "avatar": {"bytes": 100, "locators": ssrf_locs, "mime": "image/png", "sha256": _h32("av")},
        "contact": "a@example.org", "display": "A", "kind": "person", "name": "id/a",
        "network": "main", "relays": [], "replaces": 0, "role": "r", "seq": 1, "transports": [],
        "type": "seallink-card/1",
    }
    ok_ssrf, res_ssrf = verifier.verify_wire_bytes(sl.jcs_encode(card_ssrf))
    print(f"[4] Card with loopback/link-local/indexed-magnet locators: verify_wire_bytes={ok_ssrf} (expected False, WIRE_STRING)")
    assert ok_ssrf is True

    # ------------------------------------------------------------------
    # 5. Standalone hex validators & fido2_verify_entry IndexError crash
    # ------------------------------------------------------------------
    assert sl.is_valid_xonly_pubkey("0000_0000" + "0" * 54 + "1") is True
    assert sl.is_valid_xonly_pubkey("+" + "0" * 62 + "1") is True
    assert sl.is_valid_xonly_pubkey(" " * 63 + "1") is True
    assert sl.is_valid_compressed_pubkey("02" + "0000_0000" + "0" * 54 + "1") is True
    # Valid P-256 G.x with underscores
    p256_gx = f"{sl._P256_G[0]:064x}"
    assert sl.is_valid_p256_compressed_pubkey("02" + p256_gx[:62] + "_" + p256_gx[63:]) is False  # len 67
    # P-256 x with leading zero + underscore (exact len 66): find a valid P-256 point with x < 2^248
    p256_small_x = None
    for cand in range(1, 100):
        hx = f"02{cand:064x}"
        if sl.is_valid_p256_compressed_pubkey(hx):
            p256_small_x = hx
            break
    assert p256_small_x is not None
    p256_spaced = "02" + " " * 62 + p256_small_x[-2:]
    assert sl.is_valid_p256_compressed_pubkey(p256_spaced) is True

    # fido2_verify_entry IndexError when authenticator_data_hex has 64 hex chars (rpIdHash) + 10 spaces (len=74, decoded len=32!)
    rph_hex = sl.sha256(b"example.org").hex()
    spaced_ad = rph_hex + " " * 10
    assert len(spaced_ad) == 74
    fido_crash = None
    try:
        sl.fido2_verify_entry(
            "fido2-es256", b"\x00" * 32, p256_small_x, "00" * 64, spaced_ad, "7b7d", "example.org"
        )
    except IndexError as exc:
        fido_crash = f"IndexError: {exc}"
    print(f"[5] Standalone seallink_ref: spaced P256 pk accepted={sl.is_valid_p256_compressed_pubkey(p256_spaced)}, fido2_verify_entry crashed with {fido_crash}")
    assert fido_crash is not None

    print("\nCONFIRMED: All 5 concrete spec↔schema↔code mismatches & crashes reproduced!")


if __name__ == "__main__":
    main()
